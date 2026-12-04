//! Structs for handling YubiKeys.

use age_core::primitives::bech32_encode;
use age_core::secrecy::{ExposeSecret, SecretString};
use age_plugin::{Callbacks, identity};
use dialoguer::Password;
use log::{debug, error, warn};
use rand::rngs::SysRng;
use std::convert::Infallible;
use std::env;
use std::fmt;
use std::io::{self, Read, Write};
use std::iter;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime};
use x509_cert::der::{oid::ObjectIdentifier, referenced::OwnedToRef};
use yubikey::{
    Key, MgmKey, PinPolicy, Serial, TouchPolicy, YubiKey,
    certificate::Certificate,
    piv::{AlgorithmId, RetiredSlotId, SlotId, decrypt_data},
    reader::{Context, Reader},
};

use crate::{
    IDENTITY_PREFIX, Recipient,
    error::Error,
    fl,
    native::{mlkem768p256tag, mlkem1024p384tag, p256tag},
    piv_data::SlotDataClassification,
    piv_p256,
    recipient::TAG_BYTES,
    util::{Metadata, POLICY_EXTENSION_OID, otp_serial_prefix},
};

fn metadata_matches(
    algorithm: yubikey::piv::SlotAlgorithmId,
    expected_algorithm: AlgorithmId,
    reported: Option<&[u8]>,
    spki: &[u8],
) -> Result<bool, Error> {
    if algorithm != yubikey::piv::SlotAlgorithmId::Asymmetric(expected_algorithm) {
        return Ok(false);
    }
    Ok(reported.ok_or(Error::InvalidPivData)? == spki)
}

fn checked_recipient(yubikey: &mut YubiKey, slot: SlotId, cert: &Certificate) -> Option<Recipient> {
    let result = (|| {
        let recipient = identify_recipient(cert).ok_or(Error::InvalidPivData)?;
        let spki = recipient.binding_spki(cert.subject_pki())?;
        match yubikey::piv::metadata(yubikey, slot) {
            Ok(metadata) => {
                let reported = metadata
                    .public
                    .as_ref()
                    .map(|public| recipient.binding_spki(public.owned_to_ref()))
                    .transpose()?;
                if !metadata_matches(
                    metadata.algorithm,
                    recipient.algorithm(),
                    reported.as_deref(),
                    &spki,
                )? {
                    return Err(Error::InvalidPivData);
                }
            }
            // GET METADATA returned “instruction not supported” (6D00).
            Err(yubikey::Error::NotSupported) => {}
            Err(error) => return Err(Error::YubiKey(error)),
        }
        let classification = crate::piv_data::SlotData::classify(yubikey, slot, &spki)?;
        if matches!(
            (&recipient, classification),
            (Recipient::P256Tag(_), SlotDataClassification::Bound { .. })
        ) {
            return Err(Error::InvalidPivData);
        }
        if classification == SlotDataClassification::Unusable {
            return Err(Error::InvalidPivData);
        }
        Ok(recipient)
    })();
    result.ok()
}

/// Returns whether a hybrid identity's slot lacks a usable ML-KEM private seed, in
/// which case files encrypted to its recipient cannot be decrypted with this token.
///
/// Recipients are derived from the certificate alone, so this is not detected when
/// listing or encrypting unless it is checked for explicitly.
pub(crate) fn hybrid_seed_is_missing(
    yubikey: &mut YubiKey,
    slot: RetiredSlotId,
    cert: &Certificate,
    recipient: &Recipient,
) -> bool {
    if !recipient.is_hybrid() {
        return false;
    }
    let classification = recipient.binding_spki(cert.subject_pki()).and_then(|spki| {
        crate::piv_data::SlotData::classify(yubikey, SlotId::Retired(slot), &spki)
    });
    !has_hybrid_seed(classification.ok())
}

fn has_hybrid_seed(classification: Option<SlotDataClassification>) -> bool {
    matches!(
        classification,
        Some(SlotDataClassification::Bound {
            has_hybrid_key: true
        })
    )
}

const ONE_SECOND: Duration = Duration::from_secs(1);
const FIFTEEN_SECONDS: Duration = Duration::from_secs(15);

/// The set of OIDs that we understand and use when parsing YubiKey slot certificates.
const KNOWN_OIDS: &[ObjectIdentifier] = &[
    POLICY_EXTENSION_OID,
    mlkem768p256tag::storage::PUBLIC_KEY_EXTENSION_OID,
];

pub(crate) fn is_connected(reader: Reader) -> bool {
    filter_connected(&reader)
}

pub(crate) fn filter_connected(reader: &Reader) -> bool {
    match reader.open() {
        Err(yubikey::Error::PcscError {
            inner: Some(pcsc::Error::NoSmartcard | pcsc::Error::RemovedCard),
        }) => {
            warn!(
                "{}",
                fl!("warn-yk-not-connected", yubikey_name = reader.name())
            );
            false
        }
        Err(yubikey::Error::AppletNotFound { applet_name }) => {
            warn!(
                "{}",
                fl!(
                    "warn-yk-missing-applet",
                    yubikey_name = reader.name(),
                    applet_name = applet_name,
                ),
            );
            false
        }
        Err(_) => true,
        Ok(yubikey) => {
            // We only connected as a side-effect of confirming that we can connect, so
            // avoid resetting the YubiKey.
            disconnect_without_reset(yubikey);
            true
        }
    }
}

pub(crate) fn wait_for_readers() -> Result<Context, Error> {
    // Start a 15-second timer waiting for a YubiKey to be inserted (if necessary).
    let start = SystemTime::now();
    loop {
        let mut readers = Context::open()?;
        if readers.iter()?.any(is_connected) {
            break Ok(readers);
        }

        match SystemTime::now().duration_since(start) {
            Ok(end) if end >= FIFTEEN_SECONDS => return Err(Error::TimedOut),
            _ => sleep(ONE_SECOND),
        }
    }
}

/// Looks for agent processes that might be holding exclusive access to a YubiKey, and
/// asks them as nicely as possible to release it.
///
/// Returns `true` if any known agent was running and was successfully interrupted (or
/// killed if the platform doesn't support interrupts).
fn hunt_agents() -> bool {
    debug!("Sharing violation encountered, looking for agent processes");

    use sysinfo::{ProcessRefreshKind, RefreshKind, Signal, System};

    let mut interrupted = false;

    let sys = System::new_with_specifics(
        RefreshKind::nothing().with_processes(ProcessRefreshKind::nothing().without_tasks()),
    );

    for process in sys.processes().values() {
        match process.name().to_str() {
            Some("scdaemon" | "scdaemon.exe") => {
                // gpg-agent runs scdaemon to interact with smart cards. The canonical way
                // to reload it is `gpgconf --reload scdaemon`, which kills and restarts
                // the process. We emulate that here with SIGINT (which it listens to).
                if process
                    .kill_with(Signal::Interrupt)
                    .unwrap_or_else(|| process.kill())
                {
                    debug!("Stopped scdaemon (PID {})", process.pid());
                    interrupted = true;
                }
            }
            Some("yubikey-agent" | "yubikey-agent.exe") => {
                // yubikey-agent releases all YubiKey locks when it receives a SIGHUP.
                match process.kill_with(Signal::Hangup) {
                    Some(true) => {
                        debug!("Sent SIGHUP to yubikey-agent (PID {})", process.pid());
                        interrupted = true;
                    }
                    Some(false) => (),
                    None => debug!(
                        "Found yubikey-agent (PID {}) but platform doesn't support SIGHUP",
                        process.pid(),
                    ),
                }
            }
            _ => (),
        }
    }

    // If we did interrupt an agent, pause briefly to allow it to finish up.
    if interrupted {
        sleep(Duration::from_millis(100));
    }

    interrupted
}

fn open_sesame(
    op: impl Fn() -> Result<YubiKey, yubikey::Error>,
) -> Result<YubiKey, yubikey::Error> {
    open_with_agent_retry(op, hunt_agents)
}

fn open_with_agent_retry<T>(
    op: impl Fn() -> Result<T, yubikey::Error>,
    interrupt_agents: impl FnOnce() -> bool,
) -> Result<T, yubikey::Error> {
    op().or_else(|e| match e {
        yubikey::Error::PcscError {
            inner: Some(pcsc::Error::SharingViolation),
        } if interrupt_agents() => op(),
        _ => Err(e),
    })
}

/// Opens a connection to this reader, returning a `YubiKey` if successful.
///
/// This is equivalent to [`Reader::open`], but additionally handles the presence of
/// agents (which can indefinitely hold exclusive access to a YubiKey).
pub(crate) fn open_connection(reader: &Reader) -> Result<YubiKey, yubikey::Error> {
    open_sesame(|| reader.open())
}

/// Opens a YubiKey with a specific serial number.
///
/// This is equivalent to [`YubiKey::open_by_serial`], but additionally handles the
/// presence of agents (which can indefinitely hold exclusive access to a YubiKey).
fn open_by_serial(serial: Serial) -> Result<YubiKey, yubikey::Error> {
    // `YubiKey::open_by_serial` has a bug where it ignores all opening errors, even if
    // it potentially could have found a matching YubiKey if not for an error, and thus
    // returns `Error::NotFound` if another agent is holding exclusive access to the
    // required YubiKey. This gives misleading UX behaviour where age-plugin-yubikey asks
    // the user to insert a YubiKey they have already inserted.
    //
    // For now, we instead implement the correct behaviour manually. Once MSRV has been
    // raised to 1.60, we can upstream this into the `yubikey` crate.
    open_sesame(|| {
        let mut readers = Context::open()?;

        let mut open_error = None;

        for reader in readers.iter()? {
            let yubikey = match reader.open() {
                Ok(yk) => yk,
                Err(e) => {
                    // Save the first error we see that indicates we might have been able
                    // to find a matching YubiKey.
                    if open_error.is_none()
                        && let yubikey::Error::PcscError {
                            inner: Some(pcsc::Error::SharingViolation),
                        } = e
                    {
                        open_error = Some(e);
                    }
                    continue;
                }
            };

            if serial == yubikey.serial() {
                return Ok(yubikey);
            } else {
                // We didn't want this YubiKey; don't reset it.
                disconnect_without_reset(yubikey);
            }
        }

        Err(if let Some(e) = open_error {
            e
        } else {
            error!("no YubiKey detected with serial: {}", serial);
            yubikey::Error::NotFound
        })
    })
}

pub(crate) fn open(serial: Option<Serial>) -> Result<YubiKey, Error> {
    if !Context::open()?.iter()?.any(is_connected) {
        if let Some(serial) = serial {
            eprintln!(
                "{}",
                fl!("open-yk-with-serial", yubikey_serial = serial.to_string())
            );
        } else {
            eprintln!("{}", fl!("open-yk-without-serial"));
        }
    }
    let mut readers = wait_for_readers()?;
    let mut readers_iter = readers.iter()?.filter(filter_connected);

    // --serial selects the YubiKey to use. If not provided, and more than one YubiKey is
    // connected, an error is returned.
    let yubikey = match (readers_iter.next(), readers_iter.next(), serial) {
        (None, _, _) => unreachable!(),
        (Some(reader), None, None) => open_connection(&reader)?,
        (Some(reader), None, Some(serial)) => {
            let yubikey = open_connection(&reader)?;
            if yubikey.serial() != serial {
                return Err(Error::NoMatchingSerial(serial));
            }
            yubikey
        }
        (Some(a), Some(b), Some(serial)) => {
            let reader = iter::empty()
                .chain(Some(a))
                .chain(Some(b))
                .chain(readers_iter)
                .find(|reader| match open_connection(reader) {
                    Ok(yk) => yk.serial() == serial,
                    _ => false,
                })
                .ok_or(Error::NoMatchingSerial(serial))?;
            open_connection(&reader)?
        }
        (Some(_), Some(_), None) => return Err(Error::MultipleYubiKeys),
    };

    Ok(yubikey)
}

/// Sends a request to the SSH agent to trigger reconnection to the YubiKey.
///
/// This function sends an `SSH_AGENTC_REQUEST_IDENTITIES` (opcode 11) message to the
/// SSH agent socket specified by the `SSH_AUTH_SOCK` environment variable. This triggers
/// agents like `yubikey-agent` to reconnect to the YubiKey on-demand, preserving PIN
/// cache state.
///
/// All errors are silently ignored to avoid affecting the main encryption/decryption
/// workflow.
#[cfg(unix)]
fn poke_ssh_agent() {
    // Get SSH_AUTH_SOCK; silently return if not set
    let socket_path = match env::var("SSH_AUTH_SOCK") {
        Ok(path) if !path.is_empty() => path,
        _ => return,
    };

    // Connect to the SSH agent socket
    let mut stream = match UnixStream::connect(&socket_path) {
        Ok(s) => s,
        Err(e) => {
            debug!("Failed to connect to SSH agent socket: {}", e);
            return;
        }
    };

    // Set a short timeout to avoid blocking
    let timeout = Some(Duration::from_secs(1));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);

    // SSH_AGENTC_REQUEST_IDENTITIES message:
    // - 4 bytes: message length (big-endian) = 1
    // - 1 byte: message type = 11 (SSH_AGENTC_REQUEST_IDENTITIES)
    const SSH_AGENTC_REQUEST_IDENTITIES: [u8; 5] = [0, 0, 0, 1, 11];

    if let Err(e) = stream.write_all(&SSH_AGENTC_REQUEST_IDENTITIES) {
        debug!("Failed to send request to SSH agent: {}", e);
        return;
    }

    // Read and discard the response (we don't need the identities list)
    // Response format: 4-byte length + message body
    let mut length_buf = [0u8; 4];
    if stream.read_exact(&mut length_buf).is_ok() {
        let length = u32::from_be_bytes(length_buf) as usize;
        // Limit read to prevent memory issues with malformed responses
        if length <= 64 * 1024 {
            let mut response = vec![0u8; length];
            let _ = stream.read_exact(&mut response);
        }
    }

    debug!("Sent reconnection trigger to SSH agent at {}", socket_path);
}

#[cfg(not(unix))]
fn poke_ssh_agent() {
    // SSH agent socket communication is Unix-specific
}

/// Disconnect from the YubiKey without resetting it.
///
/// This can be used to preserve the YubiKey's PIN and touch caches. There are two cases
/// where we want to do this:
///
/// - We connected to this YubiKey in a read-only context, so we have not made any changes
///   to the YubiKey's state. However, we might have asked an agent to release the YubiKey
///   in `key::open_connection`, and we want to allow any state it may have left behind
///   (such as cached PINs or touches) to persist beyond our execution, for usability.
/// - We opened this connection in a decryption context, so the only changes to the
///   YubiKey's state were to potentially cache the PIN and/or touch (depending on the
///   policies of the slot). We want to allow these to persist beyond our execution, for
///   usability.
///
/// After releasing the YubiKey, this function also sends a request to the SSH agent
/// (if available) to trigger reconnection, allowing agents like `yubikey-agent` to
/// reclaim the device and preserve PIN cache state.
pub(crate) fn disconnect_without_reset(yubikey: YubiKey) {
    let _ = yubikey.disconnect(pcsc::Disposition::LeaveCard);
    poke_ssh_agent();
}

fn request_pin<E, E2>(
    mut prompt: impl FnMut(Option<String>) -> Result<Result<SecretString, E>, E2>,
    serial: Serial,
) -> Result<Result<SecretString, E>, E2> {
    let mut prev_error = None;
    loop {
        prev_error = Some(match prompt(prev_error)? {
            Ok(pin) => match pin.expose_secret().len() {
                // A PIN must be between 6 and 8 characters.
                6..=8 => break Ok(Ok(pin)),
                // If the string is 44 bytes and starts with the YubiKey's serial
                // encoded as 12-byte modhex, the user probably touched the YubiKey
                // early and "typed" an OTP.
                44 if pin.expose_secret().starts_with(&otp_serial_prefix(serial)) => {
                    fl!("plugin-err-accidental-touch")
                }
                // Otherwise, the PIN is either too short or too long.
                0..=5 => fl!("plugin-err-pin-too-short"),
                _ => fl!("plugin-err-pin-too-long"),
            },
            Err(e) => break Ok(Err(e)),
        });
    }
}

pub(crate) fn manage(yubikey: &mut YubiKey) -> Result<(), Error> {
    const DEFAULT_PIN: &str = "123456";
    const DEFAULT_PUK: &str = "12345678";

    eprintln!();
    let pin = Password::new()
        .with_prompt(fl!(
            "mgr-enter-pin",
            yubikey_serial = yubikey.serial().to_string(),
            default_pin = DEFAULT_PIN,
        ))
        .report(true)
        .interact()?;
    yubikey.verify_pin(pin.as_bytes())?;

    // If the user is using the default PIN, help them to change it.
    if pin == DEFAULT_PIN {
        eprintln!();
        eprintln!("{}", fl!("mgr-change-default-pin"));
        eprintln!();
        let current_puk = Password::new()
            .with_prompt(fl!("mgr-enter-current-puk", default_puk = DEFAULT_PUK))
            .interact()?;
        let new_pin = loop {
            let pin = request_pin(
                |prev_error| {
                    if let Some(err) = prev_error {
                        eprintln!("{err}");
                    }
                    Password::new()
                        .with_prompt(fl!("mgr-choose-new-pin"))
                        .with_confirmation(fl!("mgr-repeat-new-pin"), fl!("mgr-pin-mismatch"))
                        .interact()
                        .map(|pin| Result::<_, Infallible>::Ok(SecretString::from(pin)))
                },
                yubikey.serial(),
            )?
            .unwrap();
            if pin.expose_secret() == DEFAULT_PIN {
                eprintln!("{}", fl!("mgr-nope-default-pin"));
            } else {
                break pin;
            }
        };
        let new_pin = new_pin.expose_secret();
        yubikey
            .change_puk(current_puk.as_bytes(), new_pin.as_bytes())
            .map_err(|e| match e {
                yubikey::Error::PinLocked => Error::PukLocked,
                yubikey::Error::WrongPin { tries } => Error::WrongPuk(tries),
                _ => Error::YubiKey(e),
            })?;
        yubikey.change_pin(pin.as_bytes(), new_pin.as_bytes())?;
    }

    match MgmKey::get_protected(yubikey) {
        Ok(mgm_key) => yubikey.authenticate(&mgm_key).map_err(|e| match e {
            yubikey::Error::AuthenticationError => Error::ManagementKeyAuth,
            _ => e.into(),
        })?,
        Err(yubikey::Error::AuthenticationError) => Err(Error::ManagementKeyAuth)?,
        _ => {
            // Try to authenticate with the default management key.
            let default_key = MgmKey::get_default(yubikey)?;
            yubikey
                .authenticate(&default_key)
                .map_err(|_| Error::CustomManagementKey)?;

            // Migrate to a PIN-protected management key.
            let mgm_key = MgmKey::generate_for(yubikey, &mut SysRng)?;
            eprintln!();
            eprintln!("{}", fl!("mgr-changing-mgmt-key"));
            eprint!("... ");
            mgm_key.set_protected(yubikey).inspect_err(|_| {
                eprintln!(
                    "{}",
                    fl!(
                        "mgr-changing-mgmt-key-error",
                        management_key = hex::encode(mgm_key.as_ref()),
                    )
                );
            })?;
            eprintln!("{}", fl!("mgr-changing-mgmt-key-success"));
        }
    }

    Ok(())
}

/// Parses the certificate to identify the preferred recipient type it corresponds to.
pub(crate) fn identify_recipient(cert: &Certificate) -> Option<Recipient> {
    let extensions = cert
        .cert
        .tbs_certificate()
        .extensions()
        .map(Vec::as_slice)
        .unwrap_or_default();

    // If the certificate contains any unrecognised critical extensions, reject it: we
    // don't know how to correctly use the identity. In particular, ignoring a hybrid
    // public-key extension could cause us to use only its traditional component.
    if extensions
        .iter()
        .any(|ext| ext.critical && !KNOWN_OIDS.contains(&ext.extn_id))
    {
        return None;
    }

    // The presence of the hybrid public-key extension selects the hybrid protocol. Do not
    // fall back to P-256 if that extension is malformed or duplicated.
    if extensions
        .iter()
        .any(|ext| ext.extn_id == mlkem768p256tag::storage::PUBLIC_KEY_EXTENSION_OID)
    {
        return mlkem768p256tag::Recipient::from_certificate(cert)
            .map(|recipient| Recipient::MlKem768P256Tag(Box::new(recipient)))
            .or_else(|| {
                mlkem1024p384tag::Recipient::from_certificate(cert)
                    .map(|r| Recipient::MlKem1024P384Tag(Box::new(r)))
            });
    }

    p256tag::Recipient::from_certificate(cert).map(Recipient::P256Tag)
}

/// Resolves a legacy stub to the original untagged P-256 recipient.
///
/// Legacy stubs carry only a short tag. Plugin-generated certificates must be
/// from before tagged P-256 recipients were introduced; external certificates
/// remain compatible when they contain no plugin version.
fn identify_legacy_recipient(cert: &Certificate) -> Option<Recipient> {
    let (_, version) = crate::util::extract_name_and_version(&cert.cert, true)?;
    if version.is_some() && !crate::util::is_pre_p256tag_version(version.as_deref()) {
        return None;
    }
    match identify_recipient(cert)? {
        Recipient::P256Tag(recipient) => {
            piv_p256::Recipient::from_bytes(recipient.to_compressed().as_bytes())
                .map(Recipient::PivP256)
        }
        _ => None,
    }
}

/// Returns an iterator of keys that are occupying plugin-compatible slots, along with the
/// corresponding recipient if the key is compatible with this plugin.
pub(crate) fn list_slots(
    yubikey: &mut YubiKey,
) -> Result<std::vec::IntoIter<(Key, RetiredSlotId, Option<Recipient>)>, Error> {
    let keys = Key::list(yubikey)?;
    let mut slots = Vec::new();
    for key in keys {
        let SlotId::Retired(slot) = key.slot() else {
            continue;
        };
        let cert = key.certificate();
        let recipient = checked_recipient(yubikey, SlotId::Retired(slot), cert);
        slots.push((key, slot, recipient));
    }
    Ok(slots.into_iter())
}

/// Returns an iterator of keys that are compatible with this plugin.
pub(crate) fn list_compatible(
    yubikey: &mut YubiKey,
) -> Result<std::vec::IntoIter<(Key, RetiredSlotId, Recipient)>, Error> {
    Ok(list_slots(yubikey)?
        .filter_map(|(key, slot, res)| res.map(|recipient| (key, slot, recipient)))
        .collect::<Vec<_>>()
        .into_iter())
}

/// Identifies the expected recipient in the slot. Versions describe the stub, not the stanza.
#[derive(Clone, Debug, PartialEq, Eq)]
enum StubBinding {
    /// Implicit version 0: only the short tag is known, not the recipient type.
    Legacy([u8; TAG_BYTES]),
    /// Version 1: SHA-256 of the compressed P-256 point. Its prefix is the v1 short tag.
    Tag([u8; 32]),
    Pq384([u8; 32]),
    /// Version 2: a hybrid-only identity.
    TagPq {
        /// SHA-256 of the ML-KEM public key followed by the uncompressed P-256 point.
        hybrid: [u8; 32],
        /// First four bytes of SHA-256 of the uncompressed point alone. This lets us
        /// recognize v1 hybrid stanzas without reading the slot certificate.
        p256_tag: [u8; TAG_BYTES],
    },
}

impl StubBinding {
    fn for_recipient(recipient: &Recipient) -> Self {
        match recipient {
            Recipient::PivP256(r) => Self::Tag(r.stub_digest()),
            Recipient::P256Tag(r) => Self::Tag(r.stub_digest()),
            Recipient::MlKem1024P384Tag(r) => Self::Pq384(r.stub_digest()),
            Recipient::MlKem768P256Tag(r) => Self::TagPq {
                hybrid: r.stub_digest(),
                p256_tag: r.static_tag(),
            },
        }
    }

    fn matches(&self, recipient: &Recipient) -> bool {
        match self {
            Self::Legacy(tag) => recipient.static_tag() == *tag,
            _ => self == &Self::for_recipient(recipient),
        }
    }
}

/// A reference to an age key stored in a YubiKey. The `AGE-PLUGIN-YUBIKEY-` payload
/// is a four-byte little-endian serial number, a PIV slot byte, and the binding.
/// A legacy binding is just the short tag; a typed binding starts with its version byte.
#[derive(Clone, Debug)]
pub struct Stub {
    pub(crate) serial: Serial,
    pub(crate) slot: RetiredSlotId,
    binding: StubBinding,
    pub(crate) identity_index: usize,
}

impl fmt::Display for Stub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            bech32_encode(
                if self.p384_digest().is_some() {
                    mlkem1024p384tag::IDENTITY_PREFIX
                } else {
                    IDENTITY_PREFIX
                },
                &self.to_bytes(),
            )
            .to_uppercase()
            .as_str(),
        )
    }
}

impl PartialEq for Stub {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes().eq(&other.to_bytes())
    }
}

impl Stub {
    /// Builds a typed stub without accessing the token. `connect` checks the
    /// binding against the slot certificate before using the key.
    pub(crate) fn new(serial: Serial, slot: RetiredSlotId, recipient: &Recipient) -> Self {
        let binding = StubBinding::for_recipient(recipient);
        Stub {
            serial,
            slot,
            binding,
            identity_index: 0,
        }
    }

    pub(crate) fn from_bytes(bytes: &[u8], identity_index: usize) -> Option<Self> {
        if bytes.len() < 9 {
            return None;
        }
        let serial = Serial::from(u32::from_le_bytes(bytes[0..4].try_into().ok()?));
        let slot: RetiredSlotId = bytes[4].try_into().ok()?;
        // A four-byte binding is always a legacy tag, even if it starts with 1 or 2.
        let binding = match &bytes[5..] {
            tag if tag.len() == TAG_BYTES => StubBinding::Legacy(tag.try_into().ok()?),
            [1, digest @ ..] => StubBinding::Tag(digest.try_into().ok()?),
            [128, digest @ ..] => StubBinding::Pq384(digest.try_into().ok()?),
            [2, rest @ ..] if rest.len() == 32 + TAG_BYTES => StubBinding::TagPq {
                hybrid: rest[..32].try_into().ok()?,
                p256_tag: rest[32..].try_into().ok()?,
            },
            _ => return None,
        };
        Some(Stub {
            serial,
            slot,
            binding,
            identity_index,
        })
    }

    pub(crate) fn short_tag(&self) -> [u8; TAG_BYTES] {
        match self.binding {
            StubBinding::Legacy(tag) | StubBinding::TagPq { p256_tag: tag, .. } => tag,
            StubBinding::Tag(digest) | StubBinding::Pq384(digest) => {
                digest[..TAG_BYTES].try_into().unwrap()
            }
        }
    }

    pub(crate) fn is_legacy(&self) -> bool {
        matches!(self.binding, StubBinding::Legacy(_))
    }

    pub(crate) fn is_hybrid(&self) -> bool {
        matches!(
            self.binding,
            StubBinding::TagPq { .. } | StubBinding::Pq384(_)
        )
    }

    pub(crate) fn p384_digest(&self) -> Option<&[u8; 32]> {
        match &self.binding {
            StubBinding::Pq384(digest) => Some(digest),
            _ => None,
        }
    }

    pub(crate) fn accepts_plugin_name(&self, name: &str) -> bool {
        name == if self.p384_digest().is_some() {
            mlkem1024p384tag::PLUGIN_NAME
        } else {
            crate::PLUGIN_NAME
        }
    }

    pub(crate) fn v2_digest(&self, hybrid: bool) -> Option<&[u8; 32]> {
        match (&self.binding, hybrid) {
            (StubBinding::Tag(digest), false) => Some(digest),
            (StubBinding::TagPq { hybrid: digest, .. }, true) => Some(digest),
            _ => None,
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.serial.0.to_le_bytes());
        bytes.push(self.slot.into());
        match self.binding {
            StubBinding::Legacy(tag) => bytes.extend_from_slice(&tag),
            StubBinding::Pq384(digest) => {
                bytes.push(128);
                bytes.extend_from_slice(&digest);
            }
            StubBinding::Tag(digest) => {
                bytes.push(1);
                bytes.extend_from_slice(&digest);
            }
            StubBinding::TagPq { hybrid, p256_tag } => {
                bytes.push(2);
                bytes.extend_from_slice(&hybrid);
                bytes.extend_from_slice(&p256_tag);
            }
        }
        bytes
    }

    /// Returns:
    /// - `Ok(Ok(Some(connection)))` if we successfully connected to this YubiKey.
    /// - `Ok(Ok(None))` if the user told us to skip this YubiKey.
    /// - `Ok(Err(_))` if we encountered an error while trying to connect to the YubiKey.
    /// - `Err(_)` on communication errors with the age client.
    pub(crate) fn connect<E>(
        &self,
        callbacks: &mut dyn Callbacks<E>,
    ) -> io::Result<Result<Option<Connection>, identity::Error>> {
        let mut yubikey = match open_by_serial(self.serial) {
            Ok(yk) => yk,
            Err(yubikey::Error::NotFound) => {
                let mut message = fl!("plugin-insert-yk", yubikey_serial = self.serial.to_string());

                // If the `confirm` command is available, we loop until either the YubiKey
                // we want is inserted, or the used explicitly skips.
                let yubikey = loop {
                    match callbacks.confirm(
                        &message,
                        &fl!("plugin-yk-is-plugged-in"),
                        Some(&fl!("plugin-skip-this-yk")),
                    )? {
                        // `confirm` command is not available.
                        Err(age_core::plugin::Error::Unsupported) => break None,
                        // User told us to skip this key.
                        Ok(false) => return Ok(Ok(None)),
                        // User said they plugged it in; try it.
                        Ok(true) => match open_by_serial(self.serial) {
                            Ok(yubikey) => break Some(yubikey),
                            Err(yubikey::Error::NotFound) => (),
                            Err(_) => {
                                return Ok(Err(identity::Error::Identity {
                                    index: self.identity_index,
                                    message: fl!(
                                        "plugin-err-yk-opening",
                                        yubikey_serial = self.serial.to_string(),
                                    ),
                                }));
                            }
                        },
                        // We can't communicate with the user.
                        Err(age_core::plugin::Error::Fail) => {
                            return Ok(Err(identity::Error::Identity {
                                index: self.identity_index,
                                message: fl!(
                                    "plugin-err-yk-opening",
                                    yubikey_serial = self.serial.to_string(),
                                ),
                            }));
                        }
                    }

                    // We're going to loop around, meaning that the first attempt failed.
                    // Change the message to indicate this to the user.
                    message = fl!(
                        "plugin-insert-yk-retry",
                        yubikey_serial = self.serial.to_string(),
                    );
                };

                if let Some(yk) = yubikey {
                    yk
                } else {
                    // `confirm` is not available; fall back to `message` with a timeout.
                    if callbacks.message(&message)?.is_err() {
                        return Ok(Err(identity::Error::Identity {
                            index: self.identity_index,
                            message: fl!(
                                "plugin-err-yk-not-found",
                                yubikey_serial = self.serial.to_string(),
                            ),
                        }));
                    }

                    // Start a 15-second timer waiting for the YubiKey to be inserted
                    let start = SystemTime::now();
                    loop {
                        match open_by_serial(self.serial) {
                            Ok(yubikey) => break yubikey,
                            Err(yubikey::Error::NotFound) => (),
                            Err(_) => {
                                return Ok(Err(identity::Error::Identity {
                                    index: self.identity_index,
                                    message: fl!(
                                        "plugin-err-yk-opening",
                                        yubikey_serial = self.serial.to_string(),
                                    ),
                                }));
                            }
                        }

                        match SystemTime::now().duration_since(start) {
                            Ok(end) if end >= FIFTEEN_SECONDS => {
                                return Ok(Err(identity::Error::Identity {
                                    index: self.identity_index,
                                    message: fl!(
                                        "plugin-err-yk-timed-out",
                                        yubikey_serial = self.serial.to_string(),
                                    ),
                                }));
                            }
                            _ => sleep(ONE_SECOND),
                        }
                    }
                }
            }
            Err(_) => {
                return Ok(Err(identity::Error::Identity {
                    index: self.identity_index,
                    message: fl!(
                        "plugin-err-yk-opening",
                        yubikey_serial = self.serial.to_string(),
                    ),
                }));
            }
        };

        // Read the pubkey from the YubiKey slot and check it still matches.
        let (cert, pk) = match Certificate::read(&mut yubikey, SlotId::Retired(self.slot))
            .ok()
            .and_then(|cert| {
                // Validate the certificate and slot binding exactly once before any
                // compatibility conversion or typed binding check.
                let checked = checked_recipient(&mut yubikey, SlotId::Retired(self.slot), &cert)?;
                let recipient = if self.is_legacy() {
                    identify_legacy_recipient(&cert)?
                } else {
                    checked
                };
                self.binding
                    .matches(&recipient)
                    .then_some((cert, recipient))
            }) {
            Some(pk) => pk,
            None => {
                return Ok(Err(identity::Error::Identity {
                    index: self.identity_index,
                    message: fl!("plugin-err-yk-stub-mismatch"),
                }));
            }
        };

        Ok(Ok(Some(Connection {
            yubikey,
            cert,
            pk,
            slot: self.slot,
            identity_index: self.identity_index,
            ml_kem_768_dk: None,
            ml_kem_1024_dk: None,
            hybrid_key_error: None,
            cached_metadata: None,
            last_touch: None,
        })))
    }
}

pub(crate) struct Connection {
    yubikey: YubiKey,
    cert: Certificate,
    pk: Recipient,
    slot: RetiredSlotId,
    identity_index: usize,
    ml_kem_768_dk: Option<mlkem768p256tag::PqPrivateKey>,
    ml_kem_1024_dk: Option<mlkem1024p384tag::PqPrivateKey>,
    /// Why the ML-KEM private key could not be loaded, if that was attempted and failed.
    hybrid_key_error: Option<String>,
    cached_metadata: Option<Metadata>,
    last_touch: Option<Instant>,
}

impl Connection {
    /// Returns the preferred recipient for encrypting to this identity.
    pub(crate) fn recipient(&self) -> &Recipient {
        &self.pk
    }

    pub(crate) fn stub(&self) -> Stub {
        Stub::new(self.yubikey.serial(), self.slot, &self.pk)
    }

    pub(crate) fn ml_kem_768_dk(&mut self) -> Result<&mlkem768p256tag::PqPrivateKey, Error> {
        if self.ml_kem_768_dk.is_none() {
            let recipient = match &self.pk {
                Recipient::MlKem768P256Tag(recipient) => recipient,
                _ => return Err(Error::InvalidPivData),
            };
            match mlkem768p256tag::storage::load_private_key(
                &mut self.yubikey,
                SlotId::Retired(self.slot),
                self.cert.subject_pki(),
                recipient,
                self.cached_metadata.as_ref().and_then(|m| m.pin_policy),
            ) {
                Ok(dk) => self.ml_kem_768_dk = Some(dk),
                Err(e) => {
                    // HPKE can only report that decapsulation failed, so keep the
                    // reason for the plugin to report alongside the stanza.
                    self.hybrid_key_error = e.hybrid_storage_message();
                    return Err(e);
                }
            }
        }
        Ok(self.ml_kem_768_dk.as_ref().unwrap())
    }

    pub(crate) fn ml_kem_1024_dk(&mut self) -> Result<&mlkem1024p384tag::PqPrivateKey, Error> {
        if self.ml_kem_1024_dk.is_none() {
            let recipient = match &self.pk {
                Recipient::MlKem1024P384Tag(recipient) => recipient,
                _ => return Err(Error::InvalidPivData),
            };
            match mlkem1024p384tag::storage::load_private_key(
                &mut self.yubikey,
                SlotId::Retired(self.slot),
                self.cert.subject_pki(),
                recipient,
                self.cached_metadata.as_ref().and_then(|m| m.pin_policy),
            ) {
                Ok(dk) => self.ml_kem_1024_dk = Some(dk),
                Err(e) => {
                    // HPKE can only report that decapsulation failed, so keep the
                    // reason for the plugin to report alongside the stanza.
                    self.hybrid_key_error = e.hybrid_storage_message();
                    return Err(e);
                }
            }
        }
        Ok(self.ml_kem_1024_dk.as_ref().unwrap())
    }

    /// Takes the reason that loading the ML-KEM private key failed, if it did.
    pub(crate) fn take_hybrid_key_error(&mut self) -> Option<String> {
        self.hybrid_key_error.take()
    }

    pub(crate) fn request_pin_if_necessary<E>(
        &mut self,
        callbacks: &mut dyn Callbacks<E>,
    ) -> io::Result<Result<(), identity::Error>> {
        // Check if we can skip requesting a PIN.
        if self.cached_metadata.is_none() {
            let Some(mut metadata) =
                Metadata::extract(&mut self.yubikey, self.slot, &self.cert, true)
            else {
                return Ok(Err(identity::Error::Identity {
                    index: self.identity_index,
                    message: fl!("plugin-err-yk-invalid-pin-policy"),
                }));
            };
            if self.pk.is_hybrid() {
                // Resolve the policies before VERIFY and use them for both prompting and
                // loading the seed. No metadata query should come between VERIFY and ECDH.
                // Certificates describe policy but cannot authorize access.
                match crate::util::slot_policies(
                    &mut self.yubikey,
                    SlotId::Retired(self.slot),
                    (metadata.pin_policy, metadata.touch_policy),
                ) {
                    Ok(policies) => (metadata.pin_policy, metadata.touch_policy) = policies,
                    Err(error) => {
                        return Ok(Err(identity::Error::Identity {
                            index: self.identity_index,
                            message: format!("{:?}", Error::YubiKey(error)),
                        }));
                    }
                }
            }
            self.cached_metadata = Some(metadata);
        }
        match self.cached_metadata.as_ref().and_then(|m| m.pin_policy) {
            Some(PinPolicy::Never) => return Ok(Ok(())),
            Some(PinPolicy::Once) if self.yubikey.verify_pin(&[]).is_ok() => return Ok(Ok(())),
            _ => (),
        }

        // The policy requires a PIN, so request it.
        let pin = match request_pin(
            |prev_error| {
                callbacks.request_secret(&format!(
                    "{}{}{}",
                    prev_error.as_deref().unwrap_or(""),
                    prev_error.as_deref().map(|_| " ").unwrap_or(""),
                    fl!(
                        "plugin-enter-pin",
                        yubikey_serial = self.yubikey.serial().to_string(),
                    )
                ))
            },
            self.yubikey.serial(),
        )? {
            Ok(pin) => pin,
            Err(_) => {
                return Ok(Err(identity::Error::Identity {
                    index: self.identity_index,
                    message: fl!(
                        "plugin-err-pin-required",
                        yubikey_serial = self.yubikey.serial().to_string(),
                    ),
                }));
            }
        };
        if let Err(e) = self.yubikey.verify_pin(pin.expose_secret().as_bytes()) {
            return Ok(Err(identity::Error::Identity {
                index: self.identity_index,
                message: format!("{:?}", Error::YubiKey(e)),
            }));
        }
        Ok(Ok(()))
    }

    pub(crate) fn p256_ecdh(&mut self, epk_bytes: &[u8]) -> Result<yubikey::Buffer, ()> {
        self.ecdh(epk_bytes, AlgorithmId::EccP256)
    }

    pub(crate) fn p384_ecdh(&mut self, epk_bytes: &[u8]) -> Result<yubikey::Buffer, ()> {
        self.ecdh(epk_bytes, AlgorithmId::EccP384)
    }

    fn ecdh(&mut self, epk_bytes: &[u8], algorithm: AlgorithmId) -> Result<yubikey::Buffer, ()> {
        // Reject curve mismatches before any hardware operation.
        if self.pk.algorithm() != algorithm {
            return Err(());
        }
        let expected_len = match algorithm {
            AlgorithmId::EccP256 => 65,
            AlgorithmId::EccP384 => 97,
            _ => return Err(()),
        };
        if epk_bytes.len() != expected_len {
            return Err(());
        }

        // Check if the touch policy requires a touch.
        let needs_touch = match (
            self.cached_metadata.as_ref().and_then(|m| m.touch_policy),
            self.last_touch,
        ) {
            (Some(TouchPolicy::Always), _) | (Some(TouchPolicy::Cached), None) => true,
            (Some(TouchPolicy::Cached), Some(last)) if last.elapsed() >= FIFTEEN_SECONDS => true,
            _ => false,
        };

        let shared_secret = match decrypt_data(
            &mut self.yubikey,
            epk_bytes,
            algorithm,
            SlotId::Retired(self.slot),
        ) {
            Ok(res) => res,
            Err(_) => return Err(()),
        };

        if shared_secret.len() != (expected_len - 1) / 2 {
            return Err(());
        }

        // If we requested a touch and reached here, the user touched the YubiKey.
        if needs_touch
            && let Some(TouchPolicy::Cached) =
                self.cached_metadata.as_ref().and_then(|m| m.touch_policy)
        {
            self.last_touch = Some(Instant::now());
        }

        Ok(shared_secret)
    }

    /// Close this connection without resetting the YubiKey.
    ///
    /// This can be used to preserve the YubiKey's PIN and touch caches.
    pub(crate) fn disconnect_without_reset(self) {
        disconnect_without_reset(self.yubikey);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use yubikey::{Serial, piv::AlgorithmId, piv::RetiredSlotId, piv::SlotAlgorithmId};

    use super::{Stub, StubBinding, metadata_matches, open_with_agent_retry};

    fn sharing_violation() -> yubikey::Error {
        yubikey::Error::PcscError {
            inner: Some(pcsc::Error::SharingViolation),
        }
    }

    #[test]
    fn reconnect_interrupts_agent_again_after_discovery() {
        let agent_holds_card = Cell::new(true);
        let interrupts = Cell::new(0);
        let attempts = Cell::new(0);

        // Model discovery followed by opening the selected reader. Releasing the
        // discovery connection lets the SSH agent reclaim the card before selection.
        for _ in 0..2 {
            let result = open_with_agent_retry(
                || {
                    attempts.set(attempts.get() + 1);
                    if agent_holds_card.get() {
                        Err(sharing_violation())
                    } else {
                        Ok(())
                    }
                },
                || {
                    interrupts.set(interrupts.get() + 1);
                    agent_holds_card.set(false);
                    true
                },
            );
            assert!(result.is_ok());
            agent_holds_card.set(true);
        }
        assert_eq!(interrupts.get(), 2);
        assert_eq!(attempts.get(), 4);
    }

    #[test]
    fn uncontended_connection_does_not_interrupt_agents() {
        assert!(
            open_with_agent_retry(
                || Ok(()),
                || panic!("an uncontended connection should not interrupt agents"),
            )
            .is_ok()
        );
    }

    #[test]
    fn connection_errors_do_not_interrupt_agents() {
        let result = open_with_agent_retry::<()>(
            || Err(yubikey::Error::NotFound),
            || panic!("only sharing violations should interrupt agents"),
        );
        assert!(matches!(result, Err(yubikey::Error::NotFound)));
    }

    #[test]
    fn sharing_violation_without_agent_is_not_retried() {
        let attempts = Cell::new(0);
        let result = open_with_agent_retry::<()>(
            || {
                attempts.set(attempts.get() + 1);
                Err(sharing_violation())
            },
            || false,
        );
        assert!(matches!(
            result,
            Err(yubikey::Error::PcscError {
                inner: Some(pcsc::Error::SharingViolation),
            })
        ));
        assert_eq!(attempts.get(), 1);
    }

    #[test]
    fn failed_connection_retry_is_returned() {
        let attempts = Cell::new(0);
        let interrupts = Cell::new(0);
        let result = open_with_agent_retry::<()>(
            || {
                attempts.set(attempts.get() + 1);
                Err(sharing_violation())
            },
            || {
                interrupts.set(interrupts.get() + 1);
                true
            },
        );
        assert!(matches!(
            result,
            Err(yubikey::Error::PcscError {
                inner: Some(pcsc::Error::SharingViolation),
            })
        ));
        assert_eq!(attempts.get(), 2);
        assert_eq!(interrupts.get(), 1);
    }

    #[test]
    fn only_a_bound_hybrid_entry_counts_as_a_seed() {
        use super::has_hybrid_seed;
        use crate::piv_data::SlotDataClassification::*;

        assert!(has_hybrid_seed(Some(Bound {
            has_hybrid_key: true
        })));
        for classification in [
            None,
            Some(Missing),
            Some(StaleOrUnknown),
            Some(Unusable),
            Some(Bound {
                has_hybrid_key: false,
            }),
        ] {
            assert!(!has_hybrid_seed(classification), "{classification:?}");
        }
    }

    #[test]
    fn metadata_compare_rejects_firmware_mismatches() {
        let expected = [1, 2, 3];
        assert!(
            metadata_matches(
                SlotAlgorithmId::Asymmetric(AlgorithmId::EccP384),
                AlgorithmId::EccP384,
                Some(&expected),
                &expected,
            )
            .unwrap()
        );
        assert!(
            !metadata_matches(
                SlotAlgorithmId::Asymmetric(AlgorithmId::EccP256),
                AlgorithmId::EccP384,
                Some(&expected),
                &expected,
            )
            .unwrap()
        );
        assert!(
            metadata_matches(
                SlotAlgorithmId::Asymmetric(AlgorithmId::EccP256),
                AlgorithmId::EccP256,
                Some(&expected),
                &expected,
            )
            .unwrap()
        );
        assert!(
            !metadata_matches(
                SlotAlgorithmId::PinPuk,
                AlgorithmId::EccP256,
                Some(&expected),
                &expected,
            )
            .unwrap()
        );
        assert!(
            !metadata_matches(
                SlotAlgorithmId::Asymmetric(AlgorithmId::EccP256),
                AlgorithmId::EccP256,
                Some(&[4, 5, 6]),
                &expected,
            )
            .unwrap()
        );
    }

    fn stub(binding: StubBinding) -> Stub {
        Stub {
            serial: Serial::from(42),
            slot: RetiredSlotId::R1,
            binding,
            identity_index: 0,
        }
    }

    #[test]
    fn stub_round_trips_all_wire_formats() {
        let stubs = [
            stub(StubBinding::Legacy([7; 4])),
            stub(StubBinding::Tag([8; 32])),
            stub(StubBinding::TagPq {
                hybrid: [9; 32],
                p256_tag: [10; 4],
            }),
        ];
        let lengths = [9, 38, 42];
        for (stub, length) in stubs.iter().zip(lengths) {
            let encoded = stub.to_bytes();
            assert_eq!(encoded.len(), length);
            match length {
                9 => assert_eq!(encoded[5..], [7; 4]),
                38 => {
                    assert_eq!(encoded[5], 1);
                    assert_eq!(encoded[6..], [8; 32]);
                }
                42 => {
                    assert_eq!(encoded[5], 2);
                    assert_eq!(encoded[6..38], [9; 32]);
                    assert_eq!(encoded[38..], [10; 4]);
                }
                _ => unreachable!(),
            }
            assert_eq!(
                Stub::from_bytes(&encoded, 0),
                Some(Stub {
                    identity_index: 0,
                    ..(*stub).clone()
                })
            );
            assert_eq!(Stub::from_bytes(&encoded[..encoded.len() - 1], 0), None);
        }
    }

    #[test]
    fn stub_requires_exact_lengths() {
        let mut payload = [0; 70];
        payload[4] = RetiredSlotId::R1.into();
        for version in [0, 1, 2, 3, 128, 255] {
            payload[5] = version;
            for len in 0..=payload.len() {
                assert_eq!(
                    Stub::from_bytes(&payload[..len], 0).is_some(),
                    len == 9 || matches!((version, len), (1, 38) | (2, 42) | (128, 38)),
                    "version {version}, length {len}"
                );
            }
        }
    }
}

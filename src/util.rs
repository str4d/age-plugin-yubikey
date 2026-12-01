use std::fmt;
use std::iter;

use base64::{prelude::BASE64_STANDARD_NO_PAD, Engine};
use p256::pkcs8::{AssociatedOid, ObjectIdentifier};
use x509_cert::{
    der::{
        self,
        oid::db::rfc4519::{COMMON_NAME, ORGANIZATIONAL_UNIT_NAME, ORGANIZATION_NAME},
        Decode, Encode,
    },
    ext::{pkix::name::DirectoryString, AsExtension},
};
use yubikey::{
    piv::{RetiredSlotId, SlotId},
    Certificate, PinPolicy, Serial, TouchPolicy, YubiKey,
};

use crate::fl;
use crate::{error::Error, key::Stub, Recipient, BINARY_NAME, USABLE_SLOTS};

pub(crate) const POLICY_EXTENSION_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.3.8");

pub(crate) fn ui_to_slot(slot: u8) -> Result<RetiredSlotId, Error> {
    // Use 1-indexing in the UI for niceness
    USABLE_SLOTS
        .get(slot as usize - 1)
        .cloned()
        .ok_or(Error::InvalidSlot(slot))
}

pub(crate) fn slot_to_ui(slot: &RetiredSlotId) -> u8 {
    // Use 1-indexing in the UI for niceness
    USABLE_SLOTS.iter().position(|s| s == slot).unwrap() as u8 + 1
}

pub(crate) struct UsagePolicies {
    pub(crate) pin: PinPolicy,
    pub(crate) touch: TouchPolicy,
}

type PolicyPair = (Option<PinPolicy>, Option<TouchPolicy>);

impl UsagePolicies {
    fn from_certificate(cert: &x509_cert::Certificate) -> Option<Self> {
        // We store the PIN and touch policies for identities in their certificates
        // using the same certificate extension as PIV attestations.
        // https://developers.yubico.com/PIV/Introduction/PIV_attestation.html
        cert.tbs_certificate
            // TODO: https://github.com/RustCrypto/formats/issues/1491
            .get::<Self>()
            .ok()
            .flatten()
            .map(|(_, policies)| policies)
    }

    fn concrete(self) -> PolicyPair {
        (
            Some(self.pin).filter(|p| *p != PinPolicy::Default),
            Some(self.touch).filter(|p| *p != TouchPolicy::Default),
        )
    }
}

/// Prefer concrete policies reported by the slot. If firmware doesn't provide them,
/// use the policies recorded in the certificate (or just set during generation).
/// Communication and parsing errors are not evidence that a PIN is unnecessary.
pub(crate) fn slot_policies(
    yubikey: &mut YubiKey,
    slot: SlotId,
    fallback: PolicyPair,
) -> yubikey::Result<PolicyPair> {
    resolve_slot_policies(
        yubikey::piv::metadata(yubikey, slot).map(|m| m.policy),
        fallback,
    )
}

fn resolve_slot_policies(
    reported: yubikey::Result<Option<(PinPolicy, TouchPolicy)>>,
    fallback: PolicyPair,
) -> yubikey::Result<PolicyPair> {
    match reported {
        Ok(Some((pin, touch))) => {
            let (pin, touch) = (UsagePolicies { pin, touch }).concrete();
            Ok((pin.or(fallback.0), touch.or(fallback.1)))
        }
        Ok(None) | Err(yubikey::Error::NotSupported) => Ok(fallback),
        Err(e) => Err(e),
    }
}

impl AssociatedOid for UsagePolicies {
    const OID: ObjectIdentifier = POLICY_EXTENSION_OID;
}

impl der::Encode for UsagePolicies {
    fn encoded_len(&self) -> der::Result<der::Length> {
        Ok(der::Length::new(2))
    }

    fn encode(&self, encoder: &mut impl der::Writer) -> der::Result<()> {
        // TODO: https://github.com/RustCrypto/formats/issues/1490
        // Yubico's PIV attestation format stores two raw bytes: PIN policy first, then
        // touch policy. Write only those bytes here; `AsExtension::to_extension` wraps
        // them in the X.509 extnValue OCTET STRING.
        // https://developers.yubico.com/PIV/Introduction/PIV_attestation.html
        encoder.write(&[self.pin.into(), self.touch.into()])
    }
}

impl<'a> der::Decode<'a> for UsagePolicies {
    fn decode<R: der::Reader<'a>>(decoder: &mut R) -> der::Result<Self> {
        // TODO: https://github.com/RustCrypto/formats/issues/1492
        // We should only ever see one of the three concrete values for either policy, but
        // handle unknown values just in case. Decoded policies are only used as metadata;
        // we don't rewrite existing certificates so we don't need round-trip encoding on
        // this type. Treat an unrecognized policy as unknown without discarding the other
        // policy.
        let pin = PinPolicy::try_from(decoder.read_byte()?).unwrap_or(PinPolicy::Default);
        let touch = TouchPolicy::try_from(decoder.read_byte()?).unwrap_or(TouchPolicy::Default);
        Ok(Self { pin, touch })
    }
}

impl AsExtension for UsagePolicies {
    fn critical(
        &self,
        _subject: &x509_cert::name::Name,
        _extensions: &[x509_cert::ext::Extension],
    ) -> bool {
        // TODO: https://github.com/RustCrypto/formats/issues/1490
        false
    }
}

pub(crate) fn pin_policy_from_string(s: String) -> Result<PinPolicy, Error> {
    match s.as_str() {
        "always" => Ok(PinPolicy::Always),
        "once" => Ok(PinPolicy::Once),
        "never" => Ok(PinPolicy::Never),
        _ => Err(Error::InvalidPinPolicy(s)),
    }
}

pub(crate) fn touch_policy_from_string(s: String) -> Result<TouchPolicy, Error> {
    match s.as_str() {
        "always" => Ok(TouchPolicy::Always),
        "cached" => Ok(TouchPolicy::Cached),
        "never" => Ok(TouchPolicy::Never),
        _ => Err(Error::InvalidTouchPolicy(s)),
    }
}

pub(crate) fn pin_policy_to_str(policy: Option<PinPolicy>) -> String {
    match policy {
        Some(PinPolicy::Always) => fl!("pin-policy-always"),
        Some(PinPolicy::Once) => fl!("pin-policy-once"),
        Some(PinPolicy::Never) => fl!("pin-policy-never"),
        _ => fl!("unknown-policy"),
    }
}

pub(crate) fn touch_policy_to_str(policy: Option<TouchPolicy>) -> String {
    match policy {
        Some(TouchPolicy::Always) => fl!("touch-policy-always"),
        Some(TouchPolicy::Cached) => fl!("touch-policy-cached"),
        Some(TouchPolicy::Never) => fl!("touch-policy-never"),
        _ => fl!("unknown-policy"),
    }
}

const MODHEX: &str = "cbdefghijklnrtuv";
pub(crate) fn otp_serial_prefix(serial: Serial) -> String {
    iter::repeat(0)
        .take(4)
        .chain((0..8).rev().map(|i| (serial.0 >> (4 * i)) & 0x0f))
        .map(|i| MODHEX.char_indices().nth(i as usize).unwrap().1)
        .collect()
}

fn directory_string(value: &der::asn1::Any) -> Option<String> {
    match DirectoryString::from_der(&value.to_der().ok()?).ok()? {
        DirectoryString::PrintableString(s) => Some(s.as_str().to_owned()),
        DirectoryString::TeletexString(s) => Some(s.as_str().to_owned()),
        DirectoryString::Utf8String(s) => Some(s),
    }
}

pub(crate) fn extract_name_and_version(
    cert: &x509_cert::Certificate,
    all: bool,
) -> Option<(String, Option<String>)> {
    // Look at Subject Organization to determine if we created this.
    match cert
        .tbs_certificate
        .subject
        // TODO: https://github.com/RustCrypto/formats/issues/1493
        // Replicate `iter_organization` from `x509-parser`, or figure out some
        // other way to reliably access common / predictable parts of a subject. Could
        // maybe gate a getter on a concrete `Profile` (or on a sub-trait)?
        .as_ref()
        .iter()
        .flat_map(|n| n.as_ref().iter().find(|a| a.oid == ORGANIZATION_NAME))
        .next()
    {
        Some(org) if directory_string(&org.value).as_deref() == Some(BINARY_NAME) => {
            // We store the identity name as a Common Name attribute.
            let name = cert
                .tbs_certificate
                .subject
                // TODO: https://github.com/RustCrypto/formats/issues/1493
                .as_ref()
                .iter()
                .flat_map(|n| n.as_ref().iter().find(|a| a.oid == COMMON_NAME))
                .next()
                .and_then(|cn| directory_string(&cn.value))
                .unwrap_or_default(); // TODO: This should always be present.

            // We store the binary version as an Organizational Unit attribute.
            let version = cert
                .tbs_certificate
                .subject
                .as_ref()
                .iter()
                .flat_map(|n| {
                    n.as_ref()
                        .iter()
                        .find(|a| a.oid == ORGANIZATIONAL_UNIT_NAME)
                })
                .next()
                .and_then(|ou| directory_string(&ou.value))
                .unwrap_or_default(); // TODO: This should always be present.

            Some((name, Some(version)))
        }
        _ => {
            // Not one of ours, but we've already filtered for compatibility.
            if !all {
                return None;
            }

            // Display the entire subject.
            let name = cert.tbs_certificate.subject.to_string();

            Some((name, None))
        }
    }
}

pub(crate) struct Metadata {
    serial: Serial,
    slot: RetiredSlotId,
    name: String,
    version: Option<String>,
    created: String,
    pub(crate) pin_policy: Option<PinPolicy>,
    pub(crate) touch_policy: Option<TouchPolicy>,
}

impl Metadata {
    pub(crate) fn extract(
        yubikey: &mut YubiKey,
        slot: RetiredSlotId,
        cert: &Certificate,
        all: bool,
    ) -> Option<Self> {
        Self::extract_with_attestation(yubikey.serial(), slot, cert, all, || {
            let buf = yubikey::piv::attest(yubikey, SlotId::Retired(slot)).ok()?;
            x509_cert::Certificate::from_der(&buf).ok()
        })
    }

    pub(crate) fn extract_with_attestation(
        serial: Serial,
        slot: RetiredSlotId,
        cert: &Certificate,
        all: bool,
        attest: impl FnOnce() -> Option<x509_cert::Certificate>,
    ) -> Option<Self> {
        extract_name_and_version(&cert.cert, all)
            .map(|(name, version)| {
                // Only plugin-generated certificates record the policy we set. For
                // external keys, read the extension from the YubiKey's attestation instead.
                let policies = if version.is_some() {
                    UsagePolicies::from_certificate(&cert.cert)
                } else {
                    // We can extract the PIN and touch policies via an attestation. This
                    // is slow, but the user has asked for all compatible keys, so...
                    attest().as_ref().and_then(UsagePolicies::from_certificate)
                };
                let (pin_policy, touch_policy) =
                    policies.map(UsagePolicies::concrete).unwrap_or_default();
                (name, version, pin_policy, touch_policy)
            })
            .map(|(name, version, pin_policy, touch_policy)| Metadata {
                serial,
                slot,
                name,
                version,
                created: chrono::DateTime::<chrono::Utc>::from(
                    cert.cert
                        .tbs_certificate
                        .validity
                        .not_before
                        .to_system_time(),
                )
                .to_rfc2822(),
                pin_policy,
                touch_policy,
            })
    }

    /// Returns `true` if this identity was generated with an `age-plugin-yubikey` version
    /// before `p256tag` was added (and became the default).
    pub(crate) fn is_pre_p256tag(&self) -> bool {
        is_pre_p256tag_version(self.version.as_deref())
    }
}

pub(crate) fn is_pre_p256tag_version(version: Option<&str>) -> bool {
    version
        .and_then(|version| version.split_once('.'))
        .and_then(|(major, rest)| rest.split_once('.').map(|(minor, _)| (major, minor)))
        .is_some_and(|(major, minor)| {
            // `p256tag` added in v0.6.0
            major == "0" && minor.parse::<u8>().is_ok_and(|minor| minor < 6)
        })
}

impl fmt::Display for Metadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            fl!(
                "yubikey-metadata",
                serial = self.serial.to_string(),
                slot = slot_to_ui(&self.slot),
                name = self.name.as_str(),
                created = self.created.as_str(),
                pin_policy = pin_policy_to_str(self.pin_policy),
                touch_policy = touch_policy_to_str(self.touch_policy),
            )
        )
    }
}

pub(crate) fn print_identity(stub: Stub, recipient: Recipient, metadata: Metadata) {
    let legacy_recipient = recipient.legacy_recipient(&metadata);
    let recipient = recipient.to_string();
    if !console::user_attended() {
        let recipient = recipient.as_str();
        eprintln!("{}", fl!("print-recipient", recipient = recipient));
    }

    let identity = if let Some(legacy_recipient) = legacy_recipient {
        format!(
            "{}\n{stub}",
            fl!("yubikey-legacy-recipient", recipient = legacy_recipient),
        )
    } else {
        stub.to_string()
    };

    println!(
        "{}",
        fl!(
            "yubikey-identity",
            yubikey_metadata = metadata.to_string(),
            recipient = recipient,
            identity = identity,
        )
    );
}

pub(crate) fn base64_arg<A: AsRef<[u8]>, B: AsMut<[u8]>>(arg: &A, mut buf: B) -> Option<B> {
    if arg.as_ref().len() != ((4 * buf.as_mut().len()) + 2) / 3 {
        return None;
    }

    BASE64_STANDARD_NO_PAD
        .decode_slice_unchecked(arg, buf.as_mut())
        .ok()
        .and_then(|len| (len == buf.as_mut().len()).then_some(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_slot_policy_uses_certificate_extension() {
        let certificate = UsagePolicies::from_der(&[1, 3]).unwrap().concrete();
        for reported in [Err(yubikey::Error::NotSupported), Ok(None)] {
            assert_eq!(
                resolve_slot_policies(reported, certificate).unwrap(),
                (Some(PinPolicy::Never), Some(TouchPolicy::Cached))
            );
        }
        assert_eq!(
            resolve_slot_policies(Ok(None), (None, None)).unwrap(),
            (None, None)
        );
        assert!(matches!(
            resolve_slot_policies(Err(yubikey::Error::ParseError), certificate),
            Err(yubikey::Error::ParseError)
        ));
    }

    #[test]
    fn reported_policy_takes_precedence_per_field() {
        let certificate = (Some(PinPolicy::Never), Some(TouchPolicy::Cached));
        for (reported, expected) in [
            (
                (PinPolicy::Always, TouchPolicy::Never),
                (Some(PinPolicy::Always), Some(TouchPolicy::Never)),
            ),
            (
                (PinPolicy::Default, TouchPolicy::Always),
                (Some(PinPolicy::Never), Some(TouchPolicy::Always)),
            ),
            (
                (PinPolicy::Once, TouchPolicy::Default),
                (Some(PinPolicy::Once), Some(TouchPolicy::Cached)),
            ),
        ] {
            assert_eq!(
                resolve_slot_policies(Ok(Some(reported)), certificate).unwrap(),
                expected
            );
        }
    }
}

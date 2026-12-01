use std::fmt;

use age_core::{
    format::{FileKey, Stanza},
    primitives::{bech32_encode_to_fmt, hpke_open, hpke_seal},
    secrecy::{ExposeSecret, zeroize::Zeroize},
};
use base64::{Engine, prelude::BASE64_STANDARD_NO_PAD};
use hpke::{Deserializable, Serializable};
use ml_kem::{KemCore, MlKem768, MlKem768Params};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use typenum::Unsigned;
use x509_cert::spki::SubjectPublicKeyInfoRef;
use yubikey::Certificate;

use crate::{
    key::{self, Connection},
    native::{StanzaVersion, YubiKeyKemPrivateKey, stanza_tag},
    recipient::{TAG_BYTES, static_tag},
    util::base64_arg,
};

pub(super) mod kem;
pub(crate) mod storage;

pub(crate) const PLUGIN_NAME: &str = "tagpq";
const RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age1tagpq");

impl StanzaVersion {
    pub(super) fn mlkem768p256tag_recipient_tag(self) -> &'static str {
        match self {
            Self::V1 => "mlkem768p256tag",
            Self::V2 => "mlkem768p256tagv2",
        }
    }

    pub(super) fn mlkem768p256tag_salt(self) -> &'static str {
        match self {
            Self::V1 => "age-encryption.org/mlkem768p256tag",
            Self::V2 => "age-encryption.org/mlkem768p256tagv2",
        }
    }
}

type Kem = kem::MlKem768P256;
pub(crate) type PqPrivateKey = ml_kem::kem::DecapsulationKey<MlKem768Params>;

pub(crate) fn expand_pq_key(
    seed: &[u8; 64],
) -> (
    <MlKem768 as KemCore>::DecapsulationKey,
    <MlKem768 as KemCore>::EncapsulationKey,
) {
    let mut d = [0; 32];
    let mut z = [0; 32];
    d.copy_from_slice(&seed[..32]);
    z.copy_from_slice(&seed[32..]);

    let (dk_pq, ek_pq) = MlKem768::generate_deterministic(&d.into(), &z.into());

    d.zeroize();
    z.zeroize();

    (dk_pq, ek_pq)
}

/// The non-hybrid tagged age recipient type, designed for hardware keys where decryption
/// potentially requires user presence.
///
/// With knowledge of the recipient, it is possible to check if a stanza was addressed to
/// a specific recipient before attempting decryption. This offers less privacy than the
/// untagged recipient types.
#[derive(Clone, PartialEq)]
pub(crate) struct Recipient(<Kem as hpke::Kem>::PublicKey);

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        bech32_encode_to_fmt(f, RECIPIENT_PREFIX, &self.0.to_bytes())
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self)
    }
}

impl Recipient {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        <Kem as hpke::Kem>::PublicKey::from_bytes(bytes)
            .ok()
            .map(Self)
    }

    pub(crate) fn from_certificate(cert: &Certificate) -> Option<Self> {
        let mut extensions = cert
            .cert
            .tbs_certificate
            .extensions
            .as_ref()?
            .iter()
            .filter(|ext| ext.extn_id == storage::PUBLIC_KEY_EXTENSION_OID);
        let extension = extensions.next()?;
        if !extension.critical || extensions.next().is_some() {
            return None;
        }
        Self::from_spki(
            cert.subject_pki(),
            storage::public_key(extension.extn_value.as_bytes())?,
        )
    }

    pub(crate) fn from_spki(
        spki: SubjectPublicKeyInfoRef<'_>,
        ek_pq: <MlKem768 as KemCore>::EncapsulationKey,
    ) -> Option<Self> {
        // TODO: https://github.com/RustCrypto/formats/issues/1604
        let ek_t = p256::PublicKey::try_from(spki).ok()?;

        Some(Self(kem::PublicKey { ek_pq, ek_t }))
    }

    pub(crate) fn stub_digest(&self) -> [u8; 32] {
        Sha256::digest(self.0.to_bytes()).into()
    }

    pub(crate) fn static_tag(&self) -> [u8; TAG_BYTES] {
        static_tag(self.0.ek_t.to_encoded_point(false).as_bytes())
    }

    pub(super) fn stanza_tag(
        &self,
        enc: &<Kem as hpke::Kem>::EncappedKey,
        version: StanzaVersion,
    ) -> [u8; TAG_BYTES] {
        match version {
            StanzaVersion::V1 => tag(enc, &self.static_tag(), version),
            StanzaVersion::V2 => tag(enc, &Sha256::digest(self.0.to_bytes()), version),
        }
    }

    pub(crate) fn wrap_file_key(&self, file_key: &FileKey) -> RecipientLine {
        let version = StanzaVersion::V2;
        let (enc, ct) = hpke_seal::<Kem, _>(
            &self.0,
            version.mlkem768p256tag_salt().as_bytes(),
            file_key.expose_secret(),
            &mut OsRng,
        );

        RecipientLine {
            version,
            tag: self.stanza_tag(&enc, version),
            enc: Box::new(enc),
            ct,
        }
    }
}

fn tag(
    enc: &<Kem as hpke::Kem>::EncappedKey,
    recipient_hash: &[u8],
    version: StanzaVersion,
) -> [u8; TAG_BYTES] {
    let mut ikm = enc.to_bytes().to_vec();
    ikm.extend_from_slice(recipient_hash);

    stanza_tag(&ikm, version.mlkem768p256tag_salt())
}

#[derive(Clone)]
pub(crate) struct RecipientLine {
    version: StanzaVersion,
    tag: [u8; TAG_BYTES],
    enc: Box<<Kem as hpke::Kem>::EncappedKey>,
    ct: Vec<u8>,
}

impl From<RecipientLine> for Stanza {
    fn from(r: RecipientLine) -> Self {
        Stanza {
            tag: r.version.mlkem768p256tag_recipient_tag().to_owned(),
            args: vec![
                BASE64_STANDARD_NO_PAD.encode(r.tag),
                BASE64_STANDARD_NO_PAD.encode(r.enc.to_bytes()),
            ],
            body: r.ct,
        }
    }
}

impl RecipientLine {
    pub(crate) fn from_stanza(s: Stanza) -> Option<Result<Self, ()>> {
        let version = match s.tag.as_str() {
            "mlkem768p256tag" => StanzaVersion::V1,
            "mlkem768p256tagv2" => StanzaVersion::V2,
            _ => return None,
        };

        let (tag, enc) = match &s.args[..] {
            [encoded_tag, encoded_enc] => (
                base64_arg(encoded_tag, [0; TAG_BYTES]),
                base64_arg(
                    encoded_enc,
                    [0; <kem::EncappedKey as Serializable>::OutputSize::USIZE],
                )
                .and_then(|bytes| {
                    <Kem as hpke::Kem>::EncappedKey::from_bytes(&bytes[..])
                        .ok()
                        .map(Box::new)
                }),
            ),
            _ => (None, None),
        };

        Some(match (tag, enc) {
            (Some(tag), Some(enc)) => Ok(RecipientLine {
                version,
                tag,
                enc,
                ct: s.body,
            }),
            // Anything else indicates a structurally-invalid stanza.
            _ => Err(()),
        })
    }

    pub(crate) fn matches_stub(&self, stub: &key::Stub) -> bool {
        match self.version {
            StanzaVersion::V1 => {
                stub.v2_digest(true).is_some()
                    && self.tag == tag(&self.enc, &stub.short_tag(), self.version)
            }
            StanzaVersion::V2 => stub
                .v2_digest(true)
                .is_some_and(|digest| self.tag == tag(&self.enc, digest, self.version)),
        }
    }

    pub(crate) fn unwrap_file_key(&self, conn: &mut Connection) -> Result<FileKey, ()> {
        self.unwrap_file_key_internal::<kem::YubiKeyMlKem768P256>(&YubiKeyKemPrivateKey::new(conn))
    }

    pub(super) fn unwrap_file_key_internal<
        K: hpke::Kem<EncappedKey = <Kem as hpke::Kem>::EncappedKey>,
    >(
        &self,
        sk_recip: &K::PrivateKey,
    ) -> Result<FileKey, ()> {
        // > The identity implementation [...] MUST check that the body length is exactly
        // > 32 bytes before attempting to decrypt it, to mitigate partitioning oracle
        // > attacks.
        if self.ct.len() != 32 {
            return Err(());
        }

        // A failure to decrypt is fatal, because we assume that we won't
        // encounter 32-bit collisions on the key tag embedded in the header.
        hpke_open::<K>(
            &self.enc,
            sk_recip,
            self.version.mlkem768p256tag_salt().as_bytes(),
            &self.ct,
        )
        .map_err(|_| ())
        .map(|mut pt| {
            FileKey::init_with_mut(|file_key| {
                file_key.copy_from_slice(&pt);
                pt.zeroize();
            })
        })
    }
}

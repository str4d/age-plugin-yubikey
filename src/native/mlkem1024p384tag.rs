//! Experimental plugin recipient, separate from age's native tagpq namespace.
use std::fmt;

use age_core::{
    format::{FileKey, Stanza},
    primitives::{bech32_encode_to_fmt, hpke_open, hpke_seal},
    secrecy::ExposeSecret,
};
use base64::{Engine, prelude::BASE64_STANDARD_NO_PAD};
use hpke::{Deserializable, Serializable};
use ml_kem::{
    Kem as KemCore, MlKem1024,
    kem::{FromSeed, KeyExport},
};
use p384::elliptic_curve::sec1::ToSec1Point;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sha2::{Digest, Sha256};
use typenum::Unsigned;
use x509_cert::spki::SubjectPublicKeyInfoRef;
use yubikey::Certificate;

use crate::{
    key::{self, Connection},
    native::{YubiKeyKemPrivateKey, stanza_tag},
    recipient::{TAG_BYTES, static_tag},
    util::base64_arg,
};

pub(super) mod kem;
pub(crate) mod storage;
#[cfg(test)]
mod tests;

pub(crate) const PLUGIN_NAME: &str = "yubikeypq384";
pub(crate) const IDENTITY_PREFIX: bech32::Hrp =
    bech32::Hrp::parse_unchecked("age-plugin-yubikeypq384-");
const RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age1yubikeypq384");
// Fork-local wire format; deliberately not presented as a native age recipient.
pub(crate) const STANZA_TAG: &str = "mlkem1024p384-v1@age-plugin-yubikey.invalid";
const INFO: &[u8] = b"age-plugin-yubikey/mlkem1024p384/v1";
type Kem = kem::MlKem1024P384;
pub(crate) type PqPrivateKey = ml_kem::DecapsulationKey<MlKem1024>;

pub(crate) fn expand_pq_key(
    seed: &[u8; 64],
) -> (
    <MlKem1024 as KemCore>::DecapsulationKey,
    <MlKem1024 as KemCore>::EncapsulationKey,
) {
    MlKem1024::from_seed(seed.into())
}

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
            .tbs_certificate()
            .extensions()?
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
        ek_pq: <MlKem1024 as KemCore>::EncapsulationKey,
    ) -> Option<Self> {
        let ek_t = p384::PublicKey::try_from(spki).ok()?;
        let mut encoded = ek_pq.to_bytes().to_vec();
        encoded.extend_from_slice(ek_t.to_sec1_point(false).as_bytes());
        Self::from_bytes(&encoded)
    }

    pub(crate) fn stub_digest(&self) -> [u8; 32] {
        Sha256::digest(self.0.to_bytes()).into()
    }

    pub(crate) fn static_tag(&self) -> [u8; TAG_BYTES] {
        static_tag(
            self.0
                .to_bytes()
                .last_chunk::<97>()
                .expect("hybrid public key length"),
        )
    }

    pub(crate) fn wrap_file_key(&self, file_key: &FileKey) -> RecipientLine {
        let (enc, ct) = hpke_seal::<Kem, _>(
            &self.0,
            INFO,
            file_key.expose_secret(),
            &mut UnwrapErr(SysRng),
        );
        RecipientLine {
            tag: tag(&enc, &self.stub_digest()),
            enc: Box::new(enc),
            ct,
        }
    }
}

fn tag(enc: &<Kem as hpke::Kem>::EncappedKey, recipient_hash: &[u8; 32]) -> [u8; TAG_BYTES] {
    let mut ikm = enc.to_bytes().to_vec();
    ikm.extend_from_slice(recipient_hash);
    stanza_tag(&ikm, STANZA_TAG)
}

#[derive(Clone)]
pub(crate) struct RecipientLine {
    tag: [u8; TAG_BYTES],
    enc: Box<<Kem as hpke::Kem>::EncappedKey>,
    ct: Vec<u8>,
}

impl From<RecipientLine> for Stanza {
    fn from(r: RecipientLine) -> Self {
        Stanza {
            tag: STANZA_TAG.to_owned(),
            args: vec![
                BASE64_STANDARD_NO_PAD.encode(r.tag),
                BASE64_STANDARD_NO_PAD.encode(r.enc.to_bytes()),
            ],
            body: r.ct,
        }
    }
}

impl RecipientLine {
    pub(crate) fn from_stanza(s: &Stanza) -> Option<Result<Self, ()>> {
        if s.tag != STANZA_TAG {
            return None;
        }
        let (tag, enc) = match &s.args[..] {
            [encoded_tag, encoded_enc] => (
                base64_arg(encoded_tag, [0; TAG_BYTES]),
                base64_arg(
                    encoded_enc,
                    [0; <kem::EncappedKey as Serializable>::OutputSize::USIZE],
                )
                .and_then(|bytes| {
                    <Kem as hpke::Kem>::EncappedKey::from_bytes(&bytes)
                        .ok()
                        .map(Box::new)
                }),
            ),
            _ => (None, None),
        };
        Some(match (tag, enc, s.body.len()) {
            (Some(tag), Some(enc), 32) => Ok(Self {
                tag,
                enc,
                ct: s.body.clone(),
            }),
            _ => Err(()),
        })
    }

    pub(crate) fn matches_stub(&self, stub: &key::Stub) -> bool {
        stub.p384_digest()
            .is_some_and(|digest| self.tag == tag(&self.enc, digest))
    }

    pub(crate) fn unwrap_file_key(&self, conn: &mut Connection) -> Result<FileKey, ()> {
        self.unwrap_file_key_internal::<kem::YubiKeyMlKem1024P384>(&YubiKeyKemPrivateKey::new(conn))
    }

    fn unwrap_file_key_internal<K: hpke::Kem<EncappedKey = <Kem as hpke::Kem>::EncappedKey>>(
        &self,
        sk: &K::PrivateKey,
    ) -> Result<FileKey, ()> {
        if self.ct.len() != 32 {
            return Err(());
        }
        hpke_open::<K>(&self.enc, sk, INFO, &self.ct)
            .map_err(|_| ())
            .map(|pt| {
                FileKey::init_with_mut(|file_key| file_key.copy_from_slice(pt.expose_secret()))
            })
    }
}

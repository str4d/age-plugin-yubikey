use std::fmt;
use std::marker::PhantomData;

use age_core::{
    format::{FileKey, Stanza},
    primitives::{bech32_encode_to_fmt, hpke_open, hpke_seal},
    secrecy::{ExposeSecret, zeroize::Zeroize},
};
use base64::{Engine, prelude::BASE64_STANDARD_NO_PAD};
use hpke::{Deserializable, Serializable};
use p256::{
    EncodedPoint,
    elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint},
};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x509_cert::spki::SubjectPublicKeyInfoRef;
use yubikey::Certificate;

use super::{StanzaVersion, YubiKeyKemPrivateKey, stanza_tag};
use crate::{
    key::{self, Connection},
    recipient::static_tag,
    util::base64_arg,
};

pub(crate) const PLUGIN_NAME: &str = "tag";
const RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age1tag");

impl StanzaVersion {
    pub(super) fn p256tag_recipient_tag(self) -> &'static str {
        match self {
            Self::V1 => "p256tag",
            Self::V2 => "p256tagv2",
        }
    }

    pub(super) fn p256tag_salt(self) -> &'static str {
        match self {
            Self::V1 => "age-encryption.org/p256tag",
            Self::V2 => "age-encryption.org/p256tagv2",
        }
    }
}

const TAG_BYTES: usize = 4;
/// Per [RFC 9180 section 7.1.1]:
/// > For P-256, P-384, and P-521, the `SerializePublicKey()` function of the KEM performs
/// > the uncompressed Elliptic-Curve-Point-to-Octet-String conversion according to [SECG].
///
/// [RFC 9180 section 7.1.1]: https://www.rfc-editor.org/rfc/rfc9180.html#section-7.1.1
/// [SECG]: https://secg.org/sec1-v2.pdf
const ENC_BYTES: usize = 65;

type Kem = hpke::kem::DhP256HkdfSha256;

/// The non-hybrid tagged age recipient type, designed for hardware keys where decryption
/// potentially requires user presence.
///
/// With knowledge of the recipient, it is possible to check if a stanza was addressed to
/// a specific recipient before attempting decryption. This offers less privacy than the
/// untagged recipient types.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Recipient {
    /// Compressed encoding of the recipient public key.
    compressed: EncodedPoint,
    /// Cached in-memory representation, for HPKE.
    pk_recip: <Kem as hpke::Kem>::PublicKey,
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        bech32_encode_to_fmt(f, RECIPIENT_PREFIX, self.compressed.as_bytes())
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self)
    }
}

impl Recipient {
    /// Attempts to parse a valid p256tag recipient from its compressed SEC-1 byte encoding.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let encoded = p256::EncodedPoint::from_bytes(bytes).ok()?;
        if !encoded.is_compressed() {
            return None;
        }

        let point = p256::PublicKey::from_encoded_point(&encoded).into_option()?;

        let pk_recip =
            <Kem as hpke::Kem>::PublicKey::from_bytes(point.to_encoded_point(false).as_bytes())
                .expect("valid");

        Some(Self {
            compressed: encoded,
            pk_recip,
        })
    }

    pub(crate) fn from_certificate(cert: &Certificate) -> Option<Self> {
        Self::from_spki(cert.subject_pki())
    }

    pub(crate) fn from_spki(spki: SubjectPublicKeyInfoRef<'_>) -> Option<Self> {
        // Check that the certificate encoding is uncompressed.
        let pk_recip =
            <Kem as hpke::Kem>::PublicKey::from_bytes(spki.subject_public_key.as_bytes()?).ok()?;

        // TODO: https://github.com/RustCrypto/formats/issues/1604
        let point = p256::PublicKey::try_from(spki).ok()?;
        let compressed = point.to_encoded_point(true);

        Some(Self {
            compressed,
            pk_recip,
        })
    }

    /// Returns the compressed SEC-1 encoding of this recipient.
    pub(crate) fn to_compressed(&self) -> p256::EncodedPoint {
        self.compressed
    }

    pub(crate) fn stub_digest(&self) -> [u8; 32] {
        Sha256::digest(self.compressed.as_bytes()).into()
    }

    pub(crate) fn static_tag(&self) -> [u8; TAG_BYTES] {
        static_tag(self.compressed.as_bytes())
    }

    pub(super) fn stanza_tag(
        &self,
        enc: &<Kem as hpke::Kem>::EncappedKey,
        version: StanzaVersion,
    ) -> [u8; TAG_BYTES] {
        match version {
            StanzaVersion::V1 => tag(enc, &self.static_tag(), version),
            StanzaVersion::V2 => tag(enc, &Sha256::digest(self.compressed.as_bytes()), version),
        }
    }

    pub(crate) fn wrap_file_key(&self, file_key: &FileKey) -> RecipientLine {
        let version = StanzaVersion::V2;
        let (enc, ct) = hpke_seal::<Kem, _>(
            &self.pk_recip,
            version.p256tag_salt().as_bytes(),
            file_key.expose_secret(),
            &mut OsRng,
        );

        RecipientLine {
            version,
            tag: self.stanza_tag(&enc, version),
            enc,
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

    stanza_tag(&ikm, version.p256tag_salt())
}

#[derive(Clone)]
pub(crate) struct RecipientLine {
    version: StanzaVersion,
    tag: [u8; TAG_BYTES],
    enc: <Kem as hpke::Kem>::EncappedKey,
    ct: Vec<u8>,
}

impl From<RecipientLine> for Stanza {
    fn from(r: RecipientLine) -> Self {
        Stanza {
            tag: r.version.p256tag_recipient_tag().to_owned(),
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
        let version = match s.tag.as_str() {
            "p256tag" => StanzaVersion::V1,
            "p256tagv2" => StanzaVersion::V2,
            _ => return None,
        };

        let (tag, enc) = match &s.args[..] {
            [encoded_tag, encoded_enc] => (
                base64_arg(encoded_tag, [0; TAG_BYTES]),
                base64_arg(encoded_enc, [0; ENC_BYTES])
                    .and_then(|bytes| <Kem as hpke::Kem>::EncappedKey::from_bytes(&bytes[..]).ok()),
            ),
            _ => (None, None),
        };

        Some(match (tag, enc) {
            (Some(tag), Some(epk_bytes)) => Ok(RecipientLine {
                version,
                tag,
                enc: epk_bytes,
                ct: s.body.clone(),
            }),
            // Anything else indicates a structurally-invalid stanza.
            _ => Err(()),
        })
    }

    pub(crate) fn matches_stub(&self, stub: &key::Stub) -> bool {
        match self.version {
            StanzaVersion::V1 => {
                stub.v2_digest(false).is_some()
                    && self.tag == tag(&self.enc, &stub.short_tag(), self.version)
            }
            StanzaVersion::V2 => stub
                .v2_digest(false)
                .is_some_and(|digest| self.tag == tag(&self.enc, digest, self.version)),
        }
    }

    pub(crate) fn unwrap_file_key(&self, conn: &mut Connection) -> Result<FileKey, ()> {
        self.unwrap_file_key_internal::<YubiKeyDhP256HkdfSha256>(&YubiKeyKemPrivateKey::new(conn))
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
            self.version.p256tag_salt().as_bytes(),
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

/// A decap-only version of [`Kem`] where the private key is stored on a YubiKey.
struct YubiKeyDhP256HkdfSha256<'a>(PhantomData<&'a ()>);

impl<'a> hpke::Kem for YubiKeyDhP256HkdfSha256<'a> {
    type PublicKey = <Kem as hpke::Kem>::PublicKey;
    type PrivateKey = YubiKeyKemPrivateKey<'a, Kem>;

    fn sk_to_pk(_: &Self::PrivateKey) -> Self::PublicKey {
        unreachable!("Never called")
    }

    type EncappedKey = <Kem as hpke::Kem>::EncappedKey;
    type NSecret = <Kem as hpke::Kem>::NSecret;
    const KEM_ID: u16 = <Kem as hpke::Kem>::KEM_ID;

    fn derive_keypair(_: &[u8]) -> (Self::PrivateKey, Self::PublicKey) {
        unreachable!("Never called")
    }

    fn decap(
        sk_recip: &Self::PrivateKey,
        pk_sender_id: Option<&Self::PublicKey>,
        encapped_key: &Self::EncappedKey,
    ) -> Result<hpke::kem::SharedSecret<Self>, hpke::HpkeError> {
        let mut sk_recip = sk_recip.conn.write().unwrap();

        // Put together the binding context used for all KDF operations
        let suite_id = b"KEM\x00\x10";

        // Compute the shared secret from the ephemeral inputs
        let kex_res_eph = sk_recip
            .p256_ecdh(&encapped_key.to_bytes())
            .map_err(|_| hpke::HpkeError::DecapError)?;

        // Compute the sender's pubkey from their privkey
        let pk_recip = match sk_recip.recipient() {
            crate::recipient::Recipient::P256Tag(recipient) => &recipient.pk_recip,
            _ => panic!("should have been filtered out earlier"),
        };

        assert!(pk_sender_id.is_none());

        // kem_context = encapped_key || pk_recip || pk_sender_id
        let kem_context = [encapped_key.to_bytes(), pk_recip.to_bytes()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();

        // The "unauthed shared secret" is derived from just the KEX of the ephemeral
        // input with the recipient pubkey. The HKDF-Expand call only errors if the
        // output values are 255x the digest size of the hash function. Since these
        // values are fixed at compile time, we don't worry about it.
        let mut shared_secret = <hpke::kem::SharedSecret<Self> as Default>::default();
        hpke::kdf::extract_and_expand::<hpke::kdf::HkdfSha256>(
            &kex_res_eph,
            suite_id,
            &kem_context,
            &mut shared_secret.0,
        )
        .expect("shared secret is way too big");
        Ok(shared_secret)
    }

    fn encap<R: rand::CryptoRng + rand::RngCore>(
        _: &Self::PublicKey,
        _: Option<(&Self::PrivateKey, &Self::PublicKey)>,
        _: &mut R,
    ) -> Result<(hpke::kem::SharedSecret<Self>, Self::EncappedKey), hpke::HpkeError> {
        unreachable!("Never called")
    }
}

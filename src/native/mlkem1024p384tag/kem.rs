use std::marker::PhantomData;

#[cfg(test)]
mod tests;

use crate::native::YubiKeyKemPrivateKey;
use hpke::{HpkeError, Serializable, kem::SharedSecret};
use ml_kem::kem::Decapsulate;
use sha3::{
    Sha3_256,
    digest::{FixedOutput, Update},
};

const LABEL: &[u8] = b"MLKEM1024-P384";
const KEM_NCT: usize = 1568;
const KEM_NEK: usize = 1568;

pub(in crate::native) use hpke::kem::MlKem1024P384;
pub(in crate::native) type EncappedKey = <MlKem1024P384 as hpke::Kem>::EncappedKey;

fn hybrid_secret(ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], ek_t: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::default();
    h.update(ss_pq);
    h.update(ss_t);
    h.update(ct_t);
    h.update(ek_t);
    h.update(LABEL);
    h.finalize_fixed().into()
}

/// A decap-only version of [`MlKem1024P384`] where the private key is stored on a YubiKey.
pub(in crate::native) struct YubiKeyMlKem1024P384<'a>(PhantomData<&'a ()>);

impl<'a> hpke::Kem for YubiKeyMlKem1024P384<'a> {
    type PublicKey = <MlKem1024P384 as hpke::Kem>::PublicKey;
    type PrivateKey = YubiKeyKemPrivateKey<'a, MlKem1024P384>;

    fn sk_to_pk(_: &Self::PrivateKey) -> Self::PublicKey {
        unreachable!("Never called")
    }

    type EncappedKey = <MlKem1024P384 as hpke::Kem>::EncappedKey;
    type NSecret = <MlKem1024P384 as hpke::Kem>::NSecret;
    const KEM_ID: u16 = <MlKem1024P384 as hpke::Kem>::KEM_ID;

    fn derive_keypair(_: &[u8]) -> (Self::PrivateKey, Self::PublicKey) {
        unreachable!("Never called")
    }

    fn decap(
        sk_recip: &Self::PrivateKey,
        pk_sender_id: Option<&Self::PublicKey>,
        encapped_key: &Self::EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        assert!(pk_sender_id.is_none());

        let mut sk_recip = sk_recip.conn.write().unwrap();
        let ek_bytes = match sk_recip.recipient() {
            crate::recipient::Recipient::MlKem1024P384Tag(recipient) => recipient.0.to_bytes(),
            _ => return Err(HpkeError::DecapError),
        };

        // Both upstream types use concat(ML-KEM component, uncompressed P-384 point).
        // Decode through bytes so this adapter does not depend on upstream private fields.
        let ek_t = &ek_bytes[KEM_NEK..];
        let enc_bytes = encapped_key.to_bytes();
        let (ct_pq, ct_t) = enc_bytes.split_at(KEM_NCT);

        // PIN-always authorization must be used by the private-key operation before
        // reading the PIN-protected sealing key from the Iris object.
        let ss_t = sk_recip
            .p384_ecdh(ct_t)
            .map_err(|()| HpkeError::DecapError)?;
        let ss_pq = sk_recip
            .ml_kem_1024_dk()
            .map_err(|_| HpkeError::DecapError)?
            .decapsulate(ct_pq.try_into().expect("ML-KEM ciphertext length"));

        Ok(SharedSecret(
            hybrid_secret(&ss_pq, &ss_t, ct_t, ek_t).into(),
        ))
    }

    fn encap_with_rng(
        _: &Self::PublicKey,
        _: Option<(&Self::PrivateKey, &Self::PublicKey)>,
        _: &mut impl hpke::rand_core::CryptoRng,
    ) -> Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        unreachable!("Never called")
    }
}

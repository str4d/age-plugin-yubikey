use std::marker::PhantomData;

use crate::native::YubiKeyKemPrivateKey;
use hpke::{HpkeError, Serializable, kem::SharedSecret};
use ml_kem::kem::Decapsulate;
use sha3::{
    Sha3_256,
    digest::{FixedOutput, Update},
};

const LABEL: &[u8] = b"MLKEM768-P256";
const KEM_NCT: usize = 1088;
const KEM_NEK: usize = 1184;

pub(in crate::native) use hpke::kem::MlKem768P256;
pub(in crate::native) type EncappedKey = <MlKem768P256 as hpke::Kem>::EncappedKey;

fn hybrid_secret(ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], ek_t: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::default();
    h.update(ss_pq);
    h.update(ss_t);
    h.update(ct_t);
    h.update(ek_t);
    h.update(LABEL);
    h.finalize_fixed().into()
}

/// A decap-only version of [`MlKem768P256`] where the private key is stored on a YubiKey.
pub(in crate::native) struct YubiKeyMlKem768P256<'a>(PhantomData<&'a ()>);

impl<'a> hpke::Kem for YubiKeyMlKem768P256<'a> {
    type PublicKey = <MlKem768P256 as hpke::Kem>::PublicKey;
    type PrivateKey = YubiKeyKemPrivateKey<'a, MlKem768P256>;

    fn sk_to_pk(_: &Self::PrivateKey) -> Self::PublicKey {
        unreachable!("Never called")
    }

    type EncappedKey = <MlKem768P256 as hpke::Kem>::EncappedKey;
    type NSecret = <MlKem768P256 as hpke::Kem>::NSecret;
    const KEM_ID: u16 = <MlKem768P256 as hpke::Kem>::KEM_ID;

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
            crate::recipient::Recipient::MlKem768P256Tag(recipient) => recipient.0.to_bytes(),
            _ => return Err(HpkeError::DecapError),
        };

        // Both upstream types use concat(ML-KEM component, uncompressed P-256 point).
        // Decode through bytes so this adapter does not depend on upstream private fields.
        let ek_t = &ek_bytes[KEM_NEK..];
        let enc_bytes = encapped_key.to_bytes();
        let (ct_pq, ct_t) = enc_bytes.split_at(KEM_NCT);

        // PIN-always authorization must be used by the private-key operation before
        // reading the PIN-protected sealing key from the Iris object.
        let ss_t = sk_recip
            .p256_ecdh(ct_t)
            .map_err(|()| HpkeError::DecapError)?;
        let ss_pq = sk_recip
            .ml_kem_768_dk()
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

#[cfg(test)]
mod test_vectors;

#[cfg(test)]
mod tests {
    use hpke::{Deserializable, Kem, Serializable, rand_core};

    use super::{EncappedKey, MlKem768P256, test_vectors::TEST_VECTORS};

    struct FakeCsprng<'a> {
        bytes: &'a [u8],
    }

    impl rand_core::TryRng for FakeCsprng<'_> {
        type Error = std::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut bytes = [0; 4];
            self.try_fill_bytes(&mut bytes)?;
            Ok(u32::from_le_bytes(bytes))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut bytes = [0; 8];
            self.try_fill_bytes(&mut bytes)?;
            Ok(u64::from_le_bytes(bytes))
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            let (taken, rest) = self.bytes.split_at(dest.len());
            dest.copy_from_slice(taken);
            self.bytes = rest;
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for FakeCsprng<'_> {}

    #[test]
    fn noncanonical_public_key_is_rejected() {
        let mut encoded = TEST_VECTORS[0].ek.to_vec();
        // Add q to the first ML-KEM coefficient without changing its value modulo q.
        encoded[..2].copy_from_slice(&[0x3e, 0x0d]);
        assert!(super::super::Recipient::from_bytes(&encoded).is_none());
    }

    #[test]
    fn test_vectors() {
        for tv in TEST_VECTORS {
            let dk = <MlKem768P256 as Kem>::PrivateKey::from_bytes(&tv.dk).unwrap();
            let ek = <MlKem768P256 as Kem>::PublicKey::from_bytes(tv.ek).unwrap();
            assert_eq!(MlKem768P256::sk_to_pk(&dk).to_bytes().as_slice(), tv.ek);

            let mut csprng = FakeCsprng {
                bytes: &tv.randomness,
            };
            let (ss, ct) = MlKem768P256::encap_with_rng(&ek, None, &mut csprng).unwrap();
            assert_eq!(ss.0.as_slice(), tv.ss.as_slice());
            assert_eq!(ct.to_bytes().as_slice(), tv.ct);

            // Exercise the same split-key decapsulation as the hardware adapter,
            // substituting software ECDH for the token operation.
            let (ct_pq, ct_t) = tv.ct.split_at(super::KEM_NCT);
            let dk_t = p256::SecretKey::from_slice(&tv.dk_t).unwrap();
            let pk_t = p256::PublicKey::from_sec1_bytes(ct_t).unwrap();
            let ss_t = p256::ecdh::diffie_hellman(dk_t.to_nonzero_scalar(), pk_t.as_affine());
            let (dk_pq, _) = super::super::expand_pq_key(&tv.dk_pq);
            let ss_pq = ml_kem::kem::Decapsulate::decapsulate(&dk_pq, ct_pq.try_into().unwrap());
            assert_eq!(
                super::hybrid_secret(
                    &ss_pq,
                    ss_t.raw_secret_bytes(),
                    ct_t,
                    &tv.ek[super::KEM_NEK..]
                ),
                tv.ss
            );

            let enc = EncappedKey::from_bytes(tv.ct).unwrap();
            let ss = MlKem768P256::decap(&dk, None, &enc).unwrap();
            assert_eq!(ss.0.as_slice(), tv.ss.as_slice());
        }
    }
}

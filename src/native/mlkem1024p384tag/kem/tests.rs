use super::*;
use hpke::{Deserializable, Kem, rand_core};
use std::collections::HashMap;

struct VectorRng<'a>(&'a [u8]);
impl rand_core::TryRng for VectorRng<'_> {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        let (head, tail) = self.0.split_at(out.len());
        out.copy_from_slice(head);
        self.0 = tail;
        Ok(())
    }
}
impl rand_core::TryCryptoRng for VectorRng<'_> {}

#[test]
fn ietf_vectors_match_upstream_and_split_hardware_adapter() {
    let mut count = 0;
    for block in include_str!("vectors.txt")
        .split("\n\n")
        .filter(|b| b.starts_with("seed="))
    {
        let v: HashMap<_, _> = block
            .lines()
            .map(|l| {
                let (k, v) = l.split_once('=').unwrap();
                (k, hex::decode(v).unwrap())
            })
            .collect();
        let sk = <MlKem1024P384 as Kem>::PrivateKey::from_bytes(&v["decapsulation_key"]).unwrap();
        let pk = <MlKem1024P384 as Kem>::PublicKey::from_bytes(&v["encapsulation_key"]).unwrap();
        assert_eq!(
            MlKem1024P384::sk_to_pk(&sk).to_bytes().as_slice(),
            &v["encapsulation_key"]
        );
        let (ss, ct) =
            MlKem1024P384::encap_with_rng(&pk, None, &mut VectorRng(&v["randomness"])).unwrap();
        assert_eq!(ct.to_bytes().as_slice(), &v["ciphertext"]);
        assert_eq!(ss.0.as_slice(), &v["shared_secret"]);
        assert_eq!(
            MlKem1024P384::decap(&sk, None, &ct).unwrap().0.as_slice(),
            &v["shared_secret"]
        );

        // Same component ordering, ML-KEM seed expansion, and combiner as the token
        // adapter, with only the PIV ECDH operation substituted by software.
        let (ct_pq, ct_t) = v["ciphertext"].split_at(KEM_NCT);
        let ec_sk = p384::SecretKey::from_slice(&v["decapsulation_key_t"]).unwrap();
        let ec_pk = p384::PublicKey::from_sec1_bytes(ct_t).unwrap();
        let ss_t = p384::ecdh::diffie_hellman(ec_sk.to_nonzero_scalar(), ec_pk.as_affine());
        let (pq_sk, _) =
            super::super::expand_pq_key(v["decapsulation_key_pq"].as_slice().try_into().unwrap());
        let ss_pq = pq_sk.decapsulate(ct_pq.try_into().unwrap());
        assert_eq!(
            hybrid_secret(
                &ss_pq,
                ss_t.raw_secret_bytes(),
                ct_t,
                &v["encapsulation_key"][KEM_NEK..]
            )
            .as_slice(),
            &v["shared_secret"]
        );
        count += 1;
    }
    assert_eq!(count, 10);
}

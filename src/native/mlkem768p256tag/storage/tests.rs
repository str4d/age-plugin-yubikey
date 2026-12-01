use ml_kem::EncodedSizeUser;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::EncodePublicKey;
use x509_cert::{der::Decode, spki::SubjectPublicKeyInfoRef};

use super::{
    expand_pq_key, p256_spki, private_key, public_key, public_key_der, Recipient, PRIVATE_PREFIX,
    PUBLIC_PREFIX,
};

fn recipient(seed: &[u8; 64]) -> Recipient {
    let (_, ek_pq) = expand_pq_key(seed);
    let sk = p256::SecretKey::from_slice(&[1; 32]).unwrap();
    let der = sk.public_key().to_public_key_der().unwrap();
    Recipient::from_spki(
        SubjectPublicKeyInfoRef::from_der(der.as_bytes()).unwrap(),
        ek_pq,
    )
    .unwrap()
}

#[test]
fn public_spki_has_expected_algorithm_and_raw_key() {
    let recipient = recipient(&[7; 64]);
    let der = public_key_der(&recipient);
    assert_eq!(der.len(), 1206);
    let parsed = SubjectPublicKeyInfoRef::from_der(&der).unwrap();
    assert_eq!(parsed.algorithm.oid.to_string(), "2.16.840.1.101.3.4.4.2");
    assert!(parsed.algorithm.parameters.is_none());
    assert_eq!(parsed.subject_public_key.unused_bits(), 0);
    assert_eq!(
        parsed.subject_public_key.as_bytes().unwrap(),
        recipient.0.ek_pq.as_bytes().as_slice()
    );
    assert_eq!(public_key(&der).unwrap(), recipient.0.ek_pq);
    for len in 0..der.len() {
        assert!(public_key(&der[..len]).is_none());
    }
    let mut trailing = der.clone();
    trailing.push(0);
    assert!(public_key(&trailing).is_none());
    let mut noncanonical = der;
    noncanonical[PUBLIC_PREFIX.len()] = 0xff;
    noncanonical[PUBLIC_PREFIX.len() + 1] |= 0x0f;
    assert!(public_key(&noncanonical).is_none());
}

#[test]
fn seed_only_private_key_matches_certificate_public_key() {
    let seed = [7; 64];
    let recipient = recipient(&seed);
    let encoded = [PRIVATE_PREFIX, seed.as_slice()].concat();
    assert_eq!(encoded.len(), 86);
    // The fixed DER prefix pins OneAsymmetricKey v1, the ML-KEM-768 OID,
    // absent parameters, and the IMPLICIT [0] seed choice.
    assert_eq!(
        hex::encode(&encoded[..22]),
        "3054020100300b060960864801650304040204428040"
    );
    let key = private_key(&encoded, &recipient).unwrap();
    assert_eq!(key.encapsulation_key(), &recipient.0.ek_pq);
    assert!(private_key(&encoded, &self::recipient(&[8; 64])).is_err());
    for len in 0..encoded.len() {
        assert!(private_key(&encoded[..len], &recipient).is_err());
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(private_key(&trailing, &recipient).is_err());
    let mut wrong_oid = encoded;
    wrong_oid[17] = 3;
    assert!(private_key(&wrong_oid, &recipient).is_err());
}

#[test]
fn private_key_rejects_pkcs8_attributes() {
    use x509_cert::der::{asn1::AnyRef, Encode, Tag};

    let seed = [7; 64];
    let recipient = recipient(&seed);
    // [0] IMPLICIT Attributes containing a PKCS#9 localKeyId with a 32-byte value.
    // This makes the outer SEQUENCE long enough to require a long-form DER length.
    let mut attributes = hex::decode("a031302f06092a864886f70d01091531220420").unwrap();
    attributes.extend_from_slice(&[0x55; 32]);
    let content = [&PRIVATE_PREFIX[2..], seed.as_slice(), attributes.as_slice()].concat();
    let encoded = AnyRef::new(Tag::Sequence, &content)
        .unwrap()
        .to_der()
        .unwrap();
    assert!(private_key(&encoded, &recipient).is_err());
}

#[test]
fn pin_policy_sealing_requirements() {
    use yubikey::PinPolicy;

    assert!(!super::requires_sealed(Some(PinPolicy::Never)));
    for policy in [
        None,
        Some(PinPolicy::Default),
        Some(PinPolicy::Once),
        Some(PinPolicy::Always),
    ] {
        assert!(super::requires_sealed(policy));
    }
}

#[test]
fn binding_spki_is_normalized_to_uncompressed_p256() {
    let sk = p256::SecretKey::from_slice(&[1; 32]).unwrap();
    let public = sk.public_key();
    let der = public.to_public_key_der().unwrap();
    let spki = SubjectPublicKeyInfoRef::from_der(der.as_bytes()).unwrap();
    let point = public.to_encoded_point(true);
    let compressed_spki = SubjectPublicKeyInfoRef {
        algorithm: spki.algorithm,
        subject_public_key: x509_cert::der::asn1::BitStringRef::from_bytes(point.as_bytes())
            .unwrap(),
    };
    let normalized = p256_spki(compressed_spki).unwrap();
    assert_eq!(normalized, p256_spki(spki).unwrap());
    let spki = SubjectPublicKeyInfoRef::from_der(&normalized).unwrap();
    assert_eq!(spki.algorithm.oid.to_string(), "1.2.840.10045.2.1");
    assert_eq!(
        spki.subject_public_key.as_bytes().unwrap(),
        public.to_encoded_point(false).as_bytes()
    );
}

#[test]
fn private_key_failures_are_reported_as_an_invalid_hybrid_key() {
    use crate::error::Error;

    let seed = [7; 64];
    let recipient = recipient(&seed);
    let encoded = [PRIVATE_PREFIX, seed.as_slice()].concat();
    assert!(private_key(&encoded, &recipient).is_ok());

    // A well-formed key that does not derive the certificate's public key.
    assert!(matches!(
        private_key(&encoded, &self::recipient(&[8; 64])),
        Err(Error::HybridKeyInvalid)
    ));
    // Malformed encodings.
    for bytes in [&[][..], &encoded[..encoded.len() - 1], &seed[..]] {
        assert!(matches!(
            private_key(bytes, &recipient),
            Err(Error::HybridKeyInvalid)
        ));
    }
}

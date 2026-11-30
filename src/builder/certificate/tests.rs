use p256::pkcs8::EncodePublicKey;
use x509_cert::{
    certificate::{TbsCertificate, Version},
    der::{
        asn1::{BitString, OctetString},
        referenced::OwnedToRef,
        Decode, Encode,
    },
    ext::{AsExtension, Extension},
    serial_number::SerialNumber,
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
    time::{Time, Validity},
};
use yubikey::{Certificate, PinPolicy, TouchPolicy};

use super::{subject, RawExtension};
use crate::{
    key::identify_recipient,
    native::mlkem768p256tag,
    util::{self, UsagePolicies},
};

fn certificate(extensions: Vec<Extension>) -> Certificate {
    let public = p256::SecretKey::from_slice(&[1; 32])
        .unwrap()
        .public_key()
        .to_public_key_der()
        .unwrap();
    let algorithm = AlgorithmIdentifierOwned {
        oid: "1.2.840.10045.4.3.2".parse().unwrap(),
        parameters: None,
    };
    let subject = subject("test, name+✨").unwrap();
    Certificate {
        cert: x509_cert::Certificate {
            tbs_certificate: TbsCertificate {
                version: Version::V3,
                serial_number: SerialNumber::new(&[1]).unwrap(),
                signature: algorithm.clone(),
                issuer: subject.clone(),
                validity: Validity {
                    not_before: Time::try_from(
                        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
                    )
                    .unwrap(),
                    not_after: Time::INFINITY,
                },
                subject,
                subject_public_key_info: SubjectPublicKeyInfoOwned::from_der(public.as_bytes())
                    .unwrap(),
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: Some(extensions),
            },
            signature_algorithm: algorithm,
            signature: BitString::from_bytes(&[]).unwrap(),
        },
    }
}

#[test]
fn hybrid_seed_extension_survives_new_certificate_api() {
    let seed = [7; 64];
    let extension = mlkem768p256tag::encode_ml_kem_768_seed(&seed);
    let encoded = RawExtension(&extension)
        .to_extension(&subject("test").unwrap(), &[])
        .unwrap();
    assert_eq!(encoded, extension);
    assert_eq!(
        extension.extn_value.as_bytes(),
        [&[0x04, 0x40][..], &seed].concat()
    );
    let cert = certificate(vec![extension]);
    let der = cert.cert.to_der().unwrap();
    let cert = Certificate::from_bytes(der).unwrap();
    assert_eq!(
        mlkem768p256tag::extract_ml_kem_768_seed(&cert).unwrap(),
        seed
    );
    let (recipient, _) = mlkem768p256tag::Recipient::from_certificate(&cert).unwrap();
    let (_, ek) = mlkem768p256tag::expand_pq_key(&seed);
    let expected = mlkem768p256tag::Recipient::from_spki(
        cert.cert
            .tbs_certificate
            .subject_public_key_info
            .owned_to_ref(),
        ek,
    )
    .unwrap();
    assert_eq!(recipient, expected);
    assert!(matches!(
        identify_recipient(&cert),
        Some((crate::Recipient::MlKem768P256Tag(_), Some(_)))
    ));
}

#[test]
fn unknown_critical_extension_is_rejected() {
    let extension = Extension {
        extn_id: "1.2.3.4.5".parse().unwrap(),
        critical: true,
        extn_value: OctetString::new(vec![]).unwrap(),
    };
    assert!(identify_recipient(&certificate(vec![extension])).is_none());
}

#[test]
fn p256tag_certificates_require_uncompressed_public_keys() {
    use p256::elliptic_curve::sec1::ToEncodedPoint;

    let mut cert = certificate(vec![]);
    let point = p256::PublicKey::try_from(cert.subject_pki()).unwrap();
    assert!(crate::native::p256tag::Recipient::from_certificate(&cert).is_some());
    assert!(identify_recipient(&cert).is_some());

    cert.cert.tbs_certificate.subject_public_key_info.subject_public_key =
        BitString::from_bytes(point.to_encoded_point(true).as_bytes()).unwrap();
    assert!(crate::native::p256tag::Recipient::from_certificate(&cert).is_none());
    assert!(identify_recipient(&cert).is_none());
}

fn certificate_with_subject_string_tags(tags: [x509_cert::der::Tag; 3]) -> Certificate {
    use x509_cert::{
        attr::AttributeTypeAndValue,
        der::{asn1::Any, oid::ObjectIdentifier},
        name::RelativeDistinguishedName,
    };

    let mut cert = certificate(vec![]);
    // Pin the OIDs directly, to avoid API constant name confusion during refactors
    // (which has introduced bugs before, such as using similarly-named LDAP OIDs).
    cert.cert.tbs_certificate.subject = [
        (ObjectIdentifier::new_unwrap("2.5.4.10"), crate::BINARY_NAME),
        (
            ObjectIdentifier::new_unwrap("2.5.4.11"),
            env!("CARGO_PKG_VERSION"),
        ),
        (ObjectIdentifier::new_unwrap("2.5.4.3"), "ASCII name"),
    ]
    .into_iter()
    .zip(tags)
    .map(|((oid, value), tag)| {
        RelativeDistinguishedName::try_from(vec![AttributeTypeAndValue {
            oid,
            value: Any::new(tag, value.as_bytes().to_vec()).unwrap(),
        }])
        .unwrap()
    })
    .collect::<Vec<_>>()
    .into();
    cert
}

#[test]
fn generated_subject_matches_released_attribute_oids() {
    let cert = certificate_with_subject_string_tags([x509_cert::der::Tag::Utf8String; 3]);
    assert_eq!(
        subject("ASCII name").unwrap(),
        cert.cert.tbs_certificate.subject
    );
}

#[test]
fn subject_metadata_accepts_released_directory_string_variants() {
    use x509_cert::der::Tag;

    let tags = [Tag::Utf8String, Tag::PrintableString, Tag::TeletexString];
    for organization in tags {
        for version in tags {
            for name in tags {
                let cert = certificate_with_subject_string_tags([organization, version, name]);
                assert_eq!(
                    util::extract_name_and_version(&cert.cert, false),
                    Some(("ASCII name".into(), Some(env!("CARGO_PKG_VERSION").into())))
                );
            }
        }
    }
}

#[test]
fn unsupported_subject_strings_preserve_metadata_fallbacks() {
    use x509_cert::der::Tag;

    let cert = certificate_with_subject_string_tags([
        Tag::OctetString,
        Tag::Utf8String,
        Tag::Utf8String,
    ]);
    assert!(util::extract_name_and_version(&cert.cert, false).is_none());
    assert_eq!(
        util::extract_name_and_version(&cert.cert, true),
        Some((cert.cert.tbs_certificate.subject.to_string(), None))
    );

    let cert = certificate_with_subject_string_tags([
        Tag::Utf8String,
        Tag::OctetString,
        Tag::OctetString,
    ]);
    assert_eq!(
        util::extract_name_and_version(&cert.cert, false),
        Some((String::new(), Some(String::new())))
    );
}

#[test]
fn unknown_policy_bytes_are_handled_independently() {
    for (bytes, pin, touch) in [
        ([0x04, 0x02], PinPolicy::Default, TouchPolicy::Always),
        ([0x01, 0xff], PinPolicy::Never, TouchPolicy::Default),
        ([0x04, 0xff], PinPolicy::Default, TouchPolicy::Default),
    ] {
        let decoded = UsagePolicies::from_der(&bytes).unwrap();
        assert_eq!((decoded.pin, decoded.touch), (pin, touch));
    }
    assert!(UsagePolicies::from_der(&[0x04]).is_err());
}

#[test]
fn policy_bytes_and_subject_metadata_are_preserved() {
    let policies = UsagePolicies {
        pin: PinPolicy::Once,
        touch: TouchPolicy::Cached,
    };
    let extension = policies
        .to_extension(&subject("test").unwrap(), &[])
        .unwrap();
    assert_eq!(extension.extn_value.as_bytes(), &[2, 3]);
    let decoded = UsagePolicies::from_der(extension.extn_value.as_bytes()).unwrap();
    assert_eq!(decoded.pin, PinPolicy::Once);
    assert_eq!(decoded.touch, TouchPolicy::Cached);
    assert!(UsagePolicies::from_der(&[2, 3, 0]).is_err());
    let cert = certificate(vec![extension]);
    assert_eq!(
        util::extract_name_and_version(&cert.cert, false),
        Some((
            "test, name+✨".into(),
            Some(env!("CARGO_PKG_VERSION").into())
        ))
    );
}

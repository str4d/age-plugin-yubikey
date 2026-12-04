use p256::pkcs8::EncodePublicKey;
use x509_cert::{
    der::{Decode, Encode, asn1::OctetString, referenced::OwnedToRef},
    ext::{Extension, ToExtension},
    serial_number::SerialNumber,
    spki::SubjectPublicKeyInfoOwned,
    time::{Time, Validity},
};
use yubikey::{Certificate, PinPolicy, TouchPolicy};

use super::subject;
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
    certificate_with(
        subject("test, name+✨").unwrap(),
        SubjectPublicKeyInfoOwned::from_der(public.as_bytes()).unwrap(),
        extensions,
    )
}

fn certificate_with(
    subject: x509_cert::name::Name,
    subject_public_key_info: SubjectPublicKeyInfoOwned,
    extensions: Vec<Extension>,
) -> Certificate {
    super::unsigned(
        SerialNumber::new(&[1]).unwrap(),
        Validity::new(
            Time::try_from(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
            )
            .unwrap(),
            Time::INFINITY,
        ),
        subject,
        subject_public_key_info,
        extensions,
    )
}

fn hybrid_extension(recipient: &mlkem768p256tag::Recipient, critical: bool) -> Extension {
    Extension {
        extn_id: mlkem768p256tag::storage::PUBLIC_KEY_EXTENSION_OID,
        critical,
        extn_value: OctetString::new(mlkem768p256tag::storage::public_key_der(recipient)).unwrap(),
    }
}

fn public_hybrid_recipient() -> mlkem768p256tag::Recipient {
    let public = p256::SecretKey::from_slice(&[1; 32])
        .unwrap()
        .public_key()
        .to_public_key_der()
        .unwrap();
    let spki = SubjectPublicKeyInfoOwned::from_der(public.as_bytes()).unwrap();
    let (_, encapsulation_key) = mlkem768p256tag::expand_pq_key(&[7; 64]);
    mlkem768p256tag::Recipient::from_spki(spki.owned_to_ref(), encapsulation_key).unwrap()
}

#[test]
fn public_hybrid_extension_is_parsed_without_private_key_material() {
    let expected = public_hybrid_recipient();
    let cert = certificate(vec![hybrid_extension(&expected, true)]);
    let parsed = mlkem768p256tag::Recipient::from_certificate(&cert).unwrap();
    assert_eq!(parsed, expected);
    assert!(matches!(
        identify_recipient(&cert),
        Some(crate::Recipient::MlKem768P256Tag(recipient)) if *recipient == expected
    ));
}

#[test]
fn p384_generation_and_certificate_routing_preserve_algorithm_and_policy() {
    use crate::{builder::{IdentityType, PendingIdentity}, native::mlkem1024p384tag, Recipient};
    let kind: IdentityType = "tagpq384".parse().unwrap();
    assert_eq!(kind.to_string(), "tagpq384");
    assert_eq!(kind.algorithm(), yubikey::piv::AlgorithmId::EccP384);
    let public = p384::SecretKey::from_slice(&[1;48]).unwrap().public_key().to_public_key_der().unwrap();
    let spki = SubjectPublicKeyInfoOwned::from_der(public.as_bytes()).unwrap();
    let (pending, recipient) = kind.recipient(spki.owned_to_ref()).unwrap();
    let Recipient::MlKem1024P384Tag(ref hybrid) = recipient else { panic!("wrong recipient family") };
    let PendingIdentity::TagPq384 { ref dk_seed } = pending else { panic!("wrong seed family") };
    let public_der = mlkem1024p384tag::storage::public_key_der(hybrid);
    let public_spki = x509_cert::spki::SubjectPublicKeyInfoRef::from_der(&public_der).unwrap();
    assert_eq!(public_spki.algorithm.oid.to_string(), "2.16.840.1.101.3.4.4.3");
    use ml_kem::kem::KeyExport;
    assert_eq!(public_spki.subject_public_key.as_bytes().unwrap(), mlkem1024p384tag::expand_pq_key(dk_seed).1.to_bytes().as_slice());
    let extension = pending.extension(&recipient).unwrap();
    let name = subject("P384 test").unwrap();
    let policy = UsagePolicies { pin: PinPolicy::Always, touch: TouchPolicy::Always }.to_extension(&name,&[]).unwrap();
    let cert = certificate_with(name.clone(),spki.clone(),vec![extension.clone(),policy]);
    assert!(matches!(identify_recipient(&cert),Some(Recipient::MlKem1024P384Tag(r)) if r == *hybrid));
    assert!(mlkem768p256tag::Recipient::from_certificate(&cert).is_none());
    // Neither a wrong curve, noncritical extension, nor duplicate extension may
    // downgrade the identity to a classical recipient or the other hybrid suite.
    assert!(identify_recipient(&certificate(vec![extension.clone()])).is_none());
    let mut noncritical=extension.clone(); noncritical.critical=false;
    assert!(identify_recipient(&certificate_with(name.clone(),spki.clone(),vec![noncritical])).is_none());
    assert!(identify_recipient(&certificate_with(name,spki,vec![extension.clone(),extension])).is_none());
}

#[test]
fn noncritical_hybrid_extension_is_rejected_without_p256_fallback() {
    let recipient = public_hybrid_recipient();
    let cert = certificate(vec![hybrid_extension(&recipient, false)]);
    assert!(identify_recipient(&cert).is_none());
}

#[test]
fn duplicate_hybrid_extensions_are_rejected_without_p256_fallback() {
    let recipient = public_hybrid_recipient();
    let extension = hybrid_extension(&recipient, true);
    let cert = certificate(vec![extension.clone(), extension]);
    assert!(identify_recipient(&cert).is_none());
}

#[test]
fn malformed_hybrid_extension_is_rejected_without_p256_fallback() {
    let extension = Extension {
        extn_id: mlkem768p256tag::storage::PUBLIC_KEY_EXTENSION_OID,
        critical: true,
        extn_value: OctetString::new(vec![]).unwrap(),
    };
    assert!(identify_recipient(&certificate(vec![extension])).is_none());
}

#[test]
fn legacy_seed_extension_is_rejected() {
    let extension = Extension {
        extn_id: "1.3.6.1.4.1.64829.1.1".parse().unwrap(),
        critical: true,
        extn_value: OctetString::new(vec![0x04, 0x40]).unwrap(),
    };
    assert!(identify_recipient(&certificate(vec![extension])).is_none());
}

#[test]
fn unsigned_certificate_uses_rfc_9925_signature_and_roundtrips_der() {
    let cert = certificate(vec![]);
    let algorithm = &cert.cert.tbs_certificate().signature();
    assert_eq!(algorithm.oid, "1.3.6.1.5.5.7.6.36".parse().unwrap());
    assert!(algorithm.parameters.is_none());
    assert_eq!(&cert.cert.signature_algorithm(), algorithm);
    assert!(cert.cert.signature().as_bytes().unwrap().is_empty());

    let der = cert.cert.to_der().unwrap();
    let decoded = Certificate::from_bytes(der.clone()).unwrap();
    assert_eq!(decoded.cert.to_der().unwrap(), der);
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
    use p256::elliptic_curve::sec1::ToSec1Point;

    let public = p256::SecretKey::from_slice(&[1; 32]).unwrap().public_key();
    let cert = certificate(vec![]);
    assert!(crate::native::p256tag::Recipient::from_certificate(&cert).is_some());
    assert!(identify_recipient(&cert).is_some());

    let compressed = x509_cert::spki::SubjectPublicKeyInfoOwned {
        algorithm: cert.subject_pki().algorithm.into(),
        subject_public_key: x509_cert::der::asn1::BitString::from_bytes(
            public.to_sec1_point(true).as_bytes(),
        )
        .unwrap(),
    };
    let compressed_cert = certificate_with(subject("test, name+✨").unwrap(), compressed, vec![]);
    assert!(crate::native::p256tag::Recipient::from_certificate(&compressed_cert).is_none());
    assert!(identify_recipient(&compressed_cert).is_none());
}

fn certificate_with_subject_string_tags(tags: [x509_cert::der::Tag; 3]) -> Certificate {
    use x509_cert::{
        attr::AttributeTypeAndValue,
        der::{asn1::Any, oid::ObjectIdentifier},
        name::RelativeDistinguishedName,
    };

    // Pin the OIDs directly, to avoid API constant name confusion during refactors
    // (which has introduced bugs before, such as using similarly-named LDAP OIDs).
    let subject = [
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
            value: Any::new(
                tag,
                if tag == x509_cert::der::Tag::BmpString {
                    value
                        .encode_utf16()
                        .flat_map(u16::to_be_bytes)
                        .collect()
                } else {
                    value.as_bytes().to_vec()
                },
            )
            .unwrap(),
        }])
        .unwrap()
    })
    .collect::<Vec<_>>();
    let subject = x509_cert::name::Name::hazmat_from_rdn_sequence(subject.into());
    let public = p256::SecretKey::from_slice(&[1; 32])
        .unwrap()
        .public_key()
        .to_public_key_der()
        .unwrap();
    certificate_with(
        subject,
        SubjectPublicKeyInfoOwned::from_der(public.as_bytes()).unwrap(),
        vec![],
    )
}

#[test]
fn legacy_routing_version_cutoff_is_exact() {
    assert!(util::is_pre_p256tag_version(Some("0.5.9")));
    assert!(!util::is_pre_p256tag_version(Some("0.6.0")));
    assert!(!util::is_pre_p256tag_version(Some("1.0.0")));
    assert!(!util::is_pre_p256tag_version(Some("not-a-version")));
    assert!(!util::is_pre_p256tag_version(None));
}

#[test]
fn generated_subject_matches_released_attribute_oids() {
    let cert = certificate_with_subject_string_tags([x509_cert::der::Tag::Utf8String; 3]);
    assert_eq!(
        subject("ASCII name").unwrap(),
        cert.cert.tbs_certificate().subject().clone()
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
fn bmp_subject_strings_preserve_non_ascii_metadata() {
    use x509_cert::der::Tag;

    let cert = certificate_with_subject_string_tags([Tag::BmpString; 3]);
    assert_eq!(
        util::extract_name_and_version(&cert.cert, false),
        Some(("ASCII name".into(), Some(env!("CARGO_PKG_VERSION").into())))
    );

    let subject = [
        (
            x509_cert::der::oid::ObjectIdentifier::new_unwrap("2.5.4.10"),
            crate::BINARY_NAME,
        ),
        (x509_cert::der::oid::ObjectIdentifier::new_unwrap("2.5.4.11"), "版本"),
        (x509_cert::der::oid::ObjectIdentifier::new_unwrap("2.5.4.3"), "名✨"),
    ]
    .into_iter()
    .map(|(oid, value)| {
        x509_cert::name::RelativeDistinguishedName::try_from(vec![
            x509_cert::attr::AttributeTypeAndValue {
                oid,
                value: x509_cert::der::asn1::Any::new(
                    Tag::BmpString,
                    value
                        .encode_utf16()
                        .flat_map(u16::to_be_bytes)
                        .collect::<Vec<_>>(),
                )
                .unwrap(),
            },
        ])
        .unwrap()
    })
    .collect::<Vec<_>>();
    let subject = x509_cert::name::Name::hazmat_from_rdn_sequence(subject.into());
    let public = p256::SecretKey::from_slice(&[1; 32])
        .unwrap()
        .public_key()
        .to_public_key_der()
        .unwrap();
    let cert = certificate_with(
        subject,
        SubjectPublicKeyInfoOwned::from_der(public.as_bytes()).unwrap(),
        vec![],
    );
    assert_eq!(
        util::extract_name_and_version(&cert.cert, false),
        Some(("名✨".into(), Some("版本".into())))
    );
}

#[test]
fn unsupported_subject_strings_preserve_metadata_fallbacks() {
    use x509_cert::der::Tag;

    let cert =
        certificate_with_subject_string_tags([Tag::OctetString, Tag::Utf8String, Tag::Utf8String]);
    assert!(util::extract_name_and_version(&cert.cert, false).is_none());
    assert_eq!(
        util::extract_name_and_version(&cert.cert, true),
        Some((cert.cert.tbs_certificate().subject().to_string(), None))
    );

    let cert =
        certificate_with_subject_string_tags([Tag::Utf8String, Tag::OctetString, Tag::OctetString]);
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
fn external_slot_policies_come_from_attestation_not_the_slot_certificate() {
    use crate::util::Metadata;
    use yubikey::{Serial, piv::RetiredSlotId};

    let make_cert = |pin, touch| {
        let extension = UsagePolicies { pin, touch }
            .to_extension(&subject("test").unwrap(), &[])
            .unwrap();
        certificate(vec![extension])
    };
    let slot_cert = make_cert(PinPolicy::Never, TouchPolicy::Never);
    let serial = Serial(1);
    let slot = RetiredSlotId::R1;
    let metadata = Metadata::extract_with_attestation(serial, slot, &slot_cert, true, || {
        panic!("plugin-generated keys should not require attestation")
    })
    .unwrap();
    assert_eq!(
        (metadata.pin_policy, metadata.touch_policy),
        (Some(PinPolicy::Never), Some(TouchPolicy::Never))
    );

    let external_subject = "CN=external".parse().unwrap();
    let public = p256::SecretKey::from_slice(&[1; 32])
        .unwrap()
        .public_key()
        .to_public_key_der()
        .unwrap();
    let slot_cert = certificate_with(
        external_subject,
        SubjectPublicKeyInfoOwned::from_der(public.as_bytes()).unwrap(),
        vec![],
    );
    let attested = make_cert(PinPolicy::Always, TouchPolicy::Cached);
    let metadata =
        Metadata::extract_with_attestation(serial, slot, &slot_cert, true, || Some(attested.cert))
            .unwrap();
    assert_eq!(
        (metadata.pin_policy, metadata.touch_policy),
        (Some(PinPolicy::Always), Some(TouchPolicy::Cached))
    );
    let metadata =
        Metadata::extract_with_attestation(serial, slot, &slot_cert, true, || None).unwrap();
    assert_eq!((metadata.pin_policy, metadata.touch_policy), (None, None));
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

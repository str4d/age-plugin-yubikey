use x509_cert::{
    attr::AttributeTypeAndValue,
    der::{
        self,
        asn1::{Any, Utf8StringRef},
        oid::db::rfc4519::{COMMON_NAME, ORGANIZATIONAL_UNIT_NAME, ORGANIZATION_NAME},
    },
    ext::Extension,
    name::{Name, RelativeDistinguishedName},
};

use crate::BINARY_NAME;

pub(super) fn subject(name: &str) -> der::Result<Name> {
    [
        (ORGANIZATION_NAME, BINARY_NAME),
        (ORGANIZATIONAL_UNIT_NAME, env!("CARGO_PKG_VERSION")),
        (COMMON_NAME, name),
    ]
    .into_iter()
    .map(|(oid, value)| {
        RelativeDistinguishedName::try_from(vec![AttributeTypeAndValue {
            oid,
            value: Any::from(Utf8StringRef::new(value)?),
        }])
    })
    .collect::<der::Result<Vec<_>>>()
    .map(Name::from)
}

/// RFC 9925 unsigned certificate: it advertises public keys, not an issuer's
/// attestation. Readers do not validate a certification path for PIV identities.
pub(super) fn unsigned(
    serial_number: x509_cert::serial_number::SerialNumber,
    validity: x509_cert::time::Validity,
    subject: Name,
    subject_public_key_info: x509_cert::spki::SubjectPublicKeyInfoOwned,
    extensions: Vec<Extension>,
) -> yubikey::Certificate {
    let algorithm = x509_cert::spki::AlgorithmIdentifierOwned {
        oid: der::oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.36"),
        parameters: None,
    };
    yubikey::Certificate {
        cert: x509_cert::Certificate {
            tbs_certificate: x509_cert::TbsCertificate {
                version: x509_cert::Version::V3,
                serial_number,
                signature: algorithm.clone(),
                issuer: subject.clone(),
                validity,
                subject,
                subject_public_key_info,
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: Some(extensions),
            },
            signature_algorithm: algorithm,
            signature: der::asn1::BitString::from_bytes(&[]).expect("valid empty signature"),
        },
    }
}

#[cfg(test)]
mod compatibility_tests {
    include!("certificate/tests.rs");
}

#[cfg(test)]
mod tests {
    use super::subject;
    use x509_cert::der::oid::db::rfc4519::COMMON_NAME;

    #[test]
    fn arbitrary_identity_name_is_not_parsed_as_distinguished_name_syntax() {
        let name = "a,b+c=foo\\bar; ✨";
        let subject = subject(name).unwrap();
        assert_eq!(subject.0.len(), 3);
        let common = subject
            .0
            .iter()
            .flat_map(|rdn| rdn.0.iter())
            .find(|attribute| attribute.oid == COMMON_NAME)
            .unwrap();
        assert_eq!(common.value.value(), name.as_bytes());
    }
}

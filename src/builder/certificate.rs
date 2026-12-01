use x509_cert::{
    Certificate, Version,
    attr::AttributeTypeAndValue,
    der::{
        self, Decode, Encode, Sequence,
        asn1::{Any, BitString, Utf8StringRef},
        oid::db::rfc4519::{COMMON_NAME, ORGANIZATION_NAME, ORGANIZATIONAL_UNIT_NAME},
    },
    ext::{Extension, Extensions},
    name::{Name, RdnSequence, RelativeDistinguishedName},
    serial_number::SerialNumber,
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
    time::Validity,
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
    // Each RDN is a single UTF8String; the common name is data, not DN syntax.
    .map(|rdns| Name::hazmat_from_rdn_sequence(RdnSequence::from(rdns)))
}

/// RFC 9925 unsigned certificate: it advertises public keys, not an issuer's
/// attestation. Readers do not validate a certification path for PIV identities.
pub(super) fn unsigned(
    serial_number: SerialNumber,
    validity: Validity,
    subject: Name,
    subject_public_key_info: SubjectPublicKeyInfoOwned,
    extensions: Vec<Extension>,
) -> yubikey::Certificate {
    let algorithm = AlgorithmIdentifierOwned {
        oid: der::oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.36"),
        parameters: None,
    };
    let tbs = UnsignedTbs {
        version: Version::V3,
        serial_number,
        signature: algorithm.clone(),
        issuer: subject.clone(),
        validity,
        subject,
        subject_public_key_info,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let cert = UnsignedCertificate {
        tbs_certificate: tbs,
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(&[]).expect("valid empty signature"),
    };
    yubikey::Certificate {
        cert: Certificate::from_der(&cert.to_der().expect("valid certificate DER"))
            .expect("valid certificate"),
    }
}

#[derive(Sequence)]
struct UnsignedCertificate {
    tbs_certificate: UnsignedTbs,
    signature_algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
}

#[derive(Sequence)]
struct UnsignedTbs {
    #[asn1(context_specific = "0", default = "Default::default")]
    version: Version,
    serial_number: SerialNumber,
    signature: AlgorithmIdentifierOwned,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    issuer_unique_id: Option<BitString>,
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    subject_unique_id: Option<BitString>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    extensions: Option<Extensions>,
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
        assert_eq!(subject.as_ref().len(), 3);
        let common = subject
            .as_ref()
            .iter()
            .flat_map(|rdn| rdn.iter())
            .find(|attribute| attribute.oid == COMMON_NAME)
            .unwrap();
        assert_eq!(common.value.value(), name.as_bytes());
    }
}

use x509_cert::{
    attr::AttributeTypeAndValue,
    der::{
        self,
        asn1::{Any, Utf8StringRef},
        oid::db::rfc4519::{COMMON_NAME, ORGANIZATIONAL_UNIT_NAME, ORGANIZATION_NAME},
    },
    ext::{AsExtension, Extension},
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

// yubikey 0.8's certificate builder only exposes typed extensions. Preserve the
// already-encoded bytes of an extension without wrapping them in another value.
pub(super) struct RawExtension<'a>(pub(super) &'a Extension);

impl der::oid::AssociatedOid for RawExtension<'_> {
    const OID: der::oid::ObjectIdentifier = super::mlkem768p256tag::ML_KEM_768_SEED_EXTENSION_OID;
}

impl der::Encode for RawExtension<'_> {
    fn encoded_len(&self) -> der::Result<der::Length> {
        self.0.extn_value.as_bytes().len().try_into()
    }
    fn encode(&self, writer: &mut impl der::Writer) -> der::Result<()> {
        writer.write(self.0.extn_value.as_bytes())
    }
}

impl AsExtension for RawExtension<'_> {
    fn critical(&self, _: &Name, _: &[Extension]) -> bool {
        self.0.critical
    }
    fn to_extension(&self, _: &Name, _: &[Extension]) -> der::Result<Extension> {
        Ok(self.0.clone())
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

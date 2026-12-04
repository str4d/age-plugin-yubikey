use std::io;

use age_core::{
    format::{FileKey, Stanza},
    plugin,
    secrecy::SecretString,
};
use age_plugin::{Callbacks, identity};
use hpke::{Kem, Serializable};
use rand::rng;
use yubikey::{Serial, piv::RetiredSlotId};

use super::{IdentityPlugin, IdentityPluginV1, SupportedStanza};
use crate::{Recipient, key, native::p256tag, piv_p256};

/// Any callback would indicate an unexpected attempt to access a token or prompt.
struct NoCallbacks;

impl Callbacks<identity::Error> for NoCallbacks {
    fn message(&mut self, _: &str) -> io::Result<Result<(), plugin::Error>> {
        panic!("unexpected message")
    }

    fn confirm(
        &mut self,
        _: &str,
        _: &str,
        _: Option<&str>,
    ) -> io::Result<Result<bool, plugin::Error>> {
        panic!("unexpected confirmation")
    }

    fn request_public(&mut self, _: &str) -> io::Result<Result<String, plugin::Error>> {
        panic!("unexpected public request")
    }

    fn request_secret(&mut self, _: &str) -> io::Result<Result<SecretString, plugin::Error>> {
        panic!("unexpected secret request")
    }

    fn error(&mut self, _: identity::Error) -> io::Result<Result<(), plugin::Error>> {
        panic!("unexpected error callback")
    }
}

fn recipient() -> p256tag::Recipient {
    let (_, pk) = hpke::kem::DhP256HkdfSha256::gen_keypair_with_rng(&mut rng());
    let point =
        p256::elliptic_curve::sec1::Sec1Point::<p256::NistP256>::from_bytes(pk.to_bytes()).unwrap();
    p256tag::Recipient::from_bytes(point.compress().as_bytes()).unwrap()
}

#[test]
fn legacy_piv_stanza_matches_native_recipient() {
    let recipient = recipient();
    let legacy = piv_p256::Recipient::from_bytes(recipient.to_compressed().as_bytes()).unwrap();
    let file_key = FileKey::init_with_mut(|key| key.fill(7));
    let line = SupportedStanza::parse(legacy.wrap_file_key(&file_key).into())
        .unwrap()
        .ok()
        .unwrap();
    let legacy_stub = key::Stub::from_bytes(
        &[
            42,
            0,
            0,
            0,
            RetiredSlotId::R1.into(),
            legacy.tag()[0],
            legacy.tag()[1],
            legacy.tag()[2],
            legacy.tag()[3],
        ],
        0,
    )
    .unwrap();
    assert!(line.matches_stub(&legacy_stub));
    assert!(
        !SupportedStanza::parse(recipient.wrap_file_key(&file_key).into())
            .unwrap()
            .ok()
            .unwrap()
            .matches_stub(&legacy_stub)
    );
    assert!(line.matches_stub(&key::Stub::new(
        Serial::from(42),
        RetiredSlotId::R1,
        &Recipient::PivP256(legacy.clone()),
    )));
    assert!(!line.matches_stub(&key::Stub::new(
        Serial::from(42),
        RetiredSlotId::R1,
        &Recipient::P256Tag(self::recipient()),
    )));
}

#[test]
fn structurally_invalid_stanza_prevents_token_access() {
    let recipient = Recipient::P256Tag(recipient());
    let file_key = FileKey::init_with_mut(|key| key.fill(7));
    for tag in [
        "p256tag",
        "p256tagv2",
        "mlkem768p256tag",
        "mlkem768p256tagv2",
        crate::native::mlkem1024p384tag::STANZA_TAG,
    ] {
        for malformed_first in [false, true] {
            let mut plugin = IdentityPlugin {
                yubikeys: vec![key::Stub::new(
                    Serial::from(42),
                    RetiredSlotId::R1,
                    &recipient,
                )],
            };
            let valid = recipient.wrap_file_key(&file_key);
            let malformed = Stanza {
                tag: tag.to_owned(),
                args: vec![],
                body: vec![],
            };
            let stanzas = if malformed_first {
                vec![malformed, valid]
            } else {
                vec![valid, malformed]
            };
            let result = plugin.unwrap_file_keys(vec![stanzas], NoCallbacks).unwrap();
            let errors = match result.get(&0) {
                Some(Err(errors)) => errors,
                _ => panic!("expected a structural error"),
            };
            assert_eq!(errors.len(), 1);
            assert!(matches!(
                errors[0],
                identity::Error::Stanza { file_index: 0, stanza_index, .. }
                    if stanza_index == usize::from(!malformed_first)
            ));
        }
    }
}

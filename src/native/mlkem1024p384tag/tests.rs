use super::*;
use crate::{plugin::SupportedStanza, recipient::Recipient as AnyRecipient};
use hpke::Kem as _;
use yubikey::{Serial, piv::RetiredSlotId};

fn stub(r: &Recipient) -> key::Stub {
    key::Stub::new(
        Serial::from(42),
        RetiredSlotId::R1,
        &AnyRecipient::MlKem1024P384Tag(Box::new(r.clone())),
    )
}

fn copy(s: &Stanza) -> Stanza {
    Stanza {
        tag: s.tag.clone(),
        args: s.args.clone(),
        body: s.body.clone(),
    }
}

#[test]
fn round_trip_and_authentication_failures() {
    let (sk, pk) = Kem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
    let (other_sk, other_pk) = Kem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
    let r = Recipient(pk);
    let key = FileKey::init_with_mut(|k| k.fill(9));
    let stanza: Stanza = r.wrap_file_key(&key).into();
    assert_eq!(stanza.tag, STANZA_TAG);
    let line = RecipientLine::from_stanza(&stanza).unwrap().unwrap();
    assert!(line.matches_stub(&stub(&r)));
    assert!(!line.matches_stub(&stub(&Recipient(other_pk))));
    assert_eq!(
        line.unwrap_file_key_internal::<Kem>(&sk)
            .unwrap()
            .expose_secret(),
        key.expose_secret()
    );
    assert!(line.unwrap_file_key_internal::<Kem>(&other_sk).is_err());
    assert!(
        SupportedStanza::parse(copy(&stanza))
            .unwrap()
            .unwrap()
            .matches_stub(&stub(&r))
    );

    let mut tampered = copy(&stanza);
    tampered.body[0] ^= 1;
    assert!(
        RecipientLine::from_stanza(&tampered)
            .unwrap()
            .unwrap()
            .unwrap_file_key_internal::<Kem>(&sk)
            .is_err()
    );
    let mut enc = BASE64_STANDARD_NO_PAD.decode(&stanza.args[1]).unwrap();
    enc[0] ^= 1; // ML-KEM implicit rejection must still fail HPKE authentication.
    tampered = copy(&stanza);
    tampered.args[1] = BASE64_STANDARD_NO_PAD.encode(&enc);
    assert!(
        RecipientLine::from_stanza(&tampered)
            .unwrap()
            .unwrap()
            .unwrap_file_key_internal::<Kem>(&sk)
            .is_err()
    );
}

#[test]
fn rejects_malformed_recipient_and_stanza_before_hardware() {
    let (_, pk) = Kem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
    let r = Recipient(pk);
    let raw = r.0.to_bytes();
    for len in [0, 65, 97, 1249, 1664, 1666] {
        let mut b = raw.to_vec();
        b.resize(len, 0);
        assert!(Recipient::from_bytes(&b).is_none());
    }
    let mut b = raw.to_vec();
    b[0] = 0xff;
    b[1] |= 0x0f; // non-canonical ML-KEM coefficient
    assert!(Recipient::from_bytes(&b).is_none());
    b = raw.to_vec();
    b[1568..].fill(0); // invalid SEC1 point
    assert!(Recipient::from_bytes(&b).is_none());
    let key = FileKey::init_with_mut(|k| k.fill(1));
    let s: Stanza = r.wrap_file_key(&key).into();
    for args in [
        vec![],
        vec![s.args[0].clone()],
        vec![s.args[0].clone(), s.args[1].clone(), "extra".into()],
        vec![format!("{}=", s.args[0]), s.args[1].clone()],
        vec!["AAAAAB".into(), s.args[1].clone()],
        vec![s.args[0].clone(), "!".into()],
    ] {
        let mut bad = copy(&s);
        bad.args = args;
        assert!(matches!(RecipientLine::from_stanza(&bad), Some(Err(()))));
    }
    for len in [0, 16, 31, 33, 48] {
        let mut bad = copy(&s);
        bad.body.resize(len, 0);
        assert!(matches!(RecipientLine::from_stanza(&bad), Some(Err(()))));
    }
    let mut enc = BASE64_STANDARD_NO_PAD.decode(&s.args[1]).unwrap();
    enc[1568..].fill(0);
    let mut bad = copy(&s);
    bad.args[1] = BASE64_STANDARD_NO_PAD.encode(enc);
    assert!(matches!(RecipientLine::from_stanza(&bad), Some(Err(()))));
}

#[test]
fn new_namespace_and_identity_are_disjoint_from_native_recipients() {
    let (_, pk) = Kem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
    let r = Recipient(pk);
    assert!(r.to_string().starts_with("age1yubikeypq3841"));
    assert!(AnyRecipient::from_bytes(PLUGIN_NAME, &r.0.to_bytes()).is_some());
    assert!(AnyRecipient::from_bytes("tagpq", &r.0.to_bytes()).is_none());
    let s = stub(&r);
    assert!(s.to_string().starts_with("AGE-PLUGIN-YUBIKEYPQ384-1"));
    let (_, bytes) = bech32::decode(&s.to_string()).unwrap();
    assert_eq!(bytes.len(), 38);
    assert_eq!(bytes[5], 128);
    let parsed = key::Stub::from_bytes(&bytes, 0).unwrap();
    assert_eq!(s, parsed);
    assert!(parsed.is_hybrid());
    assert!(parsed.accepts_plugin_name(PLUGIN_NAME));
    assert!(!parsed.accepts_plugin_name("yubikey"));
    assert!(parsed.v2_digest(true).is_none());
    let mut old_bytes = bytes.clone();
    old_bytes[5] = 1;
    let old = key::Stub::from_bytes(&old_bytes, 0).unwrap();
    let line = r.wrap_file_key(&FileKey::init_with_mut(|k| k.fill(2)));
    assert!(!line.matches_stub(&old));
    let (_, pk256) = hpke::kem::MlKem768P256::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
    let r256 = super::super::mlkem768p256tag::Recipient::from_bytes(&pk256.to_bytes()).unwrap();
    assert!(
        !r256
            .wrap_file_key(&FileKey::init_with_mut(|k| k.fill(2)))
            .matches_stub(&s)
    );
}

#[test]
fn recipient_tag_binds_both_public_components() {
    let (_, pk) = Kem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
    let (_, other) = Kem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
    let r = Recipient(pk);
    let line = r.wrap_file_key(&FileKey::init_with_mut(|k| k.fill(4)));
    for range in [0..1568, 1568..1665] {
        let mut mixed = r.0.to_bytes().to_vec();
        mixed[range.clone()].copy_from_slice(&other.to_bytes()[range]);
        let mixed = Recipient::from_bytes(&mixed).unwrap();
        assert!(!line.matches_stub(&stub(&mixed)));
    }
}

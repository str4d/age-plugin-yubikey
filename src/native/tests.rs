use age_core::{
    format::{FileKey, Stanza},
    primitives::hpke_seal,
    secrecy::ExposeSecret,
};
use base64::{Engine, prelude::BASE64_STANDARD_NO_PAD};
use hpke::{Deserializable, Kem, Serializable};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use yubikey::{Serial, piv::RetiredSlotId};

use super::{StanzaVersion, mlkem768p256tag, p256tag};
use crate::{key, plugin::SupportedStanza, recipient::Recipient};

trait TaggedRecipient {
    type Kem: Kem;
    type Line;

    fn recipient(pk: &<Self::Kem as Kem>::PublicKey) -> Recipient;
    fn parse(stanza: Stanza) -> Option<Result<Self::Line, ()>>;
    fn unwrap_file_key(
        line: &Self::Line,
        sk: &<Self::Kem as Kem>::PrivateKey,
    ) -> Result<FileKey, ()>;
    fn tag(version: StanzaVersion) -> &'static str;
    fn info(version: StanzaVersion) -> &'static str;
    fn stanza_tag(
        pk: &<Self::Kem as Kem>::PublicKey,
        enc: &<Self::Kem as Kem>::EncappedKey,
        version: StanzaVersion,
    ) -> [u8; 4];
}

impl TaggedRecipient for p256tag::Recipient {
    type Kem = hpke::kem::DhP256HkdfSha256;
    type Line = p256tag::RecipientLine;

    fn recipient(pk: &<Self::Kem as Kem>::PublicKey) -> Recipient {
        let point =
            p256::elliptic_curve::sec1::Sec1Point::<p256::NistP256>::from_bytes(pk.to_bytes())
                .unwrap();
        Recipient::P256Tag(Self::from_bytes(point.compress().as_bytes()).unwrap())
    }

    fn parse(stanza: Stanza) -> Option<Result<Self::Line, ()>> {
        Self::Line::from_stanza(&stanza)
    }

    fn unwrap_file_key(
        line: &Self::Line,
        sk: &<Self::Kem as Kem>::PrivateKey,
    ) -> Result<FileKey, ()> {
        line.unwrap_file_key_internal::<Self::Kem>(sk)
    }

    fn tag(version: StanzaVersion) -> &'static str {
        version.p256tag_recipient_tag()
    }

    fn info(version: StanzaVersion) -> &'static str {
        version.p256tag_salt()
    }

    fn stanza_tag(
        pk: &<Self::Kem as Kem>::PublicKey,
        enc: &<Self::Kem as Kem>::EncappedKey,
        version: StanzaVersion,
    ) -> [u8; 4] {
        match Self::recipient(pk) {
            Recipient::P256Tag(recipient) => recipient.stanza_tag(enc, version),
            _ => unreachable!(),
        }
    }
}

impl TaggedRecipient for mlkem768p256tag::Recipient {
    type Kem = hpke::kem::MlKem768P256;
    type Line = mlkem768p256tag::RecipientLine;

    fn recipient(pk: &<Self::Kem as Kem>::PublicKey) -> Recipient {
        Recipient::MlKem768P256Tag(Box::new(Self::from_bytes(&pk.to_bytes()).unwrap()))
    }

    fn parse(stanza: Stanza) -> Option<Result<Self::Line, ()>> {
        Self::Line::from_stanza(stanza)
    }

    fn unwrap_file_key(
        line: &Self::Line,
        sk: &<Self::Kem as Kem>::PrivateKey,
    ) -> Result<FileKey, ()> {
        line.unwrap_file_key_internal::<Self::Kem>(sk)
    }

    fn tag(version: StanzaVersion) -> &'static str {
        version.mlkem768p256tag_recipient_tag()
    }

    fn info(version: StanzaVersion) -> &'static str {
        version.mlkem768p256tag_salt()
    }

    fn stanza_tag(
        pk: &<Self::Kem as Kem>::PublicKey,
        enc: &<Self::Kem as Kem>::EncappedKey,
        version: StanzaVersion,
    ) -> [u8; 4] {
        match Self::recipient(pk) {
            Recipient::MlKem768P256Tag(recipient) => recipient.stanza_tag(enc, version),
            _ => unreachable!(),
        }
    }
}

fn copy_stanza(stanza: &Stanza) -> Stanza {
    Stanza {
        tag: stanza.tag.clone(),
        args: stanza.args.clone(),
        body: stanza.body.clone(),
    }
}

fn stub(recipient: &Recipient) -> key::Stub {
    key::Stub::new(Serial::from(42), RetiredSlotId::R1, recipient)
}

fn legacy_stub(recipient: &Recipient) -> key::Stub {
    let mut bytes = Vec::with_capacity(9);
    bytes.extend_from_slice(&42u32.to_le_bytes());
    bytes.push(RetiredSlotId::R1.into());
    bytes.extend_from_slice(&recipient.static_tag());
    key::Stub::from_bytes(&bytes, 0).expect("valid legacy stub")
}

fn stanza<R: TaggedRecipient>(
    version: StanzaVersion,
    pk: &<R::Kem as Kem>::PublicKey,
    file_key: &FileKey,
) -> Stanza {
    let (enc, body) = hpke_seal::<R::Kem, _>(
        pk,
        R::info(version).as_bytes(),
        file_key.expose_secret(),
        &mut UnwrapErr(SysRng),
    );
    let tag = R::stanza_tag(pk, &enc, version);
    Stanza {
        tag: R::tag(version).to_owned(),
        args: vec![
            BASE64_STANDARD_NO_PAD.encode(tag),
            BASE64_STANDARD_NO_PAD.encode(enc.to_bytes()),
        ],
        body,
    }
}

fn round_trip<R: TaggedRecipient>() {
    let (sk, pk) = R::Kem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
    let (_, other_pk) = R::Kem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
    let recipient = R::recipient(&pk);
    let other = R::recipient(&other_pk);
    let file_key = FileKey::init_with_mut(|key| key.fill(7));

    let wrapped = recipient.wrap_file_key(&file_key);
    assert_eq!(wrapped.tag, R::tag(StanzaVersion::V2));
    let supported = SupportedStanza::parse(copy_stanza(&wrapped))
        .unwrap()
        .ok()
        .unwrap();
    assert!(supported.matches_stub(&stub(&recipient)));
    let line = R::parse(wrapped).unwrap().ok().unwrap();
    assert_eq!(
        R::unwrap_file_key(&line, &sk).unwrap().expose_secret(),
        file_key.expose_secret(),
    );

    for version in [StanzaVersion::V1, StanzaVersion::V2] {
        let stanza = stanza::<R>(version, &pk, &file_key);
        let supported = SupportedStanza::parse(copy_stanza(&stanza))
            .unwrap()
            .ok()
            .unwrap();
        assert!(supported.matches_stub(&stub(&recipient)));
        assert!(!supported.matches_stub(&legacy_stub(&recipient)));
        assert!(!supported.matches_stub(&stub(&other)));
        let line = R::parse(copy_stanza(&stanza)).unwrap().ok().unwrap();
        assert_eq!(
            R::unwrap_file_key(&line, &sk).unwrap().expose_secret(),
            file_key.expose_secret(),
        );

        let mut tampered = copy_stanza(&stanza);
        tampered.body[0] ^= 1;
        let line = R::parse(tampered).unwrap().ok().unwrap();
        assert!(R::unwrap_file_key(&line, &sk).is_err());

        let mut tampered = copy_stanza(&stanza);
        tampered.args[0] = BASE64_STANDARD_NO_PAD.encode([0; 4]);
        let line = SupportedStanza::parse(tampered).unwrap().ok().unwrap();
        assert!(!line.matches_stub(&stub(&recipient)));

        let other_version = match version {
            StanzaVersion::V1 => StanzaVersion::V2,
            StanzaVersion::V2 => StanzaVersion::V1,
        };
        let mut renamed = stanza;
        renamed.tag = R::tag(other_version).to_owned();
        let supported = SupportedStanza::parse(copy_stanza(&renamed))
            .unwrap()
            .ok()
            .unwrap();
        assert!(!supported.matches_stub(&stub(&recipient)));
        let line = R::parse(renamed).unwrap().ok().unwrap();
        assert!(R::unwrap_file_key(&line, &sk).is_err());
    }
}

fn malformed_stanzas<R: TaggedRecipient>() {
    let (sk, pk) = R::Kem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
    let file_key = FileKey::init_with_mut(|key| key.fill(7));
    for version in [StanzaVersion::V1, StanzaVersion::V2] {
        let valid = stanza::<R>(version, &pk, &file_key);
        for args in [
            vec![],
            vec![valid.args[0].clone()],
            vec![valid.args[0].clone(), valid.args[1].clone(), "extra".into()],
            vec![format!("{}==", valid.args[0]), valid.args[1].clone()],
            // Nonzero trailing bits are not a canonical encoding of the same tag.
            vec![format!("{}B", &valid.args[0][..5]), valid.args[1].clone()],
            vec![BASE64_STANDARD_NO_PAD.encode([0; 3]), valid.args[1].clone()],
            vec![BASE64_STANDARD_NO_PAD.encode([0; 5]), valid.args[1].clone()],
            vec![valid.args[0].clone(), format!("{}=", valid.args[1])],
            vec![valid.args[0].clone(), "!".repeat(valid.args[1].len())],
            vec![
                valid.args[0].clone(),
                BASE64_STANDARD_NO_PAD.encode([0; 65]),
            ],
        ] {
            let mut invalid = copy_stanza(&valid);
            invalid.args = args;
            assert!(matches!(R::parse(invalid), Some(Err(()))));
        }
        for len in [0, 16, 31, 33, 48] {
            let mut invalid = copy_stanza(&valid);
            invalid.body.resize(len, 0);
            if let Ok(line) = R::parse(invalid).unwrap() {
                assert!(R::unwrap_file_key(&line, &sk).is_err());
            }
        }
        let mut unknown = valid;
        unknown.tag.push_str("-unknown");
        assert!(R::parse(unknown).is_none());
    }
}

#[test]
fn p256tag_v2_spec_example() {
    // C2SP PR #402, age.md at bb02fbc3a784f97d4ee57e83b1efe5cf88cd0158.
    let (_, bytes) =
        bech32::decode("age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e")
            .unwrap();
    let recipient = Recipient::P256Tag(p256tag::Recipient::from_bytes(&bytes).unwrap());
    let stanza = Stanza {
        tag: "p256tagv2".into(),
        args: vec![
            "idJmVA".into(),
            "BAoYvFAw3baxRfVmEsGXFQQDTWXQm+AoP36r8PPxWojy6MfRmVhDt8bnCCD7sq28S8RPaMzeILpNFwUHtjFygSo".into(),
        ],
        body: BASE64_STANDARD_NO_PAD
            .decode("J5WmO5MSY55Y8xcdjcAwNlD1nKb/atUHmJhHLiJlzjE")
            .unwrap(),
    };
    let line = SupportedStanza::parse(stanza).unwrap().ok().unwrap();
    assert!(line.matches_stub(&stub(&recipient)));
}

#[test]
fn p256tag_round_trip() {
    round_trip::<p256tag::Recipient>();
}

#[test]
fn mlkem768p256tag_round_trip() {
    round_trip::<mlkem768p256tag::Recipient>();
}

#[test]
fn p256tag_malformed_stanzas() {
    malformed_stanzas::<p256tag::Recipient>();
}

#[test]
fn mlkem768p256tag_malformed_stanzas() {
    malformed_stanzas::<mlkem768p256tag::Recipient>();
}

#[test]
fn hybrid_v2_tag_covers_post_quantum_key() {
    type HybridKem = hpke::kem::MlKem768P256;
    let (_, pk) = HybridKem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
    let (_, other_pk) = HybridKem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
    let recipient = <mlkem768p256tag::Recipient as TaggedRecipient>::recipient(&pk);

    // Keep the P-256 portion unchanged while replacing the opaque PQ portion. This
    // exercises the wire encoding rather than relying on fields of the HPKE key type.
    let mut mixed_bytes = pk.to_bytes().to_vec();
    let other_bytes = other_pk.to_bytes();
    let ec_bytes = 65;
    let pq_bytes = mixed_bytes.len() - ec_bytes;
    let (mixed_pq, _) = mixed_bytes.split_at_mut(pq_bytes);
    let (other_pq, _) = other_bytes.split_at(other_bytes.len() - ec_bytes);
    mixed_pq.copy_from_slice(other_pq);
    let mixed_pk = <HybridKem as hpke::Kem>::PublicKey::from_bytes(&mixed_bytes).unwrap();
    let other = <mlkem768p256tag::Recipient as TaggedRecipient>::recipient(&mixed_pk);
    assert_eq!(recipient.static_tag(), other.static_tag());

    let file_key = FileKey::init_with_mut(|key| key.fill(7));
    let line: Stanza = recipient.wrap_file_key(&file_key);
    let line = SupportedStanza::parse(line).unwrap().ok().unwrap();
    assert!(line.matches_stub(&stub(&recipient)));
    assert!(!line.matches_stub(&stub(&other)));
}

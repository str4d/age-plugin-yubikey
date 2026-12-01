use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use age_core::secrecy::zeroize::Zeroizing;
use yubikey::piv::{RetiredSlotId, SlotId};

use super::{Entry, HYBRID_ENTRY, MAGIC, SlotData, encode_iris, parse_iris};

fn object() -> SlotData {
    SlotData::new(SlotId::Retired(RetiredSlotId::R1), b"public key SPKI")
}

#[test]
fn plaintext_and_sealed_round_trips_preserve_unknown_entries() {
    for key in [None, Some([42; 32])] {
        let mut object = object();
        let unknown = Entry {
            name: b"example.org/other".to_vec(),
            kind: 0xfe,
            value: Zeroizing::new(vec![1, 2, 3]),
        };
        object.entries.push(unknown.clone());
        object.set_hybrid_key(b"seed PKCS#8", key.as_ref()).unwrap();
        let encoded = object.encode().unwrap();
        let unknown_end = MAGIC.len() + 32 + 1 + unknown.name.len() + 3 + unknown.value.len();
        let unknown_encoding = encoded[MAGIC.len() + 32..unknown_end].to_vec();
        assert!(encoded.starts_with(MAGIC));
        assert_eq!(object.object_id, 0x5fa182);
        let mut parsed = self::object();
        parsed.parse(&encoded).unwrap();
        assert!(parsed.entries[0] == unknown);
        assert_eq!(parsed.is_sealed().unwrap(), key.is_some());
        assert_eq!(&**parsed.hybrid_key(key.as_ref()).unwrap(), b"seed PKCS#8");
        parsed.set_hybrid_key(b"replacement", key.as_ref()).unwrap();
        assert_eq!(
            &parsed.encode().unwrap()[MAGIC.len() + 32..unknown_end],
            unknown_encoding
        );
        assert!(parsed.entries[0] == unknown);
        assert_eq!(parsed.entries.len(), 2);
    }
}

#[test]
fn sealed_entry_binds_object_slot_key_and_name() {
    let key = [42; 32];
    let mut object = object();
    // A fixed, independently constructed AEAD input verifies the exact AD order.
    let mut aad = vec![0x5f, 0xa1, 0x82];
    aad.extend_from_slice(&object.binding);
    aad.extend_from_slice(HYBRID_ENTRY);
    let ciphertext = Aes256Gcm::new((&key).into())
        .encrypt(
            Nonce::from_slice(&[0; 12]),
            Payload {
                msg: b"private key",
                aad: &aad,
            },
        )
        .unwrap();
    object.entries.push(Entry {
        name: HYBRID_ENTRY.to_vec(),
        kind: 1,
        value: Zeroizing::new([vec![0; 12], ciphertext].concat()),
    });
    assert_eq!(&**object.hybrid_key(Some(&key)).unwrap(), b"private key");
    assert!(object.hybrid_key(None).is_err());
    assert!(object.hybrid_key(Some(&[43; 32])).is_err());
    object.object_id ^= 1;
    assert!(object.hybrid_key(Some(&key)).is_err());
    object.object_id ^= 1;
    object.binding[0] ^= 1;
    assert!(object.hybrid_key(Some(&key)).is_err());
    object.binding[0] ^= 1;
    object.entries[0].value[12] ^= 1;
    assert!(object.hybrid_key(Some(&key)).is_err());
    for len in [0, 1, 11, 12, 13, 27] {
        object.entries[0].value.resize(len, 0);
        assert!(object.hybrid_key(Some(&key)).is_err());
    }
}

#[test]
fn stale_binding_is_ignored() {
    let mut object = object();
    object.set_hybrid_key(b"old key", None).unwrap();
    let mut encoded = object.encode().unwrap();
    encoded[MAGIC.len()] ^= 1;
    object.parse(&encoded).unwrap();
    assert!(object.entries.is_empty());
    assert!(object.hybrid_key(None).is_err());
}

#[test]
fn malformed_and_duplicate_entries_are_rejected() {
    let mut object = object();
    object.set_hybrid_key(b"seed", None).unwrap();
    let encoded = object.encode().unwrap();
    // A truncated magic is a foreign object; anything after the magic is malformed.
    for len in super::MAGIC.len()..encoded.len() {
        let mut parsed = self::object();
        assert!(
            parsed.parse(&encoded[..len]).is_err(),
            "prefix length {len}"
        );
    }
    object.entries.push(object.entries[0].clone());
    assert!(self::object().parse(&object.encode().unwrap()).is_err());
    object.entries.truncate(1);
    for name in [vec![], b"has space".to_vec(), vec![0x7f], vec![0x80]] {
        object.entries[0].name = name;
        assert!(self::object().parse(&object.encode().unwrap()).is_err());
    }
}

#[test]
fn classification_recognizes_only_named_supported_entries() {
    let mut object = object();
    assert_eq!(
        object.classify_entries(),
        super::SlotDataClassification::Missing
    );

    object.entries.push(Entry {
        name: HYBRID_ENTRY.to_vec(),
        kind: 0,
        value: Zeroizing::new(vec![1]),
    });
    assert_eq!(
        object.classify_entries(),
        super::SlotDataClassification::Bound {
            has_hybrid_key: true
        }
    );

    object.entries[0].kind = 1;
    assert_eq!(
        object.classify_entries(),
        super::SlotDataClassification::Bound {
            has_hybrid_key: true
        }
    );

    object.entries[0].kind = 2;
    assert_eq!(
        object.classify_entries(),
        super::SlotDataClassification::StaleOrUnknown
    );
}

#[test]
fn classification_ignores_stale_and_other_entries() {
    let mut object = object();
    object.entries.push(Entry {
        name: b"other.example/reserved".to_vec(),
        kind: 0,
        value: Zeroizing::new(vec![1]),
    });
    assert_eq!(
        object.classify_entries(),
        super::SlotDataClassification::StaleOrUnknown
    );
    let encoded = object.encode().unwrap();
    object.binding[0] ^= 1;
    assert!(object.parse(&encoded).is_ok());
    assert!(object.entries.is_empty());
}

#[test]
fn reserved_entry_type_is_not_used_or_overwritten() {
    let mut object = object();
    object.entries.push(Entry {
        name: HYBRID_ENTRY.to_vec(),
        kind: 2,
        value: Zeroizing::new(vec![7]),
    });
    assert!(object.is_sealed().is_err());
    assert!(object.hybrid_key(None).is_err());
    assert!(object.set_hybrid_key(b"new", None).is_err());
    assert_eq!(&**object.entries[0].value, &[7]);
}

#[test]
fn iris_lengths_and_reserved_fields_are_preserved() {
    for len in [0, 100, 250, 300] {
        let mut fields = Zeroizing::new(vec![0xc2]);
        super::encode_len(len, &mut fields).unwrap();
        fields.extend_from_slice(&vec![0x55; len]);
        // A reserved high-tag-number BER field.
        fields.extend_from_slice(&[0xdf, 0x81, 0x01, 1, 42]);
        let original = fields.clone();
        let encoded = encode_iris(&mut fields, &[7; 32]).unwrap();
        let (parsed, key) = parse_iris(&encoded).unwrap();
        assert!(parsed.starts_with(&original));
        assert_eq!(*key.unwrap(), [7; 32]);
        assert_eq!(parsed, fields);
    }
}

#[derive(Default)]
struct IrisStore {
    object: Option<yubikey::Buffer>,
    reads: usize,
    writes: usize,
    fail_write: bool,
    // Simulate a different writer or a device error between PUT and the verifying GET.
    readback: Option<Result<Option<yubikey::Buffer>, crate::error::Error>>,
}

impl super::ObjectStore for IrisStore {
    fn read_object(&mut self, id: u32) -> Result<Option<yubikey::Buffer>, crate::error::Error> {
        assert_eq!(id, super::IRIS_OBJECT);
        self.reads += 1;
        if self.writes > 0
            && let Some(result) = self.readback.take()
        {
            return result;
        }
        Ok(self.object.clone())
    }

    fn write_object(&mut self, id: u32, bytes: &[u8]) -> Result<(), crate::error::Error> {
        assert_eq!(id, super::IRIS_OBJECT);
        self.writes += 1;
        if self.fail_write {
            return Err(crate::error::Error::InvalidPivData);
        }
        self.object = Some(Zeroizing::new(bytes.to_vec()));
        Ok(())
    }
}

#[test]
fn existing_sealing_key_is_never_replaced() {
    let mut fields = Zeroizing::new(vec![0xc2, 1, 42]);
    let mut store = IrisStore {
        object: Some(encode_iris(&mut fields, &[7; 32]).unwrap()),
        ..IrisStore::default()
    };
    assert_eq!(*super::ensure_iris_key(&mut store).unwrap(), [7; 32]);
    assert_eq!((store.reads, store.writes), (1, 0));
    store.object = Some(Zeroizing::new(vec![0xe0, 0]));
    assert!(super::ensure_iris_key(&mut store).is_err());
    assert_eq!(store.writes, 0);
}

#[test]
fn new_sealing_key_is_persisted_before_use() {
    let mut store = IrisStore::default();
    let key = super::ensure_iris_key(&mut store).unwrap();
    assert_eq!(
        *parse_iris(&store.object.unwrap()).unwrap().1.unwrap(),
        *key
    );
    assert_eq!((store.reads, store.writes), (2, 1));

    let mut store = IrisStore {
        fail_write: true,
        ..IrisStore::default()
    };
    assert!(super::ensure_iris_key(&mut store).is_err());
    assert_eq!((store.reads, store.writes), (1, 1));
}

#[test]
fn unconfirmed_sealing_key_is_not_used_or_rewritten() {
    use crate::error::Error;

    let mut fields = Zeroizing::new(vec![0xc2, 1, 42]);
    let other_object = encode_iris(&mut fields, &[7; 32]).unwrap();
    for readback in [Ok(Some(other_object)), Ok(None), Err(Error::InvalidPivData)] {
        let read_failed = readback.is_err();
        let mut store = IrisStore {
            readback: Some(readback),
            ..IrisStore::default()
        };
        let result = super::ensure_iris_key(&mut store);
        if read_failed {
            assert!(matches!(result, Err(Error::InvalidPivData)));
        } else {
            assert!(matches!(result, Err(Error::PivDataWriteMismatch)));
        }
        assert_eq!((store.reads, store.writes), (2, 1));
    }
}

#[test]
fn invalid_iris_objects_are_rejected_without_replacing_key() {
    for bytes in [
        vec![],
        vec![0x53, 0],
        vec![0xe1, 0x80],
        vec![0xe1, 1, 0xc1],
        vec![0xe1, 3, 0xc1, 1, 0],
    ] {
        assert!(parse_iris(&bytes).is_err());
    }
    let mut fields = Zeroizing::new(vec![]);
    let encoded = encode_iris(&mut fields, &[7; 32]).unwrap();
    for len in 0..encoded.len() {
        assert!(parse_iris(&encoded[..len]).is_err());
    }
    let mut duplicate = encoded.to_vec();
    duplicate.extend_from_slice(&[0xc1, 32]);
    duplicate.extend_from_slice(&[7; 32]);
    duplicate[1] += 34;
    assert!(parse_iris(&duplicate).is_err());
    assert!(parse_iris(&[0xe1, 0]).unwrap().1.is_none());
}

#[test]
fn foreign_objects_are_ignored_but_never_overwritten() {
    let mut valid = object();
    valid.set_hybrid_key(b"seed", None).unwrap();
    let encoded = valid.encode().unwrap();
    let mut wrong_magic = encoded.to_vec();
    wrong_magic[0] ^= 1;

    for bytes in [
        &[][..],
        &[0x53, 0x00][..],
        &encoded[..super::MAGIC.len() - 1],
        &wrong_magic[..],
    ] {
        let mut object = object();
        // Parsing replaces any earlier state, so a foreign object leaves no entries.
        object.parse(&encoded).unwrap();
        object.parse(bytes).unwrap();
        assert!(object.entries.is_empty());
        assert_eq!(
            object.classify_entries(),
            super::SlotDataClassification::StaleOrUnknown
        );
        assert!(object.is_sealed().is_err());
        assert!(object.hybrid_key(None).is_err());
        object.set_hybrid_key(b"seed", None).unwrap();
        assert!(object.check_writable().is_err());
    }

    let mut object = object();
    object.parse(&[0]).unwrap();
    object.parse(&encoded).unwrap();
    assert!(object.check_writable().is_ok());
    assert_eq!(
        object.classify_entries(),
        super::SlotDataClassification::Bound {
            has_hybrid_key: true
        }
    );
}

#[test]
fn failures_are_reported_with_their_cause() {
    use crate::error::Error;

    // No entry for this key.
    let empty = object();
    assert!(matches!(empty.is_sealed(), Err(Error::HybridKeyMissing)));
    assert!(matches!(
        empty.hybrid_key(None),
        Err(Error::HybridKeyMissing)
    ));

    // A sealed entry without a sealing key, with the wrong one, or too short to unseal.
    let mut sealed = object();
    sealed.set_hybrid_key(b"seed", Some(&[7; 32])).unwrap();
    assert!(matches!(
        sealed.hybrid_key(None),
        Err(Error::SealingKeyUnavailable)
    ));
    assert!(matches!(
        sealed.hybrid_key(Some(&[8; 32])),
        Err(Error::HybridKeyInvalid)
    ));
    sealed.entries[0].value.truncate(11);
    assert!(matches!(
        sealed.hybrid_key(Some(&[7; 32])),
        Err(Error::HybridKeyInvalid)
    ));

    // An entry type reserved for a future specification.
    let mut reserved = object();
    reserved.set_hybrid_key(b"seed", None).unwrap();
    reserved.entries[0].kind = 2;
    assert!(matches!(
        reserved.is_sealed(),
        Err(Error::UnsupportedPivDataEntry)
    ));
    assert!(matches!(
        reserved.hybrid_key(None),
        Err(Error::UnsupportedPivDataEntry)
    ));
    assert!(matches!(
        reserved.set_hybrid_key(b"seed", None),
        Err(Error::UnsupportedPivDataEntry)
    ));

    // Data that was not written for piv-data.
    let mut foreign = object();
    foreign.parse(&[0x53, 0x00]).unwrap();
    assert!(matches!(
        foreign.check_writable(),
        Err(Error::ForeignPivData)
    ));

    // A piv-data object that is malformed.
    let mut valid = object();
    valid.set_hybrid_key(b"seed", None).unwrap();
    let encoded = valid.encode().unwrap();
    assert!(matches!(
        object().parse(&encoded[..encoded.len() - 1]),
        Err(Error::InvalidPivData)
    ));

    // An Iris object that is not in the piv-data layout.
    for bytes in [&[][..], &[0x53, 0], &[0xe1, 3, 0xc1, 1, 0]] {
        assert!(matches!(
            parse_iris(bytes),
            Err(Error::SealingKeyUnavailable)
        ));
    }
}

#[test]
fn every_hybrid_storage_error_has_a_distinct_message() {
    use crate::error::Error;

    let messages = [
        Error::ForeignPivData,
        Error::HybridKeyInvalid,
        Error::HybridKeyMissing,
        Error::HybridKeyPolicyMismatch,
        Error::InvalidPivData,
        Error::SealingKeyUnavailable,
        Error::UnsupportedPivDataEntry,
    ]
    .map(|error| {
        let message = error.hybrid_storage_message().unwrap();
        // The command-line error is the same message.
        assert!(format!("{error:?}").starts_with(&message));
        message
    });
    for (i, message) in messages.iter().enumerate() {
        assert!(!message.is_empty());
        assert!(!messages[..i].contains(message), "{message}");
    }
    assert!(
        Error::PivDataWriteMismatch
            .hybrid_storage_message()
            .is_none()
    );
}

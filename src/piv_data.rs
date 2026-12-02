//! Slot-associated application data and PIN-protected sealing keys from C2SP piv-data.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use std::io;

use age_core::secrecy::zeroize::Zeroizing;
use rand::{TryRng, rngs::SysRng};
use sha2::{Digest, Sha256};
use yubikey::{YubiKey, piv::SlotId};

use crate::error::Error;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SlotOccupancy {
    Empty,
    Certificate,
    DataWithoutCertificate,
}

impl SlotOccupancy {
    pub(crate) fn read(
        yubikey: &mut YubiKey,
        slot: yubikey::piv::RetiredSlotId,
    ) -> Result<Self, Error> {
        if crate::occupancy::certificate_exists(yubikey, slot)? {
            Ok(Self::Certificate)
        } else if SlotData::exists(yubikey, SlotId::Retired(slot))? {
            Ok(Self::DataWithoutCertificate)
        } else {
            Ok(Self::Empty)
        }
    }
}

const MAGIC: &[u8] = b"c2sp.org/piv-data";
const IRIS_OBJECT: u32 = 0x5fc121;
pub(crate) const HYBRID_ENTRY: &[u8] = b"c2sp.org/piv-hybrid";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SlotDataClassification {
    Missing,
    StaleOrUnknown,
    Unusable,
    Bound { has_hybrid_key: bool },
}

fn invalid() -> Error {
    Error::InvalidPivData
}

#[derive(Clone, PartialEq)]
struct Entry {
    name: Vec<u8>,
    kind: u8,
    value: Zeroizing<Vec<u8>>,
}

/// A data object bound to the normalized SubjectPublicKeyInfo of a key slot.
pub(crate) struct SlotData {
    object_id: u32,
    binding: [u8; 32],
    entries: Vec<Entry>,
    /// Whether the object on the token is something other than a piv-data object.
    foreign: bool,
}

impl SlotData {
    pub(crate) fn new(slot: SlotId, spki: &[u8]) -> Self {
        Self {
            object_id: 0x5fa100 | u8::from(slot) as u32,
            binding: Sha256::digest(spki).into(),
            entries: vec![],
            foreign: false,
        }
    }

    fn parse(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.entries.clear();
        // An object without the magic was not written for piv-data. It says nothing
        // about this key, so it is not read, but it is not ours to overwrite either.
        self.foreign = !bytes.starts_with(MAGIC);
        if self.foreign {
            return Ok(());
        }
        let bytes = &bytes[MAGIC.len()..];
        let (binding, mut bytes) = split(bytes, 32)?;
        // Objects left behind by another key in this slot do not apply to this key.
        if binding != self.binding {
            return Ok(());
        }
        let mut entries = vec![];
        while !bytes.is_empty() {
            let (length, rest) = split(bytes, 1)?;
            let (name, rest) = split(rest, length[0] as usize)?;
            if name.is_empty() || !name.iter().all(|b| (0x21..=0x7e).contains(b)) {
                return Err(invalid());
            }
            let (header, rest) = split(rest, 3)?;
            let len = u16::from_be_bytes([header[1], header[2]]) as usize;
            let (value, rest) = split(rest, len)?;
            if entries.iter().any(|entry: &Entry| entry.name == name) {
                return Err(invalid());
            }
            entries.push(Entry {
                name: name.to_vec(),
                kind: header[0],
                value: Zeroizing::new(value.to_vec()),
            });
            bytes = rest;
        }
        if entries.is_empty() {
            return Err(invalid());
        }
        self.entries = entries;
        Ok(())
    }

    pub(crate) fn read(yubikey: &mut YubiKey, slot: SlotId, spki: &[u8]) -> Result<Self, Error> {
        let mut object = Self::new(slot, spki);
        if let Some(bytes) = yubikey.read_object(object.object_id)? {
            object.parse(&bytes)?;
        }
        Ok(object)
    }

    /// Returns whether the slot's data object exists, without requiring a certificate.
    pub(crate) fn exists(yubikey: &mut YubiKey, slot: SlotId) -> Result<bool, Error> {
        Ok(yubikey
            .read_object(Self::new(slot, &[]).object_id)?
            .is_some())
    }

    /// Classifies the slot object without unsealing or interpreting private-key bytes.
    pub(crate) fn classify(
        yubikey: &mut YubiKey,
        slot: SlotId,
        spki: &[u8],
    ) -> Result<SlotDataClassification, Error> {
        let object = Self::read(yubikey, slot, spki)?;
        Ok(object.classify_entries())
    }

    fn classify_entries(&self) -> SlotDataClassification {
        if self.foreign {
            return SlotDataClassification::StaleOrUnknown;
        }
        if self.entries.is_empty() {
            return SlotDataClassification::Missing;
        }
        match self.entries.iter().find(|entry| entry.name == HYBRID_ENTRY) {
            Some(Entry { kind: 0 | 1, .. }) => SlotDataClassification::Bound {
                has_hybrid_key: true,
            },
            // Unknown and reserved entries do not claim a slot for this plugin.
            _ => SlotDataClassification::StaleOrUnknown,
        }
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut bytes = Zeroizing::new(MAGIC.to_vec());
        bytes.extend_from_slice(&self.binding);
        for entry in &self.entries {
            bytes.push(u8::try_from(entry.name.len()).map_err(|_| invalid())?);
            bytes.extend_from_slice(&entry.name);
            bytes.push(entry.kind);
            bytes.extend_from_slice(
                &u16::try_from(entry.value.len())
                    .map_err(|_| invalid())?
                    .to_be_bytes(),
            );
            bytes.extend_from_slice(&entry.value);
        }
        Ok(bytes)
    }

    fn aad(&self, name: &[u8]) -> Vec<u8> {
        let mut aad = self.object_id.to_be_bytes()[1..].to_vec();
        aad.extend_from_slice(&self.binding);
        aad.extend_from_slice(name);
        aad
    }

    pub(crate) fn is_sealed(&self) -> Result<bool, Error> {
        match self.entries.iter().find(|e| e.name == HYBRID_ENTRY) {
            Some(Entry { kind: 0, .. }) => Ok(false),
            Some(Entry { kind: 1, .. }) => Ok(true),
            Some(_) => Err(Error::UnsupportedPivDataEntry),
            None => Err(Error::HybridKeyMissing),
        }
    }

    pub(crate) fn hybrid_key(
        &self,
        sealing_key: Option<&[u8; 32]>,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.name == HYBRID_ENTRY)
            .ok_or(Error::HybridKeyMissing)?;
        match entry.kind {
            0 => Ok(entry.value.clone()),
            1 => {
                let key = sealing_key.ok_or(Error::SealingKeyUnavailable)?;
                let (nonce, ciphertext) =
                    split(&entry.value, 12).map_err(|_| Error::HybridKeyInvalid)?;
                let plaintext = Aes256Gcm::new(key.into())
                    .decrypt(
                        &Nonce::try_from(nonce).map_err(|_| Error::HybridKeyInvalid)?,
                        Payload {
                            msg: ciphertext,
                            aad: &self.aad(HYBRID_ENTRY),
                        },
                    )
                    .map_err(|_| Error::HybridKeyInvalid)?;
                Ok(Zeroizing::new(plaintext))
            }
            _ => Err(Error::UnsupportedPivDataEntry),
        }
    }

    pub(crate) fn set_hybrid_key(
        &mut self,
        value: &[u8],
        sealing_key: Option<&[u8; 32]>,
    ) -> Result<(), Error> {
        if self
            .entries
            .iter()
            .any(|e| e.name == HYBRID_ENTRY && e.kind > 1)
        {
            // Reserved types belong to a future specification and must be preserved.
            return Err(Error::UnsupportedPivDataEntry);
        }
        let (kind, value) = if let Some(key) = sealing_key {
            let mut nonce = [0; 12];
            SysRng
                .try_fill_bytes(&mut nonce)
                .map_err(|error| Error::Io(io::Error::other(error)))?;
            let ciphertext = Aes256Gcm::new(key.into())
                .encrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: value,
                        aad: &self.aad(HYBRID_ENTRY),
                    },
                )
                .map_err(|_| invalid())?;
            (1, [nonce.as_slice(), ciphertext.as_slice()].concat())
        } else {
            (0, value.to_vec())
        };
        self.entries.retain(|e| e.name != HYBRID_ENTRY);
        self.entries.push(Entry {
            name: HYBRID_ENTRY.to_vec(),
            kind,
            value: Zeroizing::new(value),
        });
        Ok(())
    }

    /// A foreign object in this slot's data object ID must not be replaced.
    fn check_writable(&self) -> Result<(), Error> {
        if self.foreign {
            Err(Error::ForeignPivData)
        } else {
            Ok(())
        }
    }

    pub(crate) fn write(&self, yubikey: &mut YubiKey) -> Result<(), Error> {
        self.check_writable()?;
        yubikey.write_object(self.object_id, &self.encode()?)
    }
}

fn split(bytes: &[u8], len: usize) -> Result<(&[u8], &[u8]), Error> {
    if bytes.len() < len {
        Err(invalid())
    } else {
        Ok(bytes.split_at(len))
    }
}

/// Reads the Iris object only after PIN verification (and any PIN-always private
/// key operation). Never call this between VERIFY and that private key operation.
pub(crate) fn sealing_key(yubikey: &mut YubiKey) -> Result<Zeroizing<[u8; 32]>, Error> {
    let bytes = yubikey
        .read_object(IRIS_OBJECT)?
        .ok_or(Error::SealingKeyUnavailable)?;
    let (_, key) = parse_iris(&bytes)?;
    key.ok_or(Error::SealingKeyUnavailable)
}

/// Must be called while authenticated with both the PIN and management key.
pub(crate) fn ensure_sealing_key(yubikey: &mut YubiKey) -> Result<Zeroizing<[u8; 32]>, Error> {
    ensure_iris_key(yubikey)
}

fn ensure_iris_key(store: &mut impl ObjectStore) -> Result<Zeroizing<[u8; 32]>, Error> {
    store.update_object(IRIS_OBJECT, |bytes| {
        let (mut fields, key) = match bytes {
            Some(bytes) => parse_iris(bytes)?,
            None => (Zeroizing::new(vec![]), None),
        };
        if let Some(key) = key {
            return Ok((key, None));
        }
        let mut key = Zeroizing::new([0; 32]);
        SysRng
            .try_fill_bytes(key.as_mut())
            .map_err(|error| Error::Io(io::Error::other(error)))?;
        let bytes = encode_iris(&mut fields, &key)?;
        Ok((key, Some(bytes)))
    })
}

fn encode_iris(fields: &mut Vec<u8>, key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, Error> {
    fields.extend_from_slice(&[0xc1, 32]);
    fields.extend_from_slice(key);
    let mut bytes = Zeroizing::new(vec![0xe1]);
    encode_len(fields.len(), &mut bytes)?;
    bytes.extend_from_slice(fields);
    Ok(bytes)
}

type IrisContents = (Zeroizing<Vec<u8>>, Option<Zeroizing<[u8; 32]>>);

fn parse_iris(bytes: &[u8]) -> Result<IrisContents, Error> {
    // An Iris object that isn't in the piv-data layout can't provide a sealing key,
    // and must not be replaced with one.
    parse_iris_fields(bytes).map_err(|_| Error::SealingKeyUnavailable)
}

fn parse_iris_fields(bytes: &[u8]) -> Result<IrisContents, Error> {
    let (tag, bytes) = split(bytes, 1)?;
    if tag != [0xe1] {
        return Err(invalid());
    }
    let (fields, rest) = tlv_value(bytes)?;
    if !rest.is_empty() {
        return Err(invalid());
    }
    let mut key = None;
    let mut remaining = fields;
    while !remaining.is_empty() {
        let (tag, mut rest) = split(remaining, 1)?;
        if tag[0] & 0x1f == 0x1f {
            // Reserved fields may use BER high-tag-number form. Preserve their
            // original encoding instead of interpreting or rewriting them.
            loop {
                let (next, remaining) = split(rest, 1)?;
                rest = remaining;
                if next[0] & 0x80 == 0 {
                    break;
                }
            }
        }
        let (value, rest) = tlv_value(rest)?;
        if tag == [0xc1] {
            if key.is_some() {
                return Err(invalid());
            }
            key = Some(Zeroizing::new(value.try_into().map_err(|_| invalid())?));
        }
        remaining = rest;
    }
    Ok((Zeroizing::new(fields.to_vec()), key))
}

fn tlv_value(bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let (first, bytes) = split(bytes, 1)?;
    let (len, bytes) = match first[0] {
        n @ 0..=127 => (n as usize, bytes),
        0x81 => {
            let (len, rest) = split(bytes, 1)?;
            (len[0] as usize, rest)
        }
        0x82 => {
            let (len, rest) = split(bytes, 2)?;
            (u16::from_be_bytes([len[0], len[1]]) as usize, rest)
        }
        _ => return Err(invalid()),
    };
    split(bytes, len)
}

fn encode_len(len: usize, bytes: &mut Vec<u8>) -> Result<(), Error> {
    match len {
        0..=127 => bytes.push(len as u8),
        128..=255 => bytes.extend_from_slice(&[0x81, len as u8]),
        _ => {
            bytes.push(0x82);
            bytes.extend_from_slice(&u16::try_from(len).map_err(|_| invalid())?.to_be_bytes());
        }
    }
    Ok(())
}

trait ObjectStore {
    fn read_object(&mut self, id: u32) -> Result<Option<yubikey::Buffer>, Error>;
    fn write_object(&mut self, id: u32, bytes: &[u8]) -> Result<(), Error>;

    /// The callback returns its result and, only if needed, a replacement object.
    fn update_object<T>(
        &mut self,
        id: u32,
        update: impl FnOnce(Option<&[u8]>) -> Result<(T, Option<yubikey::Buffer>), Error>,
    ) -> Result<T, Error> {
        // TODO: Run the read and write in one card transaction when yubikey exposes it.
        // Read-back detects some concurrent writes, but not one after verification.
        let current = self.read_object(id)?;
        let (result, replacement) = update(current.as_deref().map(Vec::as_slice))?;
        if let Some(expected) = replacement {
            self.write_object(id, &expected)?;
            if self.read_object(id)?.as_ref() != Some(&expected) {
                // Do not retry: another writer may already be using its sealing key.
                return Err(Error::PivDataWriteMismatch);
            }
        }
        Ok(result)
    }
}

impl ObjectStore for YubiKey {
    fn read_object(&mut self, id: u32) -> Result<Option<yubikey::Buffer>, Error> {
        match self.fetch_object(id) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(yubikey::Error::NotFound) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn write_object(&mut self, id: u32, bytes: &[u8]) -> Result<(), Error> {
        let mut bytes = Zeroizing::new(bytes.to_vec());
        self.save_object(id, &mut bytes)?;
        Ok(())
    }
}

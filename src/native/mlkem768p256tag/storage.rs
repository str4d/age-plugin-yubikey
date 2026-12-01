//! C2SP piv-hybrid public-key extension and seed-only RFC 9935 private keys.

use age_core::secrecy::zeroize::Zeroizing;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use p256::pkcs8::EncodePublicKey;
use x509_cert::spki::SubjectPublicKeyInfoRef;
use yubikey::{PinPolicy, YubiKey, piv::SlotId};

use crate::{
    error::Error,
    piv_data::{self, SlotData},
};

use super::{PqPrivateKey, Recipient, expand_pq_key};

#[cfg(test)]
mod tests;

pub(crate) const PUBLIC_KEY_EXTENSION_OID: x509_cert::der::oid::ObjectIdentifier =
    x509_cert::der::oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.64829.3.1");

// SubjectPublicKeyInfo with id-alg-ml-kem-768, absent parameters, and a raw
// 1184-byte encapsulation key in a BIT STRING with zero unused bits.
const PUBLIC_PREFIX: &[u8] = &[
    0x30, 0x82, 0x04, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04,
    0x02, 0x03, 0x82, 0x04, 0xa1, 0x00,
];
// OneAsymmetricKey v1 (INTEGER 0), id-alg-ml-kem-768 with absent parameters,
// privateKey OCTET STRING containing the IMPLICIT [0] 64-byte seed choice.
const PRIVATE_PREFIX: &[u8] = &[
    0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x04, 0x02, 0x04, 0x42, 0x80, 0x40,
];

pub(super) fn public_key(bytes: &[u8]) -> Option<<MlKem768 as KemCore>::EncapsulationKey> {
    let raw = bytes.strip_prefix(PUBLIC_PREFIX)?;
    if raw.len() != 1184 {
        return None;
    }
    // Encapsulation-key decoding in ml-kem 0.2 reduces coefficients. Reject
    // noncanonical coefficients instead of silently accepting a different key.
    if raw[..1152].chunks_exact(3).any(|b| {
        let a = u16::from(b[0]) | ((u16::from(b[1]) & 0x0f) << 8);
        let c = (u16::from(b[1]) >> 4) | (u16::from(b[2]) << 4);
        a >= 3329 || c >= 3329
    }) {
        return None;
    }
    Some(<MlKem768 as KemCore>::EncapsulationKey::from_bytes(
        raw.try_into().ok()?,
    ))
}

/// Loads the seed-only OneAsymmetricKey v1 profile required by piv-hybrid.
pub(crate) fn private_key(bytes: &[u8], recipient: &Recipient) -> Result<PqPrivateKey, Error> {
    let seed = private_seed(bytes)?;
    let (dk, ek) = expand_pq_key(&seed);
    if ek != recipient.0.ek_pq {
        return Err(Error::HybridKeyInvalid);
    }
    Ok(dk)
}

pub(crate) fn public_key_der(recipient: &Recipient) -> Vec<u8> {
    [PUBLIC_PREFIX, recipient.0.ek_pq.as_bytes().as_slice()].concat()
}

pub(crate) fn store_private_key(
    yubikey: &mut YubiKey,
    slot: SlotId,
    spki: SubjectPublicKeyInfoRef<'_>,
    seed: &[u8; 64],
    pin_policy: PinPolicy,
) -> Result<(), Error> {
    let binding = p256_spki(spki)?;
    let mut data = SlotData::read(yubikey, slot, &binding)?;
    if !matches!(
        pin_policy,
        PinPolicy::Never | PinPolicy::Once | PinPolicy::Always
    ) {
        return Err(Error::HybridKeyPolicyMismatch);
    }
    // We just generated this key with `pin_policy`; this is also the policy we
    // record in its certificate. Older firmware cannot report it back to us.
    let (effective_pin, _) = crate::util::slot_policies(yubikey, slot, (Some(pin_policy), None))?;
    if effective_pin != Some(pin_policy) {
        return Err(Error::HybridKeyPolicyMismatch);
    }
    let key = if requires_sealed(effective_pin) {
        Some(piv_data::ensure_sealing_key(yubikey)?)
    } else {
        None
    };
    let encoded = private_key_der(seed);
    data.set_hybrid_key(&encoded, key.as_deref())?;
    data.write(yubikey)
}

pub(crate) fn p256_spki(spki: SubjectPublicKeyInfoRef<'_>) -> Result<Vec<u8>, Error> {
    let pk = p256::PublicKey::try_from(spki).map_err(|_| Error::InvalidPivData)?;
    pk.to_public_key_der()
        .map(|der| der.as_bytes().to_vec())
        .map_err(|_| Error::InvalidPivData)
}

fn private_key_der(seed: &[u8; 64]) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(PRIVATE_PREFIX.to_vec());
    bytes.extend_from_slice(seed);
    bytes
}

fn private_seed(bytes: &[u8]) -> Result<Zeroizing<[u8; 64]>, Error> {
    use x509_cert::{
        der::{
            Decode, Reader,
            asn1::{AnyRef, OctetStringRef},
            oid::ObjectIdentifier,
        },
        spki::AlgorithmIdentifierRef,
    };

    let (version, algorithm, private_key) = AnyRef::from_der(bytes)
        .and_then(|key| {
            key.sequence(|reader| {
                let version = reader.decode::<u8>()?;
                let algorithm = reader.decode::<AlgorithmIdentifierRef<'_>>()?;
                let private_key = reader.decode::<OctetStringRef<'_>>()?;
                Ok((version, algorithm, private_key))
            })
        })
        .map_err(|_| Error::HybridKeyInvalid)?;
    if version != 0
        || algorithm.oid != ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.2")
        || algorithm.parameters.is_some()
    {
        return Err(Error::HybridKeyInvalid);
    }
    // RFC 9935: the seed choice is [0] IMPLICIT OCTET STRING (SIZE (64)).
    let seed = private_key
        .as_bytes()
        .strip_prefix(&[0x80, 64])
        .ok_or(Error::HybridKeyInvalid)?;
    Ok(Zeroizing::new(
        seed.try_into().map_err(|_| Error::HybridKeyInvalid)?,
    ))
}

fn requires_sealed(policy: Option<PinPolicy>) -> bool {
    policy != Some(PinPolicy::Never)
}

pub(crate) fn load_private_key(
    yubikey: &mut YubiKey,
    slot: SlotId,
    spki: SubjectPublicKeyInfoRef<'_>,
    recipient: &Recipient,
    pin_policy: Option<PinPolicy>,
) -> Result<PqPrivateKey, Error> {
    let data = SlotData::read(yubikey, slot, &p256_spki(spki)?)?;
    let sealed = data.is_sealed()?;
    if sealed != requires_sealed(pin_policy) {
        return Err(Error::HybridKeyPolicyMismatch);
    }
    let key = if sealed {
        Some(piv_data::sealing_key(yubikey)?)
    } else {
        None
    };
    let private = data.hybrid_key(key.as_deref())?;
    private_key(&private, recipient)
}

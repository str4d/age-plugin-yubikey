use std::{fmt, str::FromStr, time::SystemTime};

use age_core::secrecy::zeroize::Zeroizing;
use dialoguer::Password;
use rand::{rngs::OsRng, RngCore};
use x509_cert::{
    der::referenced::OwnedToRef, serial_number::SerialNumber, spki::SubjectPublicKeyInfoRef,
    time::Validity,
};
use yubikey::{
    certificate::Certificate,
    piv::{generate as yubikey_generate, AlgorithmId, RetiredSlotId, SlotId},
    PinPolicy, TouchPolicy, YubiKey,
};

use crate::{
    error::Error,
    fl,
    key::{self, Stub},
    native::{mlkem768p256tag, p256tag},
    piv_data::SlotOccupancy,
    util::{Metadata, UsagePolicies},
    Recipient, USABLE_SLOTS,
};

mod certificate;
use certificate::subject as certificate_subject;

#[cfg(test)]
mod tests {
    use super::{slot_is_occupied, SlotOccupancy};

    #[test]
    fn empty_slot_is_available() {
        assert!(!slot_is_occupied(SlotOccupancy::Empty, false));
        assert!(!slot_is_occupied(SlotOccupancy::Empty, true));
    }

    #[test]
    fn certificate_requires_force() {
        assert!(slot_is_occupied(SlotOccupancy::Certificate, false));
        assert!(!slot_is_occupied(SlotOccupancy::Certificate, true));
    }

    #[test]
    fn data_without_certificate_requires_force() {
        assert!(slot_is_occupied(
            SlotOccupancy::DataWithoutCertificate,
            false
        ));
        assert!(!slot_is_occupied(
            SlotOccupancy::DataWithoutCertificate,
            true
        ));
    }
}

pub(crate) const DEFAULT_IDENTITY_TYPE: IdentityType = IdentityType::TagPq;
pub(crate) const DEFAULT_PIN_POLICY: PinPolicy = PinPolicy::Once;
pub(crate) const DEFAULT_TOUCH_POLICY: TouchPolicy = TouchPolicy::Always;

fn slot_is_occupied(occupancy: SlotOccupancy, force: bool) -> bool {
    match occupancy {
        SlotOccupancy::Empty => false,
        // A data object without a certificate is left behind if provisioning is
        // interrupted between storing the private component and publishing the
        // certificate. It is bound to a key that generation replaces, so piv-data
        // permits overwriting it; `--force` is the explicit request to do so.
        SlotOccupancy::Certificate | SlotOccupancy::DataWithoutCertificate => !force,
    }
}

fn check_slot(yubikey: &mut YubiKey, slot: RetiredSlotId, force: bool) -> Result<(), Error> {
    let occupancy = SlotOccupancy::read(yubikey, slot)?;
    if slot_is_occupied(occupancy, force) {
        return Err(match occupancy {
            SlotOccupancy::Certificate => Error::SlotIsNotEmpty(slot),
            SlotOccupancy::DataWithoutCertificate => Error::SlotHasNoCertificate(slot),
            SlotOccupancy::Empty => unreachable!(),
        });
    }
    Ok(())
}

fn select_slot(yubikey: &mut YubiKey) -> Result<RetiredSlotId, Error> {
    for &slot in &USABLE_SLOTS {
        if SlotOccupancy::read(yubikey, slot)? == SlotOccupancy::Empty {
            return Ok(slot);
        }
    }
    Err(Error::NoEmptySlots(yubikey.serial()))
}

pub(crate) struct IdentityBuilder {
    identity_type: Option<IdentityType>,
    slot: Option<RetiredSlotId>,
    force: bool,
    name: Option<String>,
    pin_policy: Option<PinPolicy>,
    touch_policy: Option<TouchPolicy>,
}

impl IdentityBuilder {
    pub(crate) fn new(identity_type: Option<IdentityType>, slot: Option<RetiredSlotId>) -> Self {
        IdentityBuilder {
            identity_type,
            slot,
            name: None,
            pin_policy: None,
            touch_policy: None,
            force: false,
        }
    }

    pub(crate) fn with_name(mut self, name: Option<String>) -> Self {
        self.name = name;
        self
    }

    pub(crate) fn with_pin_policy(mut self, pin_policy: Option<PinPolicy>) -> Self {
        self.pin_policy = pin_policy;
        self
    }

    pub(crate) fn with_touch_policy(mut self, touch_policy: Option<TouchPolicy>) -> Self {
        self.touch_policy = touch_policy;
        self
    }

    pub(crate) fn force(mut self, force: bool) -> Self {
        self.force = force;
        self
    }

    pub(crate) fn build(self, yubikey: &mut YubiKey) -> Result<(Stub, Recipient, Metadata), Error> {
        let identity_type = self.identity_type.unwrap_or(DEFAULT_IDENTITY_TYPE);

        let (slot, force) = match self.slot {
            Some(slot) => {
                check_slot(yubikey, slot, self.force)?;
                (slot, self.force)
            }
            None => (select_slot(yubikey)?, false),
        };

        let policies = UsagePolicies {
            pin: self.pin_policy.unwrap_or(DEFAULT_PIN_POLICY),
            touch: self.touch_policy.unwrap_or(DEFAULT_TOUCH_POLICY),
        };

        eprintln!("{}", fl!("builder-gen-key"));

        // No need to ask for users to enter their PIN if the PIN policy requires it,
        // because here we _always_ require them to enter their PIN in order to access the
        // protected management key (which is necessary in order to generate identities).
        key::manage(yubikey)?;
        check_slot(yubikey, slot, force)?;

        // Generate a new key in the selected slot.
        let generated = yubikey_generate(
            yubikey,
            SlotId::Retired(slot),
            identity_type.algorithm(),
            policies.pin,
            policies.touch,
        )?;

        // TODO: https://github.com/RustCrypto/formats/issues/1488
        // Document `OwnedToRef` usage in top-level docs somewhere (either of the
        // crate, or of `SubjectPublicKeyInfoOwned` so we know how to get a reference).
        let (pending_identity, recipient) = identity_type.recipient(generated.owned_to_ref())?;
        if let PendingIdentity::TagPq { dk_seed } = &pending_identity {
            // manage() authenticated the PIN and management key. Publish the
            // certificate only after the private component has been stored.
            mlkem768p256tag::storage::store_private_key(
                yubikey,
                SlotId::Retired(slot),
                generated.owned_to_ref(),
                dk_seed,
                policies.pin,
            )?;
        }
        let stub = Stub::new(yubikey.serial(), slot, &recipient);

        eprintln!();
        eprintln!("{}", fl!("builder-gen-cert"));

        // Pick a random serial for the new certificate.
        let serial = {
            // TODO: https://github.com/RustCrypto/formats/pull/1270
            // adds `SerialNumber::generate`; use it when available.
            let mut serial = [0; 20];
            OsRng.fill_bytes(&mut serial);
            // DER INTEGER must fit in 20 octets without a sign-padding octet.
            serial[0] &= 0x7f;
            SerialNumber::new(&serial).expect("valid")
        };

        let name = self
            .name
            .unwrap_or(format!("age identity {}", hex::encode(stub.short_tag())));

        if policies.pin == PinPolicy::Always && identity_type == IdentityType::Tag {
            // We need to enter the PIN again.
            let pin = Password::new()
                .with_prompt(fl!(
                    "plugin-enter-pin",
                    yubikey_serial = yubikey.serial().to_string(),
                ))
                .report(true)
                .interact()?;
            yubikey.verify_pin(pin.as_bytes())?;
        }
        if policies.touch == TouchPolicy::Never || identity_type == IdentityType::TagPq {
            // No need to touch YubiKey
        } else {
            eprintln!("{}", fl!("builder-touch-yk"));
        }

        let pq_extension = pending_identity.extension(&recipient);
        // TODO: https://github.com/RustCrypto/formats/issues/1489
        let subject = certificate_subject(&name).map_err(Error::Build)?;
        let validity = Validity {
            not_before: SystemTime::now().try_into().map_err(Error::Build)?,
            not_after: x509_cert::time::Time::INFINITY,
        };
        let cert = if identity_type == IdentityType::TagPq {
            use x509_cert::ext::AsExtension;
            let mut extensions =
                vec![policies.to_extension(&subject, &[]).map_err(Error::Build)?];
            extensions.extend(pq_extension);
            let cert = certificate::unsigned(serial, validity, subject, generated, extensions);
            cert.write(
                yubikey,
                SlotId::Retired(slot),
                yubikey::certificate::CertInfo::Uncompressed,
            )?;
            cert
        } else {
            // TODO: https://github.com/iqlusioninc/yubikey.rs/issues/581
            Certificate::generate_self_signed::<_, p256::NistP256>(
                yubikey,
                SlotId::Retired(slot),
                serial,
                validity,
                subject,
                generated,
                // TODO: https://github.com/RustCrypto/formats/issues/1490
                // TODO: https://github.com/iqlusioninc/yubikey.rs/issues/580
                |builder| {
                    builder.add_extension(&policies).map_err(|e| match e {
                        x509_cert::builder::Error::Asn1(error) => error,
                        e => panic!("Cannot handle this error with the yubikey 0.8 crate: {e}"),
                    })?;
                    Ok(())
                },
            )?
        };

        let metadata = Metadata::extract(yubikey, slot, &cert, false).unwrap();

        Ok((stub, recipient, metadata))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityType {
    Tag,
    TagPq,
}

impl FromStr for IdentityType {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "tag" => Ok(Self::Tag),
            "tagpq" => Ok(Self::TagPq),
            _ => Err(Error::InvalidIdentityType(s.into())),
        }
    }
}

impl fmt::Display for IdentityType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdentityType::Tag => write!(f, "tag"),
            IdentityType::TagPq => write!(f, "tagpq"),
        }
    }
}

impl IdentityType {
    fn algorithm(self) -> AlgorithmId {
        match self {
            Self::Tag | Self::TagPq { .. } => AlgorithmId::EccP256,
        }
    }

    fn recipient(
        self,
        spki: SubjectPublicKeyInfoRef<'_>,
    ) -> Result<(PendingIdentity, Recipient), Error> {
        match self {
            Self::Tag => Ok((
                PendingIdentity::Tag,
                Recipient::P256Tag(
                    p256tag::Recipient::from_spki(spki).expect("YubiKey generates a valid pubkey"),
                ),
            )),

            Self::TagPq => {
                // Generate the PQ half of the identity.
                let mut dk_seed = Zeroizing::new([0; 64]);
                OsRng.fill_bytes(&mut dk_seed[..]);
                let (_, ek_pq) = mlkem768p256tag::expand_pq_key(&dk_seed);

                Ok((
                    PendingIdentity::TagPq { dk_seed },
                    Recipient::MlKem768P256Tag(Box::new(
                        mlkem768p256tag::Recipient::from_spki(spki, ek_pq)
                            .expect("YubiKey generates a valid pubkey"),
                    )),
                ))
            }
        }
    }
}

enum PendingIdentity {
    Tag,
    TagPq { dk_seed: Zeroizing<[u8; 64]> },
}

impl PendingIdentity {
    fn extension(self, recipient: &Recipient) -> Option<x509_cert::ext::Extension> {
        match (self, recipient) {
            (Self::Tag, _) => None,
            (Self::TagPq { .. }, Recipient::MlKem768P256Tag(recipient)) => {
                Some(x509_cert::ext::Extension {
                    extn_id: mlkem768p256tag::storage::PUBLIC_KEY_EXTENSION_OID,
                    critical: true,
                    extn_value: x509_cert::der::asn1::OctetString::new(
                        mlkem768p256tag::storage::public_key_der(recipient),
                    )
                    .expect("fixed-size public key"),
                })
            }
            _ => unreachable!("recipient matches generated identity type"),
        }
    }
}

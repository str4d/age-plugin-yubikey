use std::{fmt, str::FromStr};

use std::io;

use age_core::secrecy::zeroize::Zeroizing;
use dialoguer::Password;
use rand::{TryRng, rngs::SysRng};
use x509_cert::{
    der::referenced::OwnedToRef, serial_number::SerialNumber, spki::SubjectPublicKeyInfoRef,
    time::Validity,
};
use yubikey::{
    PinPolicy, TouchPolicy, YubiKey,
    certificate::Certificate,
    piv::{AlgorithmId, RetiredSlotId, SlotId, generate as yubikey_generate},
};

use crate::{
    Recipient, USABLE_SLOTS,
    error::Error,
    fl,
    key::{self, Stub},
    native::{mlkem768p256tag, mlkem1024p384tag, p256tag},
    piv_data::SlotOccupancy,
    util::{Metadata, UsagePolicies},
};

mod certificate;
use certificate::subject as certificate_subject;

#[cfg(test)]
mod tests {
    use super::{SlotOccupancy, slot_is_occupied};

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

        if let PendingIdentity::TagPq384 { dk_seed } = &pending_identity {
            // manage() authenticated the PIN and management key. Publish the
            // certificate only after the private component has been stored.
            mlkem1024p384tag::storage::store_private_key(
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
        let serial = SerialNumber::generate(&mut rand::rand_core::UnwrapErr(SysRng));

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
        if policies.touch == TouchPolicy::Never || identity_type != IdentityType::Tag {
            // No need to touch YubiKey
        } else {
            eprintln!("{}", fl!("builder-touch-yk"));
        }

        let pq_extension = pending_identity.extension(&recipient);
        let subject = certificate_subject(&name).map_err(Error::Build)?;
        let validity = Validity::infinity().map_err(Error::Build)?;
        let cert = if identity_type != IdentityType::Tag {
            use x509_cert::ext::ToExtension;
            let mut extensions = vec![policies.to_extension(&subject, &[]).map_err(Error::Build)?];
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
                // The extension callback is restricted to der::Result<()>.
                // https://github.com/iqlusioninc/yubikey.rs/issues/580
                |builder| {
                    builder.add_extension(&policies)?;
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
    TagPq384,
}

impl FromStr for IdentityType {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "tag" => Ok(Self::Tag),
            "tagpq" => Ok(Self::TagPq),
            "tagpq384" => Ok(Self::TagPq384),
            _ => Err(Error::InvalidIdentityType(s.into())),
        }
    }
}

impl fmt::Display for IdentityType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdentityType::Tag => write!(f, "tag"),
            IdentityType::TagPq => write!(f, "tagpq"),
            IdentityType::TagPq384 => write!(f, "tagpq384"),
        }
    }
}

impl IdentityType {
    fn algorithm(self) -> AlgorithmId {
        match self {
            Self::Tag | Self::TagPq => AlgorithmId::EccP256,
            Self::TagPq384 => AlgorithmId::EccP384,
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
                SysRng
                    .try_fill_bytes(&mut dk_seed[..])
                    .map_err(|error| Error::Io(io::Error::other(error)))?;
                let (_, ek_pq) = mlkem768p256tag::expand_pq_key(&dk_seed);

                Ok((
                    PendingIdentity::TagPq { dk_seed },
                    Recipient::MlKem768P256Tag(Box::new(
                        mlkem768p256tag::Recipient::from_spki(spki, ek_pq)
                            .expect("YubiKey generates a valid pubkey"),
                    )),
                ))
            }
            Self::TagPq384 => {
                // Generate the PQ half of the identity.
                let mut dk_seed = Zeroizing::new([0; 64]);
                SysRng
                    .try_fill_bytes(&mut dk_seed[..])
                    .map_err(|error| Error::Io(io::Error::other(error)))?;
                let (_, ek_pq) = mlkem1024p384tag::expand_pq_key(&dk_seed);

                Ok((
                    PendingIdentity::TagPq384 { dk_seed },
                    Recipient::MlKem1024P384Tag(Box::new(
                        mlkem1024p384tag::Recipient::from_spki(spki, ek_pq)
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
    TagPq384 { dk_seed: Zeroizing<[u8; 64]> },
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

            (Self::TagPq384 { .. }, Recipient::MlKem1024P384Tag(recipient)) => {
                Some(x509_cert::ext::Extension {
                    extn_id: mlkem1024p384tag::storage::PUBLIC_KEY_EXTENSION_OID,
                    critical: true,
                    extn_value: x509_cert::der::asn1::OctetString::new(
                        mlkem1024p384tag::storage::public_key_der(recipient),
                    )
                    .expect("fixed-size public key"),
                })
            }
            _ => unreachable!("recipient matches generated identity type"),
        }
    }
}

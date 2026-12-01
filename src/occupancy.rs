use yubikey::{piv::RetiredSlotId, Buffer, YubiKey};

use crate::error::Error;

const FIRST_CERTIFICATE_OBJECT: u32 = 0x005f_c10d;

fn certificate_object_id(slot: RetiredSlotId) -> u32 {
    FIRST_CERTIFICATE_OBJECT + (u8::from(slot) - 0x82) as u32
}

fn map_fetch_result(result: Result<Buffer, yubikey::Error>) -> Result<bool, Error> {
    match result {
        Ok(_) => Ok(true),
        Err(yubikey::Error::NotFound) => Ok(false),
        Err(error) => Err(Error::YubiKey(error)),
    }
}

/// Probe the raw certificate object: unlike `Key::list`, only GET DATA's
/// `NotFound` response is evidence that the slot has no certificate.
pub(crate) fn certificate_exists(
    yubikey: &mut YubiKey,
    slot: RetiredSlotId,
) -> Result<bool, Error> {
    map_fetch_result(yubikey.fetch_object(certificate_object_id(slot)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_ids_cover_retired_slot_range() {
        assert_eq!(certificate_object_id(RetiredSlotId::R1), 0x005f_c10d);
        assert_eq!(certificate_object_id(RetiredSlotId::R20), 0x005f_c120);
        for (offset, slot) in crate::USABLE_SLOTS.into_iter().enumerate() {
            assert_eq!(
                certificate_object_id(slot),
                FIRST_CERTIFICATE_OBJECT + offset as u32
            );
        }
    }

    #[test]
    fn successful_raw_objects_are_occupied_even_when_empty() {
        assert!(matches!(
            map_fetch_result(Ok(Buffer::from(Vec::new()))),
            Ok(true)
        ));
        assert!(matches!(
            map_fetch_result(Ok(Buffer::from(vec![0xde, 0xad]))),
            Ok(true)
        ));
    }

    #[test]
    fn only_not_found_means_absent() {
        assert!(matches!(
            map_fetch_result(Err(yubikey::Error::NotFound)),
            Ok(false)
        ));
        assert!(matches!(
            map_fetch_result(Err(yubikey::Error::GenericError)),
            Err(Error::YubiKey(yubikey::Error::GenericError))
        ));
    }
}

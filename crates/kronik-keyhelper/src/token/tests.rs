use super::*;

fn slots(count: u32) -> Vec<Slot> {
    (0..count).map(|id| Slot::try_from(id).unwrap()).collect()
}

#[test]
fn token_selection_requires_one_exact_identity_across_all_slots() {
    let request = kronik_keyhelper_protocol::parse(crate::ENROLL).unwrap();
    let manufacturer = request.manufacturer.as_ref();
    let model = request.model.as_ref();
    let serial = request.serial.as_ref();
    let matches = |slot: Slot| {
        let (manufacturer, model, serial) = match slot.id() {
            0 => ("other", model, serial),
            1 => (manufacturer, "other", serial),
            3 => (manufacturer, model, "other"),
            _ => (manufacturer, model, serial),
        };
        Ok(matches_token(&request, manufacturer, model, serial))
    };
    assert_eq!(select_token(slots(2), matches), Err(Error::Token));
    assert_eq!(select_token(slots(4), matches).unwrap().id(), 2);
    assert_eq!(select_token(slots(5), matches), Err(Error::Token));
}

#[test]
fn slot_limit_is_checked_before_querying_token_info() {
    let last = select_token(slots(256), |slot| Ok(slot.id() == 255)).unwrap();
    assert_eq!(last.id(), 255);
    assert_eq!(
        select_token(slots(257), |_| panic!("queried an oversized slot list")),
        Err(Error::Token)
    );
}

#[test]
fn key_id_search_requires_exactly_one_result() {
    use cryptoki::error::Error::NullFunctionPointer;

    assert_eq!(unique_key([Ok(1)].into_iter()), Ok(1));
    assert_eq!(unique_key([Ok(1), Ok(2)].into_iter()), Err(Error::Key));
    assert_eq!(unique_key::<u32>(std::iter::empty()), Err(Error::Key));
    assert_eq!(
        unique_key([Ok(1), Err(NullFunctionPointer)].into_iter()),
        Err(Error::Key)
    );
}

fn attributes() -> Vec<Attribute> {
    vec![
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(KeyType::AES),
        Attribute::Id(vec![0xaa]),
        Attribute::ValueLen(32.into()),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Modifiable(false),
        Attribute::Encrypt(true),
        Attribute::Decrypt(true),
        Attribute::Token(true),
        Attribute::AllowedMechanisms(vec![MechanismType::AES_GCM]),
    ]
}

#[test]
fn provisioned_aes256_gcm_attributes_are_required_individually() {
    let valid = attributes();
    assert_eq!(validate_attributes(&valid, "aa"), Ok(()));
    for missing in 0..valid.len() {
        let mut incomplete = valid.clone();
        incomplete.remove(missing);
        assert_eq!(
            validate_attributes(&incomplete, "aa"),
            Err(Error::Attributes),
            "missing {missing}"
        );
    }
}

#[test]
fn immutable_nonexportable_key_gate_rejects_insecure_or_wrong_objects() {
    for invalid in [
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::KeyType(KeyType::GENERIC_SECRET),
        Attribute::Id(vec![0xbb]),
        Attribute::ValueLen(16.into()),
        Attribute::Sensitive(false),
        Attribute::Extractable(true),
        Attribute::Modifiable(true),
        Attribute::Encrypt(false),
        Attribute::Decrypt(false),
        Attribute::Token(false),
        Attribute::AllowedMechanisms(vec![MechanismType::AES_CBC]),
    ] {
        let mut changed = attributes();
        let index = changed
            .iter()
            .position(|a| a.attribute_type() == invalid.attribute_type())
            .unwrap();
        changed[index] = invalid;
        assert_eq!(validate_attributes(&changed, "aa"), Err(Error::Attributes));
    }
}

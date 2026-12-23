//! AES-GCM byte envelopes, never PKCS#11 key-object wrapping.
use std::os::fd::AsRawFd;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::{Mechanism, MechanismType, aead::GcmParams};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::RawAuthPin;
use kronik_keyhelper_protocol::{Error, PROBE_PLAINTEXT, Request};
use zeroize::{Zeroize, Zeroizing};

use crate::protocol;

pub struct ResultBytes {
    pub nonce: Zeroizing<String>,
    pub data: Zeroizing<String>,
}

pub fn execute(request: &Request<'_>, pin: Zeroizing<Vec<u8>>) -> Result<ResultBytes, Error> {
    let module = crate::platform::module(request)?;
    let path = format!("/proc/self/fd/{}", module.as_raw_fd());
    let context = Pkcs11::new(path).map_err(|_| Error::Module)?;
    context
        .initialize(CInitializeArgs::new(
            CInitializeFlags::OS_LOCKING_OK | CInitializeFlags::LIBRARY_CANT_CREATE_OS_THREADS,
        ))
        .map_err(|_| Error::Provider)?;
    let result = with_context(&context, request, pin);
    let finalized = context.finalize().map_err(|_| Error::Provider);
    // Even successful plaintext is withheld if finalization fails.
    match (result, finalized) {
        (Ok(bytes), Ok(())) => Ok(bytes),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

fn matches_token(request: &Request<'_>, manufacturer: &str, model: &str, serial: &str) -> bool {
    manufacturer == request.manufacturer && model == request.model && serial == request.serial
}

fn select_token(
    slots: Vec<Slot>,
    matches: impl Fn(Slot) -> Result<bool, Error>,
) -> Result<Slot, Error> {
    if slots.len() > 256 {
        return Err(Error::Token);
    }
    let mut selected = None;
    for slot in slots {
        if matches(slot)? && selected.replace(slot).is_some() {
            return Err(Error::Token);
        }
    }
    selected.ok_or(Error::Token)
}

fn with_context(
    context: &Pkcs11,
    request: &Request<'_>,
    mut pin: Zeroizing<Vec<u8>>,
) -> Result<ResultBytes, Error> {
    let slots = context.get_slots_with_token().map_err(|_| Error::Token)?;
    let slot = select_token(slots, |slot| {
        let info = context.get_token_info(slot).map_err(|_| Error::Token)?;
        Ok(matches_token(
            request,
            info.manufacturer_id(),
            info.model(),
            info.serial_number(),
        ))
    })?;
    let mechanism = context
        .get_mechanism_info(slot, MechanismType::AES_GCM)
        .map_err(|_| Error::Attributes)?;
    if !mechanism.encrypt() || !mechanism.decrypt() {
        return Err(Error::Attributes);
    }
    let session = context.open_ro_session(slot).map_err(|_| Error::Provider)?;
    let secret = RawAuthPin::new(Box::new(std::mem::take(&mut *pin)));
    let login = session
        .login_with_raw(UserType::User, &secret)
        .map_err(|_| Error::Pin);
    drop(secret);
    drop(pin);
    let result = login.and_then(|()| operate(&session, request));
    let closed = session.close().map_err(|_| Error::Provider);
    match (result, closed) {
        (Ok(bytes), Ok(())) => Ok(bytes),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

fn unique_key<T>(
    mut objects: impl Iterator<Item = cryptoki::error::Result<T>>,
) -> Result<T, Error> {
    let key = objects.next().ok_or(Error::Key)?.map_err(|_| Error::Key)?;
    if objects.next().is_some() {
        return Err(Error::Key);
    }
    Ok(key)
}

fn find_key(session: &Session, request: &Request<'_>) -> Result<ObjectHandle, Error> {
    let mut id = protocol::decode(request.key_id)?;
    let template = [
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(KeyType::AES),
        Attribute::Id(std::mem::take(&mut *id)),
    ];
    let objects = session.iter_objects(&template).map_err(|_| Error::Key)?;
    let key = unique_key(objects)?;
    let attributes = session
        .get_attributes(
            key,
            &[
                AttributeType::Class,
                AttributeType::KeyType,
                AttributeType::Id,
                AttributeType::ValueLen,
                AttributeType::Sensitive,
                AttributeType::Extractable,
                AttributeType::Modifiable,
                AttributeType::Encrypt,
                AttributeType::Decrypt,
                AttributeType::Token,
                AttributeType::AllowedMechanisms,
            ],
        )
        .map_err(|_| Error::Attributes)?;
    validate_attributes(&attributes, request.key_id)?;
    Ok(key)
}

fn validate_attributes(attributes: &[Attribute], key_id: &str) -> Result<(), Error> {
    let id = protocol::decode(key_id)?;
    let required = [
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(KeyType::AES),
        Attribute::ValueLen(32.into()),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Modifiable(false),
        Attribute::Encrypt(true),
        Attribute::Decrypt(true),
        Attribute::Token(true),
    ];
    if !required.iter().all(|expected| attributes.contains(expected))
        || !attributes.iter().any(|a| matches!(a, Attribute::Id(value) if value.as_slice() == id.as_slice()))
        || !attributes.iter().any(|a| matches!(a, Attribute::AllowedMechanisms(value) if value.contains(&MechanismType::AES_GCM)))
    {
        return Err(Error::Attributes);
    }
    Ok(())
}

fn decrypt(
    session: &Session,
    key: ObjectHandle,
    nonce: &mut [u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let params = GcmParams::new(nonce, aad, 128.into()).map_err(|_| Error::Provider)?;
    // cryptoki's internal failed-decrypt Vec is not ours to scrub; do not claim otherwise.
    let plaintext = Zeroizing::new(
        session
            .decrypt(&Mechanism::AesGcm(params), key, ciphertext)
            .map_err(|_| Error::Authentication)?,
    );
    if plaintext.len() != 32 {
        return Err(Error::Authentication);
    }
    Ok(plaintext)
}

fn operate(session: &Session, request: &Request<'_>) -> Result<ResultBytes, Error> {
    let key = find_key(session, request)?;
    match request.op {
        "enroll" => encrypt(session, key, request, &PROBE_PLAINTEXT, true),
        "wrap" => {
            let probe = request.probe.as_ref().ok_or(Error::Protocol)?;
            let mut nonce = protocol::decode(probe.nonce)?;
            let ciphertext = protocol::decode(probe.ciphertext)?;
            let aad = protocol::aad(request, true);
            let mut expected = decrypt(session, key, &mut nonce, &aad, &ciphertext)?;
            if expected.as_slice() != PROBE_PLAINTEXT {
                return Err(Error::Authentication);
            }
            expected.zeroize();
            drop(expected);
            let plaintext = protocol::decode(request.plaintext.ok_or(Error::Protocol)?)?;
            encrypt(session, key, request, &plaintext, false)
        }
        "unwrap" => {
            let mut nonce = protocol::decode(request.nonce.ok_or(Error::Protocol)?)?;
            let ciphertext = protocol::decode(request.ciphertext.ok_or(Error::Protocol)?)?;
            let aad = protocol::aad(request, false);
            let plaintext = decrypt(session, key, &mut nonce, &aad, &ciphertext)?;
            Ok(ResultBytes {
                nonce: Zeroizing::new(String::new()),
                data: protocol::encode(&plaintext),
            })
        }
        _ => Err(Error::Protocol),
    }
}

// Not daemon code and has no Env: the AES-GCM nonce comes from the OS CSPRNG.
#[allow(clippy::disallowed_methods)]
fn encrypt(
    session: &Session,
    key: ObjectHandle,
    request: &Request<'_>,
    plaintext: &[u8],
    enrollment: bool,
) -> Result<ResultBytes, Error> {
    let mut nonce = Zeroizing::new([0u8; 12]);
    getrandom::fill(nonce.as_mut_slice()).map_err(|_| Error::Resource)?;
    let aad = protocol::aad(request, enrollment);
    let params =
        GcmParams::new(nonce.as_mut_slice(), &aad, 128.into()).map_err(|_| Error::Provider)?;
    let ciphertext = Zeroizing::new(
        session
            .encrypt(&Mechanism::AesGcm(params), key, plaintext)
            .map_err(|_| Error::Provider)?,
    );
    if ciphertext.len() != 48 {
        return Err(Error::Provider);
    }
    Ok(ResultBytes {
        nonce: protocol::encode(nonce.as_slice()),
        data: protocol::encode(&ciphertext),
    })
}

#[cfg(test)]
mod tests;

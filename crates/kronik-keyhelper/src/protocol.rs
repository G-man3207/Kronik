//! The helper's own side of the protocol: hex, the AES-GCM associated data
//! and bounded reads. The messages are in `kronik_keyhelper_protocol`.
use std::io::Read;

use kronik_keyhelper_protocol::{Error, Request, is_hex};
use zeroize::Zeroizing;

pub fn decode(value: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !value.len().is_multiple_of(2) || !is_hex(value, value.len() / 2) {
        return Err(Error::Protocol);
    }
    let mut bytes = Zeroizing::new(vec![0; value.len() / 2]);
    let (pairs, _) = value.as_bytes().as_chunks::<2>();
    for (out, pair) in bytes.iter_mut().zip(pairs) {
        let nibble = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        *out = nibble(pair[0]) * 16 + nibble(pair[1]);
    }
    Ok(bytes)
}

pub fn encode(bytes: &[u8]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 15) as usize] as char);
    }
    encoded
}

pub fn aad(request: &Request<'_>, enrollment: bool) -> Zeroizing<Vec<u8>> {
    // Module integrity is a trusted load gate, not key identity across module security upgrades.
    let fields = [
        request.manufacturer.as_ref(),
        request.model.as_ref(),
        request.serial.as_ref(),
        request.key_id,
        request.key_version.as_ref(),
        request.purpose.as_ref(),
    ];
    let domain: &[u8] = if enrollment {
        b"kronik.pkcs11/enrollment/v1\0"
    } else {
        b"kronik.pkcs11/seed/v1\0"
    };
    let size = domain.len() + fields.iter().map(|s| 4 + s.len()).sum::<usize>();
    let mut result = Zeroizing::new(Vec::with_capacity(size));
    result.extend_from_slice(domain);
    for field in fields {
        result.extend_from_slice(&(field.len() as u32).to_be_bytes());
        result.extend_from_slice(field.as_bytes());
    }
    result
}

pub fn read_bounded(mut reader: impl Read, limit: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut bytes = Zeroizing::new(vec![0; limit + 1]);
    let mut used = 0;
    loop {
        match reader.read(&mut bytes[used..]) {
            Ok(0) => break,
            Ok(count) => {
                used += count;
                if used > limit {
                    return Err(Error::Protocol);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::Protocol),
        }
    }
    bytes.truncate(used);
    Ok(bytes)
}

#[cfg(test)]
mod tests;

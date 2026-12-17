use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoError;

impl fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid host signature or key")
    }
}

impl std::error::Error for CryptoError {}

#[derive(Clone, Debug)]
pub struct HostSigner {
    key: SigningKey,
}

impl HostSigner {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| CryptoError)?;
        Ok(Self {
            key: SigningKey::from_bytes(&bytes),
        })
    }

    pub fn from_hex(value: &str) -> Result<Self, CryptoError> {
        Self::from_bytes(&decode_hex(value)?)
    }

    pub fn public_hex(&self) -> String {
        encode_hex(self.key.verifying_key().as_bytes())
    }

    pub fn sign(&self, bytes: &[u8]) -> String {
        encode_hex(&self.key.sign(bytes).to_bytes())
    }
}

#[derive(Clone, Debug)]
pub struct HostVerifier {
    key: VerifyingKey,
}

impl HostVerifier {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| CryptoError)?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| CryptoError)?;
        Ok(Self { key })
    }

    pub fn from_hex(value: &str) -> Result<Self, CryptoError> {
        Self::from_bytes(&decode_hex(value)?)
    }

    pub fn verify(&self, bytes: &[u8], signature_hex: &str) -> Result<(), CryptoError> {
        let signature: [u8; 64] = decode_hex(signature_hex)?
            .try_into()
            .map_err(|_| CryptoError)?;
        self.key
            .verify(bytes, &Signature::from_bytes(&signature))
            .map_err(|_| CryptoError)
    }

    pub fn key_hex(&self) -> String {
        encode_hex(self.key.as_bytes())
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    encode_hex(&Sha256::digest(bytes))
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

fn decode_hex(value: &str) -> Result<Vec<u8>, CryptoError> {
    if value.len() % 2 != 0 {
        return Err(CryptoError);
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = hex_value(pair[0]).ok_or(CryptoError)?;
            let low = hex_value(pair[1]).ok_or(CryptoError)?;
            Ok((high << 4) | low)
        })
        .collect()
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

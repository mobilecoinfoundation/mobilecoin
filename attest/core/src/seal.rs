// Copyright (c) 2018-2022 The MobileCoin Foundation

//! This module defines the `IntelSealed` object and `ParseSealedError`. These
//! objects are portable and can be used without reference to any attestation
//! or sgx crates, however the tests confirm some offsets on x86_64 arch using
//! sgx_types crate.

use crate::SgxError;
use alloc::vec::Vec;
use displaydoc::Display;
use mc_sgx_types::sgx_status_t;
use serde::{Deserialize, Serialize};

/// Intel provides an API for doing AEAD using an identity derived from
/// MRENCLAVE and the EPID key, which they call "sealing".
///
/// An IntelSealed owns a Vec containing a sealed blob. Constructing one checks
/// that the sizes in the blob's header are consistent with its length. It does
/// not authenticate the blob: nothing about its contents can be trusted until
/// it has been unsealed inside the enclave, which returns the plaintext and
/// the additional mac text.
#[derive(Clone, Debug)]
pub struct IntelSealed {
    payload: Vec<u8>,
}

impl AsRef<[u8]> for IntelSealed {
    fn as_ref(&self) -> &[u8] {
        &self.payload[..]
    }
}

impl From<IntelSealed> for Vec<u8> {
    fn from(src: IntelSealed) -> Vec<u8> {
        src.payload
    }
}

impl TryFrom<&[u8]> for IntelSealed {
    type Error = ParseSealedError;
    fn try_from(sealed_data: &[u8]) -> Result<Self, ParseSealedError> {
        validate_sealed_header(sealed_data)?;
        Ok(IntelSealed {
            payload: sealed_data.to_vec(),
        })
    }
}

impl TryFrom<Vec<u8>> for IntelSealed {
    type Error = ParseSealedError;
    fn try_from(sealed_data: Vec<u8>) -> Result<Self, ParseSealedError> {
        validate_sealed_header(&sealed_data)?;
        Ok(IntelSealed {
            payload: sealed_data,
        })
    }
}

// Low level function that checks that the header of a sealed blob from x86-64
// enclave is consistent with the length of the blob.
//
// The blob is an `sgx_sealed_data_t` header followed by the AES-GCM payload,
// which is the encrypted text followed by the additional mac txt. The header
// holds the size of the payload, and `plain_text_offset`, which is the offset
// of the mac txt *within the payload* (not within the blob).
//
// We require that the payload fills the rest of the blob, as unsealing does,
// and that the mac txt starts within the payload.
//
// This only parses the (untrusted) header. It does not authenticate the blob.
fn validate_sealed_header(sealed_data: &[u8]) -> Result<(), ParseSealedError> {
    if sealed_data.len() < SGX_SEALED_DATA_T_SIZE {
        return Err(ParseSealedError::TooShort(
            sealed_data.len(),
            SGX_SEALED_DATA_T_SIZE,
        ));
    }
    let plain_text_offset = read_header_u32(sealed_data, PLAIN_TEXT_OFFSET_FIELD_OFFSET);
    let payload_size = read_header_u32(sealed_data, PAYLOAD_SIZE_FIELD_OFFSET);

    let payload_len = sealed_data.len() - SGX_SEALED_DATA_T_SIZE;
    if payload_size != payload_len {
        return Err(ParseSealedError::PayloadSizeMismatch(
            payload_size,
            payload_len,
        ));
    }
    if plain_text_offset > payload_size {
        return Err(ParseSealedError::MacTxtOffsetOutOfBounds(
            plain_text_offset,
            payload_size,
        ));
    }
    Ok(())
}

// Read a u32 field of the sgx_sealed_data_t header at the given offset.
// The caller must have checked that the blob holds a whole header.
fn read_header_u32(sealed_data: &[u8], offset: usize) -> usize {
    let mut bytes = [0u8; 4];
    bytes[..].copy_from_slice(&sealed_data[offset..offset + 4]);
    // x86-64 is a little endian arch
    u32::from_le_bytes(bytes) as usize
}

#[derive(Clone, Debug, Deserialize, Display, Eq, PartialEq, PartialOrd, Serialize)]
pub enum ParseSealedError {
    /// Byte range is too short to be a sealed blob: {0} < {1}
    TooShort(usize, usize),
    /**
     * The mac text offset is invalid, because it points outside the
     * payload: {0} > {1}
     */
    MacTxtOffsetOutOfBounds(usize, usize),
    /// The mac text length doesn't match what we expected: actual {0} != {1}
    UnexpectedMacTextLen(usize, usize),
    /**
     * The payload size in the header doesn't match the bytes that follow
     * the header: {0} != {1}
     */
    PayloadSizeMismatch(usize, usize),
}

/// Represents an error that can occur during sealing an IntelSealed blob
/// This is the error type of seal_raw
#[derive(Clone, Debug, Deserialize, Display, Eq, PartialEq, PartialOrd, Serialize)]
pub enum IntelSealingError {
    /// SGX error: {0}
    Sgx(SgxError),
    /// Bad sealed format: {0}
    SealFormat(ParseSealedError),
}

impl From<SgxError> for IntelSealingError {
    fn from(src: SgxError) -> Self {
        Self::Sgx(src)
    }
}

impl From<sgx_status_t> for IntelSealingError {
    fn from(src: sgx_status_t) -> Self {
        Self::Sgx(SgxError::from(src))
    }
}

impl From<ParseSealedError> for IntelSealingError {
    fn from(src: ParseSealedError) -> Self {
        Self::SealFormat(src)
    }
}

// Serde implementations for IntelSealed

impl Serialize for IntelSealed {
    #[inline]
    fn serialize<S: ::serde::ser::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.as_ref())
    }
}

impl<'de> Deserialize<'de> for IntelSealed {
    fn deserialize<DS: ::serde::de::Deserializer<'de>>(
        deserializer: DS,
    ) -> Result<Self, DS::Error> {
        struct KeyVisitor;

        impl<'de> ::serde::de::Visitor<'de> for KeyVisitor {
            type Value = IntelSealed;

            fn expecting(&self, formatter: &mut ::core::fmt::Formatter) -> core::fmt::Result {
                formatter.write_str("An IntelSealed")
            }

            #[inline]
            fn visit_bytes<E: ::serde::de::Error>(self, value: &[u8]) -> Result<Self::Value, E> {
                IntelSealed::try_from(value).map_err(<E as ::serde::de::Error>::custom)
            }
            #[inline]
            fn visit_seq<V>(self, mut seq: V) -> Result<Self::Value, V::Error>
            where
                V: ::serde::de::SeqAccess<'de>,
            {
                let mut res = alloc::vec::Vec::new();
                while let Some(elem) = seq.next_element()? {
                    res.push(elem);
                }
                self.visit_bytes(&res)
            }
        }

        deserializer.deserialize_bytes(KeyVisitor)
    }
}

// This should match the size_of sgx_sealed_data_t in x86_64 arch, as in the
// enclave
const SGX_SEALED_DATA_T_SIZE: usize = 560;

// This should match the offset of the sgx_sealed_data_t::plain_text_offset
// field in x86-64 arch, as it is in the enclave.
//
// Note that the value of that field is relative to the start of the payload,
// which follows the header, and not to the start of the blob.
const PLAIN_TEXT_OFFSET_FIELD_OFFSET: usize = 512;

// This should match the offset of the sgx_sealed_data_t::aes_data.payload_size
// field in x86-64 arch, as it is in the enclave
const PAYLOAD_SIZE_FIELD_OFFSET: usize = 528;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Build a sealed blob with the layout that `sgx_seal_data` produces: the
    /// header, then the encrypted text, then the additional mac text.
    ///
    /// This is written out by hand, and not produced by the mock sealing in
    /// mc-sgx-compat, so that it pins the parser to the real layout.
    fn intel_layout_blob(encrypted_txt: &[u8], mac_txt: &[u8]) -> Vec<u8> {
        let mut blob = vec![0u8; SGX_SEALED_DATA_T_SIZE];
        set_header_u32(
            &mut blob,
            PLAIN_TEXT_OFFSET_FIELD_OFFSET,
            encrypted_txt.len(),
        );
        set_header_u32(
            &mut blob,
            PAYLOAD_SIZE_FIELD_OFFSET,
            encrypted_txt.len() + mac_txt.len(),
        );
        blob.extend_from_slice(encrypted_txt);
        blob.extend_from_slice(mac_txt);
        blob
    }

    fn set_header_u32(blob: &mut [u8], offset: usize, value: usize) {
        blob[offset..offset + 4].copy_from_slice(&(value as u32).to_le_bytes());
    }

    #[test]
    fn intel_layout_is_accepted() {
        // Encrypted text lengths on both sides of the header size (560), with
        // and without additional mac text
        for encrypted_len in [0, 13, 188, 1000] {
            for mac_txt in [&b"mac text"[..], &[]] {
                let encrypted_txt = vec![0xEEu8; encrypted_len];
                let blob = intel_layout_blob(&encrypted_txt, mac_txt);

                let sealed = IntelSealed::try_from(&blob[..]).unwrap();
                assert_eq!(sealed.as_ref(), &blob[..]);

                let sealed = IntelSealed::try_from(blob.clone()).unwrap();
                assert_eq!(Vec::from(sealed), blob);
            }
        }
    }

    /// A plain_text_offset counted from the start of the blob, and not from
    /// the start of the payload, is rejected once it passes the payload size.
    #[test]
    fn blob_relative_mac_txt_offset_is_rejected() {
        let mut blob = intel_layout_blob(b"encrypted", b"mac text");
        set_header_u32(
            &mut blob,
            PLAIN_TEXT_OFFSET_FIELD_OFFSET,
            SGX_SEALED_DATA_T_SIZE + 9,
        );
        assert_eq!(
            IntelSealed::try_from(blob).unwrap_err(),
            ParseSealedError::MacTxtOffsetOutOfBounds(SGX_SEALED_DATA_T_SIZE + 9, 17)
        );
    }

    #[test]
    fn too_short() {
        let blob = vec![0u8; SGX_SEALED_DATA_T_SIZE - 1];
        assert_eq!(
            IntelSealed::try_from(blob).unwrap_err(),
            ParseSealedError::TooShort(SGX_SEALED_DATA_T_SIZE - 1, SGX_SEALED_DATA_T_SIZE)
        );
    }

    #[test]
    fn mac_txt_offset_past_payload() {
        let mut blob = intel_layout_blob(b"encrypted", b"mac text");
        set_header_u32(&mut blob, PLAIN_TEXT_OFFSET_FIELD_OFFSET, 18);
        assert_eq!(
            IntelSealed::try_from(blob).unwrap_err(),
            ParseSealedError::MacTxtOffsetOutOfBounds(18, 17)
        );
    }

    #[test]
    fn payload_size_must_match_blob_len() {
        // Trailing bytes after the payload
        let mut blob = intel_layout_blob(b"encrypted", b"mac text");
        blob.push(0);
        assert_eq!(
            IntelSealed::try_from(blob).unwrap_err(),
            ParseSealedError::PayloadSizeMismatch(17, 18)
        );

        // Truncated payload
        let mut blob = intel_layout_blob(b"encrypted", b"mac text");
        blob.pop();
        assert_eq!(
            IntelSealed::try_from(blob).unwrap_err(),
            ParseSealedError::PayloadSizeMismatch(17, 16)
        );

        // A payload size that would overflow when added to the header size
        let mut blob = intel_layout_blob(b"encrypted", b"mac text");
        set_header_u32(&mut blob, PAYLOAD_SIZE_FIELD_OFFSET, u32::MAX as usize);
        set_header_u32(&mut blob, PLAIN_TEXT_OFFSET_FIELD_OFFSET, u32::MAX as usize);
        assert_eq!(
            IntelSealed::try_from(blob).unwrap_err(),
            ParseSealedError::PayloadSizeMismatch(u32::MAX as usize, 17)
        );
    }
}

#[cfg(test)]
#[cfg(target_arch = "x86_64")]
mod conformance_tests {
    use super::*;
    use core::mem::offset_of;
    use mc_sgx_types::{sgx_aes_gcm_data_t, sgx_sealed_data_t};

    /// Validates SGX_SEALED_DATA_T
    #[test]
    fn size_test() {
        assert_eq!(
            core::mem::size_of::<sgx_sealed_data_t>(),
            SGX_SEALED_DATA_T_SIZE
        );
    }

    /// Validates PLAIN_TEXT_OFFSET_FIELD_OFFSET
    /// Check that it is the offset of plain_text_offset in x86-64 arch
    #[test]
    fn plain_text_offset_field_offset_test() {
        assert_eq!(
            offset_of!(sgx_sealed_data_t, plain_text_offset),
            PLAIN_TEXT_OFFSET_FIELD_OFFSET
        );
    }

    /// Validates PAYLOAD_SIZE_FIELD_OFFSET
    /// Check that it is the offset of aes_data.payload_size in x86-64 arch
    #[test]
    fn payload_size_field_offset_test() {
        assert_eq!(
            offset_of!(sgx_sealed_data_t, aes_data) + offset_of!(sgx_aes_gcm_data_t, payload_size),
            PAYLOAD_SIZE_FIELD_OFFSET
        );
    }

    /// Check that the payload starts where the header ends, since
    /// plain_text_offset is relative to the start of the payload
    #[test]
    fn payload_follows_header_test() {
        assert_eq!(
            offset_of!(sgx_sealed_data_t, aes_data) + offset_of!(sgx_aes_gcm_data_t, payload),
            SGX_SEALED_DATA_T_SIZE
        );
    }
}

// Copyright (c) 2018-2022 The MobileCoin Foundation

/// mock_service is a series of stub implementations for functions from
/// sgx_tservice, used in unit tests that are not sgx enabled
use mc_sgx_types::{
    sgx_report_data_t, sgx_report_t, sgx_sealed_data_t, sgx_status_t, sgx_target_info_t,
};

/// Get a report (default)
pub fn report(
    _target_info: Option<&sgx_target_info_t>,
    _report_data: Option<&sgx_report_data_t>,
) -> Result<sgx_report_t, sgx_status_t> {
    Ok(Default::default())
}

/// Verify report (ok)
pub fn verify_report(_report: &sgx_report_t) -> Result<(), sgx_status_t> {
    Ok(())
}

const PREFIX_LEN: u32 = core::mem::size_of::<sgx_sealed_data_t>() as u32;

/// Calculate sealed data size
/// We are still using sgx_sealed_data_t layout, for compat with
/// mc_attest_core::IntelSealed
pub fn calc_sealed_data_size(
    plaintext_len: usize,
    additional_mac_txt_len: usize,
) -> Result<u32, sgx_status_t> {
    if plaintext_len >= u32::MAX as usize || additional_mac_txt_len >= u32::MAX as usize {
        return Err(sgx_status_t::SGX_ERROR_INVALID_PARAMETER);
    }
    Ok(PREFIX_LEN + plaintext_len as u32 + additional_mac_txt_len as u32)
}

/// Seal data
pub fn seal_data(
    plaintext: &[u8],
    additional_mac_txt: &[u8],
    out_buffer: &mut [u8],
) -> Result<(), sgx_status_t> {
    if out_buffer.len() >= u32::MAX as usize
        || out_buffer.len() as u32
            != calc_sealed_data_size(plaintext.len(), additional_mac_txt.len())?
    {
        return Err(sgx_status_t::SGX_ERROR_INVALID_PARAMETER);
    }

    let (prefix, plaintext_buf, mac_buf) = {
        let (prefix, temp) = out_buffer.split_at_mut(PREFIX_LEN as usize);
        let (plaintext_buf, mac_buf) = temp.split_at_mut(plaintext.len());
        (prefix, plaintext_buf, mac_buf)
    };

    {
        // As in sgx_seal_data, the payload is the plaintext followed by the
        // additional mac text, and plain_text_offset is the offset of the mac
        // text within the payload (not within the sealed blob).
        let mut prefix_val = sgx_sealed_data_t::default();
        prefix_val.plain_text_offset = plaintext.len() as u32;
        prefix_val.aes_data.payload_size = (plaintext.len() + additional_mac_txt.len()) as u32;

        #[allow(clippy::cast_ptr_alignment)]
        unsafe {
            core::ptr::write(prefix.as_mut_ptr() as *mut sgx_sealed_data_t, prefix_val)
        };
    }

    plaintext_buf.copy_from_slice(plaintext);
    mac_buf.copy_from_slice(additional_mac_txt);
    Ok(())
}

/// Extract sealed payload sizes from a sealed blob
pub fn get_sealed_payload_sizes(sealed_data: &[u8]) -> Result<(u32, u32), sgx_status_t> {
    if sealed_data.len() < PREFIX_LEN as usize || sealed_data.len() >= u32::MAX as usize {
        return Err(sgx_status_t::SGX_ERROR_INVALID_PARAMETER);
    }
    let sealed_len = sealed_data.len() as u32;

    // The input is a byte slice, so it is not guaranteed to have the alignment
    // required by sgx_sealed_data_t.
    let sealed_ptr = sealed_data.as_ptr() as *const sgx_sealed_data_t;
    let mac_text_offset =
        unsafe { core::ptr::addr_of!((*sealed_ptr).plain_text_offset).read_unaligned() };
    let payload_size =
        unsafe { core::ptr::addr_of!((*sealed_ptr).aes_data.payload_size).read_unaligned() };

    // Check that the numbers in the header match the length of the buffer, as
    // the sgx implementation does.
    if payload_size != sealed_len - PREFIX_LEN || mac_text_offset > payload_size {
        return Err(sgx_status_t::SGX_ERROR_INVALID_PARAMETER);
    }

    // The mac text follows the plaintext, so its offset is the plaintext length
    Ok((mac_text_offset, payload_size - mac_text_offset))
}

/// Unseal data
pub fn unseal_data(
    sealed_data: &[u8],
    plaintext_out: &mut [u8],
    additional_mac_txt_out: &mut [u8],
) -> Result<(), sgx_status_t> {
    let (plaintext_len, mac_txt_len) = get_sealed_payload_sizes(sealed_data)?;
    if plaintext_out.len() != plaintext_len as usize
        || additional_mac_txt_out.len() != mac_txt_len as usize
    {
        return Err(sgx_status_t::SGX_ERROR_INVALID_PARAMETER);
    }
    plaintext_out
        .copy_from_slice(&sealed_data[PREFIX_LEN as usize..(PREFIX_LEN + plaintext_len) as usize]);
    additional_mac_txt_out.copy_from_slice(&sealed_data[(PREFIX_LEN + plaintext_len) as usize..]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{vec, vec::Vec};

    fn seal(plaintext: &[u8], mac_txt: &[u8]) -> Vec<u8> {
        let len = calc_sealed_data_size(plaintext.len(), mac_txt.len()).unwrap();
        let mut sealed = vec![0u8; len as usize];
        seal_data(plaintext, mac_txt, &mut sealed).unwrap();
        sealed
    }

    fn header(sealed: &[u8]) -> sgx_sealed_data_t {
        unsafe { (sealed.as_ptr() as *const sgx_sealed_data_t).read_unaligned() }
    }

    /// The mock header carries the same sizes as one from sgx_seal_data:
    /// plain_text_offset is relative to the payload, which follows the header.
    #[test]
    fn header_matches_sgx_layout() {
        let sealed = seal(b"plaintext", b"mac text");
        let header = header(&sealed);
        assert_eq!(header.plain_text_offset, 9);
        assert_eq!(header.aes_data.payload_size, 17);

        let payload = &sealed[PREFIX_LEN as usize..];
        assert_eq!(payload.len(), header.aes_data.payload_size as usize);
        assert_eq!(&payload[header.plain_text_offset as usize..], b"mac text");
    }

    #[test]
    fn round_trip() {
        for (plaintext, mac_txt) in [
            (&b"plaintext"[..], &b"mac text"[..]),
            (b"plaintext", b""),
            (b"", b"mac text"),
            (b"", b""),
        ] {
            let sealed = seal(plaintext, mac_txt);
            let (plaintext_len, mac_txt_len) = get_sealed_payload_sizes(&sealed).unwrap();
            assert_eq!(plaintext_len as usize, plaintext.len());
            assert_eq!(mac_txt_len as usize, mac_txt.len());

            let mut plaintext_out = vec![0u8; plaintext.len()];
            let mut mac_txt_out = vec![0u8; mac_txt.len()];
            unseal_data(&sealed, &mut plaintext_out, &mut mac_txt_out).unwrap();
            assert_eq!(plaintext_out, plaintext);
            assert_eq!(mac_txt_out, mac_txt);
        }
    }

    #[test]
    fn inconsistent_header_is_rejected() {
        let sealed = seal(b"plaintext", b"mac text");

        // Too short to hold a header
        assert!(get_sealed_payload_sizes(&sealed[..PREFIX_LEN as usize - 1]).is_err());

        // Truncated payload
        assert!(get_sealed_payload_sizes(&sealed[..sealed.len() - 1]).is_err());

        // Trailing bytes
        let mut longer = sealed.clone();
        longer.push(0);
        assert!(get_sealed_payload_sizes(&longer).is_err());

        // Mac text offset past the end of the payload
        let mut bad_offset = header(&sealed);
        bad_offset.plain_text_offset = bad_offset.aes_data.payload_size + 1;
        let mut bad = sealed.clone();
        unsafe { (bad.as_mut_ptr() as *mut sgx_sealed_data_t).write_unaligned(bad_offset) };
        assert!(get_sealed_payload_sizes(&bad).is_err());
    }
}

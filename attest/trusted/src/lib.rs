// Copyright (c) 2018-2022 The MobileCoin Foundation

//! This module contains code intended to operate within an SGX enclave.

#![no_std]
#![deny(missing_docs)]

extern crate alloc;

use alloc::{vec, vec::Vec};
use mc_attest_core::{IntelSealed, IntelSealingError, Report, ReportData, SgxResult, TargetInfo};

/// Methods on the `mc_attest_core::Report` object which are only usable inside
/// a running SGX enclave.
pub trait EnclaveReport: Sized {
    /// Create a new EREPORT for the specified target enclave, with the given
    /// user data.
    fn new(target_info: Option<&TargetInfo>, report_data: Option<&ReportData>) -> SgxResult<Self>;

    /// Verify a report was created for the currently running enclave.
    fn verify(&self) -> SgxResult<()>;
}

/// Implement Reportable interface
impl EnclaveReport for Report {
    fn new(target_info: Option<&TargetInfo>, report_data: Option<&ReportData>) -> SgxResult<Self> {
        Ok(mc_sgx_compat::report(
            target_info.map(|x| x.as_ref()),
            report_data.map(|x| x.as_ref()),
        )
        .map(Report::from)?)
    }

    fn verify(&self) -> SgxResult<()> {
        Ok(mc_sgx_compat::verify_report(self.as_ref())?)
    }
}

/// Blob sealing and unsealing API
/// This is a trait because reviewers desired that `seal_raw` and `unseal_raw`
/// should be member functions of IntelSealed but they cannot be in the same
/// crate.
pub trait SealAlgo: Sized {
    /// Takes plaintext and optional additional text that is under the mac,
    /// produces sealed blob
    fn seal_raw(plaintext: &[u8], additional_mac_txt: &[u8]) -> Result<Self, IntelSealingError>;
    /// Takes a sealed blob, reproduces the plaintext and the additional mac
    /// text, in that order
    fn unseal_raw(&self) -> SgxResult<(Vec<u8>, Vec<u8>)>;
}

impl SealAlgo for IntelSealed {
    fn seal_raw(plaintext: &[u8], additional_mac_txt: &[u8]) -> Result<Self, IntelSealingError> {
        let result_len =
            mc_sgx_compat::calc_sealed_data_size(plaintext.len(), additional_mac_txt.len())?;
        let mut result = vec![0u8; result_len as usize];
        mc_sgx_compat::seal_data(plaintext, additional_mac_txt, &mut result[..])?;

        Ok(Self::try_from(result)?)
    }
    fn unseal_raw(&self) -> SgxResult<(Vec<u8>, Vec<u8>)> {
        let (plaintext_len, mac_txt_len) = mc_sgx_compat::get_sealed_payload_sizes(self.as_ref())?;
        let mut plaintext = vec![0u8; plaintext_len as usize];
        let mut mac_txt = vec![0u8; mac_txt_len as usize];
        mc_sgx_compat::unseal_data(self.as_ref(), &mut plaintext[..], &mut mac_txt[..])?;
        Ok((plaintext, mac_txt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealing_round_trip(plaintext: &[u8], mac_txt: &[u8]) {
        let result = IntelSealed::seal_raw(plaintext, mac_txt).unwrap();
        let (a, b) = result.unseal_raw().unwrap();
        assert_eq!(&a[..], plaintext);
        assert_eq!(&b[..], mac_txt);

        // The blob also round trips through its bytes
        let reparsed = IntelSealed::try_from(result.as_ref()).unwrap();
        let (a, b) = reparsed.unseal_raw().unwrap();
        assert_eq!(&a[..], plaintext);
        assert_eq!(&b[..], mac_txt);
    }

    #[test]
    fn sealing_round_trip_tests() {
        sealing_round_trip(b"foo", b"bar");
        sealing_round_trip(b"baz", &[]);
        sealing_round_trip(&[], b"bar");
        sealing_round_trip(&[7u8; 1000], b"bar");
    }

    #[test]
    fn expected_failure() {
        // <3 arrested development
        assert!(IntelSealed::try_from(&b"LUCILLE"[..]).is_err());

        let mut large_blob: Vec<u8> = Default::default();
        for _ in 0..512 {
            large_blob.extend(b"LUCILLE");
        }
        assert!(IntelSealed::try_from(large_blob).is_err());
    }
}

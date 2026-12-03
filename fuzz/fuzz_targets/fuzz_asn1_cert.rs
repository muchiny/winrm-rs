//! Certificate DER parsing on the CredSSP and NTLM channel-binding paths:
//! `credssp_subject_public_key` drives the production `x509-cert` parser used
//! for CredSSP `pubKeyAuth`, `compute_channel_bindings` reads the certificate
//! signature algorithm for `tls-server-end-point` CBT, and
//! `extract_subject_public_key` exercises the secondary DER walker used by the
//! in-process test server. All three run on fully hostile bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use winrm_rs::__fuzz::{
    compute_channel_bindings, credssp_subject_public_key, extract_subject_public_key,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = credssp_subject_public_key(data) {
        assert!(
            key.len() <= data.len(),
            "extracted production public key larger than the certificate"
        );
    }

    if let Ok(key) = extract_subject_public_key(data) {
        assert!(
            key.len() <= data.len(),
            "extracted public key larger than the certificate"
        );
    }

    // The same certificate bytes also feed the channel binding token.
    let _ = compute_channel_bindings(data);

    // A DER SEQUENCE wrapper is the shape both certificate parsers expect; hand
    // them one so the fuzzer gets past the outer tag check without guessing it.
    if let Ok(len) = u8::try_from(data.len())
        && len < 0x80
    {
        let mut wrapped = Vec::with_capacity(data.len() + 2);
        wrapped.push(0x30);
        wrapped.push(len);
        wrapped.extend_from_slice(data);
        let _ = credssp_subject_public_key(&wrapped);
        let _ = extract_subject_public_key(&wrapped);
    }
});

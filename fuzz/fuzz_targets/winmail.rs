//! A winmail.dat that can be read becomes an ordinary mail, and nothing of it stays packed.
#![no_main]
use gantry_models::CdrPolicy;
use gantry_services::{extract_mime_parts, protect_bytes, tnef};
use libfuzzer_sys::fuzz_target;

const MAGIC: [u8; 4] = [0x78, 0x9F, 0x3E, 0x22];

fuzz_target!(|rest: &[u8]| {
    let packed = [&MAGIC[..], rest].concat();
    let read = tnef::as_mail(&packed).expect("it starts like one");
    if let Ok(mail) = &read {
        let parts = extract_mime_parts(mail).expect("a mail that Gantry wrote can be read");
        assert!(!parts.is_empty());
    }
    let policy = CdrPolicy::preset_default();
    let (_, out) = protect_bytes(&packed, "document/email/tnef", "winmail.dat", &policy);
    if let Some(out) = out {
        assert!(read.is_ok());
        assert!(!tnef::is_tnef(&out));
        extract_mime_parts(&out).expect("a mail that was cleaned can be read");
    }
});

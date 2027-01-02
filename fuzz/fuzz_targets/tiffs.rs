//! A TIFF file that was cleaned can be cleaned again, and then nothing more is found in it.
#![no_main]
use gantry_models::{CdrOutcome, CdrPolicy, PolicyAction};
use gantry_services::pictures_to_show::PicturesToShow;
use gantry_services::protect_bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    gantry_fuzz::let_qr_library_panic();
    let [settings, data @ ..] = data else {
        return;
    };
    let mut policy = CdrPolicy::preset_default();
    if settings & 1 != 0 {
        policy.image.qr_codes = PolicyAction::Sanitise;
    }
    PicturesToShow::new(3).add_from(data, "a.tif");
    let (_, out) = protect_bytes(data, "image/tiff", "a.tif", &policy);
    let Some(out) = out else {
        return;
    };
    let (report, again) = protect_bytes(&out, "image/tiff", "a.tif", &policy);
    assert_eq!(report.outcome, CdrOutcome::Clean, "{report:?}");
    assert!(again.is_some());
});

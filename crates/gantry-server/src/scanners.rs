//! How the scanners and lookup services are set up, for the pages that show and test them.
//!
//! Settings come from the environment and from the Services page. Which of them counts is decided
//! here as in the scanners themselves, so that nothing is shown as missing that is used.

use gantry_services::settings::{switch, text};
use gantry_store::StoreResult;
use serde_json::Value;

use crate::state::AppState;

#[derive(Debug, Default)]
pub(crate) struct ScannerSettings {
    pub clamd_addr: Option<String>,
    pub clamd_fail_closed: bool,
    pub core_url: Option<String>,
    pub core_key: Option<String>,
    pub core_fail_closed: bool,
    pub core_min_consensus: u32,
    pub icap_endpoints: Option<String>,
    pub icap_fail_closed: bool,
    pub icap_min_consensus: u32,
    pub cloud_key: Option<String>,
    pub cloud_url: String,
    pub virustotal_key: Option<String>,
    pub virustotal_url: String,
}

/// Whether an antivirus is set up, and who has accepted that files go without one.
pub(crate) fn antivirus(state: &AppState) -> StoreResult<Value> {
    let accepted = state.db().without_antivirus()?;
    let is_set_up = state.engine.has_antivirus();
    Ok(serde_json::json!({ "is_set_up": is_set_up, "works_without": accepted }))
}

/// Warn administrators at startup when files will be held for lack of an antivirus.
pub fn say_if_files_are_held(state: &AppState) -> StoreResult<()> {
    if state.engine.has_antivirus() || state.db().without_antivirus()?.is_some() {
        return Ok(());
    }
    tracing::error!("no antivirus is set up, so files are held by default. Set one up, or accept under Status that files go without one");
    let text = "No antivirus is set up in Gantry, or none is turned on, so files and mail are held by default. \
                Empty files and files cleared by the safelist are exempt.\n\nSet up an antivirus, such as ClamAV with \
                GANTRY_CLAMD_ADDR. If files have to go without one, an administrator can accept that under System, Status, with \
                a reason."
        .to_string();
    crate::notices::tell_administrators(
        state,
        "antivirus.missing",
        "Files are held: no antivirus",
        text,
    )
}

impl ScannerSettings {
    /// Engines that must answer before a file goes, although nobody has said where they are. Files go without them, and
    /// whoever set the switch believes that they do not.
    pub(crate) fn strict_without_address(&self) -> Vec<&'static str> {
        let all = [
            (
                "ClamAV",
                self.clamd_fail_closed && self.clamd_addr.is_none(),
            ),
            (
                "MetaDefender Core",
                self.core_fail_closed && self.core_url.is_none(),
            ),
            (
                "ICAP antivirus",
                self.icap_fail_closed && self.icap_endpoints.is_none(),
            ),
        ];
        let missing = all.into_iter().filter(|(_, is_missing)| *is_missing);
        missing.map(|(name, _)| name).collect()
    }

    pub fn of(state: &AppState) -> Self {
        let page = |service: &str, key: &str| -> Option<Value> {
            let spec = state.engine.registry().get_spec(service).ok()??;
            let declared = spec.submission_params.iter().find(|p| p.name == key);
            let declared = declared.map(|p| match &p.value {
                Value::Null => &p.default,
                value => value,
            });
            spec.config.get(key).or(declared).cloned()
        };
        let page_text = |service: &str, key: &str| -> Option<String> {
            let value = page(service, key)?;
            let value = value.as_str()?.trim().trim_end_matches('/');
            (!value.is_empty()).then(|| value.to_string())
        };
        let page_switch = |service: &str| {
            let value = page(service, "fail_closed");
            value.and_then(|v| v.as_bool()).unwrap_or(false)
        };
        let page_number = |service: &str| {
            let value = page(service, "min_consensus").and_then(|v| v.as_u64());
            value.and_then(|n| u32::try_from(n).ok())
        };
        let number = |name: &str| text(&[name]).and_then(|v| v.parse::<u32>().ok());
        let address = |names: &[&str]| text(names).map(|url| url.trim_end_matches('/').to_string());

        let cloud_key = text(&["GANTRY_METADEFENDER_API_KEY", "GANTRY_METADEFENDER_APIKEY"]);
        let virustotal_key = text(&["GANTRY_VT_API_KEY", "GANTRY_VT_APIKEY"]);
        // The addresses on the page do not count for a key from the environment.
        let service_url = |key: &Option<String>, name: &str, service: &str, usual: &str| {
            address(&[name])
                .or_else(|| page_text(service, "base_url").filter(|_| key.is_none()))
                .unwrap_or_else(|| usual.to_string())
        };
        Self {
            clamd_addr: text(&["GANTRY_CLAMD_ADDR", "CLAMD_ADDR"]),
            clamd_fail_closed: switch("GANTRY_CLAMAV_FAIL_CLOSED") == Some(true)
                || page_switch("ClamAV"),
            core_url: address(&["GANTRY_METADEFENDER_CORE_URL"]),
            core_key: text(&["GANTRY_METADEFENDER_CORE_API_KEY"]),
            core_fail_closed: switch("GANTRY_METADEFENDER_CORE_FAIL_CLOSED")
                .unwrap_or_else(|| page_switch("MetaDefenderCore")),
            core_min_consensus: number("GANTRY_METADEFENDER_CORE_MIN_CONSENSUS")
                .or_else(|| page_number("MetaDefenderCore"))
                .unwrap_or(1)
                .max(1),
            icap_endpoints: page_text("IcapMultiAv", "endpoints")
                .or_else(|| text(&["GANTRY_ICAP_AV_ENDPOINTS"])),
            icap_fail_closed: page_switch("IcapMultiAv")
                || switch("GANTRY_ICAP_AV_FAIL_CLOSED") == Some(true),
            // The page always has a number, so the usual one does not count.
            icap_min_consensus: page_number("IcapMultiAv")
                .filter(|&n| n > 1)
                .or_else(|| number("GANTRY_ICAP_AV_MIN_CONSENSUS"))
                .unwrap_or(1)
                .max(1),
            cloud_url: service_url(
                &cloud_key,
                "GANTRY_METADEFENDER_URL",
                "MetaDefender",
                "https://api.metadefender.com",
            ),
            cloud_key: cloud_key.or_else(|| page_text("MetaDefender", "api_key")),
            virustotal_url: service_url(
                &virustotal_key,
                "GANTRY_VT_URL",
                "VirusTotal",
                "https://www.virustotal.com",
            ),
            virustotal_key: virustotal_key.or_else(|| page_text("VirusTotal", "api_key")),
        }
    }
}

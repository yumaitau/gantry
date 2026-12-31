//! Tells the administrators before a certificate runs out, and when the malware definitions are old. Also takes new
//! certificates into use.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::notices::tell_administrators;
use crate::scanners::ScannerSettings;
use crate::state::AppState;

const TICK: Duration = Duration::from_secs(60);
/// The antivirus is asked once in so many ticks.
const ONCE_IN: u64 = 60;
/// Days before the end of a certificate at which the administrators hear about it.
const DAYS_BEFORE: [i64; 4] = [30, 14, 7, 1];

/// The definitions of ClamAV when they were last looked at.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Definitions {
    pub made_at: DateTime<Utc>,
    pub is_old: bool,
}

static DEFINITIONS: Mutex<Option<Definitions>> = Mutex::new(None);

pub(crate) fn definitions() -> Option<Definitions> {
    DEFINITIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CertificateEnd {
    /// `web`, `mail`, or `icap`
    pub used_for: &'static str,
    pub not_after: DateTime<Utc>,
    pub days_left: i64,
    pub is_ending: bool,
    /// Why the new files that lie there cannot be used. The certificate from before stays until they can.
    pub refused: Option<String>,
}

pub(crate) fn certificates(now: DateTime<Utc>) -> Vec<CertificateEnd> {
    let all = crate::tls::certificates().into_iter();
    all.map(|(used_for, not_after, refused)| {
        let days_left = (not_after - now).num_seconds().div_euclid(86_400);
        CertificateEnd {
            used_for,
            not_after,
            days_left,
            is_ending: days_left < DAYS_BEFORE[0],
            refused,
        }
    })
    .collect()
}

/// How often the administrators have heard about a certificate with so many days left: 0 to 5 times.
fn step(days_left: i64) -> usize {
    let passed = DAYS_BEFORE.iter().filter(|&&days| days_left < days).count();
    passed + usize::from(days_left < 0)
}

fn name_of(used_for: &str) -> &'static str {
    match used_for {
        "mail" => "the mail gateway",
        "icap" => "the web gateway (ICAP)",
        _ => "the web page and the API",
    }
}

/// What was said last about each certificate: until when it is valid, and the step.
type Said = HashMap<&'static str, (DateTime<Utc>, usize)>;

fn look_at_certificates(state: &AppState, said: &mut Said, now: DateTime<Utc>) {
    for it in certificates(now) {
        let before = said
            .get(it.used_for)
            .filter(|before| before.0 == it.not_after);
        let (before, step) = (before.map_or(0, |before| before.1), step(it.days_left));
        said.insert(it.used_for, (it.not_after, step.max(before)));
        if step <= before {
            continue;
        }
        let name = name_of(it.used_for);
        let end = it.not_after.format("%-d %B %Y, %H:%M UTC");
        let (subject, what) = match it.days_left < 0 {
            true => (
                "A certificate of Gantry has run out",
                format!("The TLS certificate for {name} was valid until {end}. Browsers and other servers refuse it now."),
            ),
            false => (
                "A certificate of Gantry runs out soon",
                format!("The TLS certificate for {name} is valid until {end}. After that, browsers and other servers refuse it."),
            ),
        };
        warn!(
            used_for = it.used_for,
            days_left = it.days_left,
            "{subject}"
        );
        let text = format!(
            "{what} Put the new certificate and its key in the place of the old files. Gantry uses them within a minute, without a restart."
        );
        tell(state, "certificate.ending", subject, text);
    }
}

/// Whoever put the new files there thinks that all is well, and the next start would fail.
fn look_at_new_files(state: &AppState, told: &mut HashMap<&'static str, String>) {
    for it in certificates(Utc::now()) {
        let Some(why) = it.refused else {
            told.remove(it.used_for);
            continue;
        };
        if told.insert(it.used_for, why.clone()).as_ref() == Some(&why) {
            continue;
        }
        let name = name_of(it.used_for);
        let end = it.not_after.format("%-d %B %Y, %H:%M UTC");
        let text = format!(
            "There are new files for the TLS certificate for {name}, and Gantry cannot use them:\n\n{why}\n\nIt goes on with the \
             certificate from before, which is valid until {end}. Do not restart Gantry until this is right: with these \
             files, it does not start."
        );
        let subject = "A new certificate cannot be used";
        tell(state, "certificate.refused", subject, text);
    }
}

async fn look_at_definitions(state: &AppState, was_old: bool, now: DateTime<Utc>) -> bool {
    let most = state.definitions_days;
    let address = ScannerSettings::of(state).clamd_addr;
    let Some(address) = address.filter(|_| most > 0) else {
        *DEFINITIONS.lock().unwrap_or_else(|e| e.into_inner()) = None;
        return false;
    };
    look_at(state, &address, was_old, now).await
}

async fn look_at(state: &AppState, address: &str, was_old: bool, now: DateTime<Utc>) -> bool {
    let most = state.definitions_days;
    // One that does not answer is told in other ways.
    let health = gantry_services::check_clamd_health(address, false).await;
    let Some(made_at) = health.signature_db_timestamp else {
        return was_old;
    };
    let days = (now - made_at).num_days();
    let is_old = days >= i64::from(most);
    let found = Definitions { made_at, is_old };
    *DEFINITIONS.lock().unwrap_or_else(|e| e.into_inner()) = Some(found);
    if is_old && !was_old {
        warn!(days, "the malware definitions of ClamAV are old");
        let text = format!(
            "The malware definitions of ClamAV are {days} days old. Files are still scanned, but malware that is newer is \
             not recognised. Usually, the updates of ClamAV (freshclam) do not reach its server any more. On a network \
             without internet, copy the new definitions to it."
        );
        tell(
            state,
            "definitions.old",
            "The malware definitions are old",
            text,
        );
    }
    if was_old && !is_old {
        info!(days, "the malware definitions of ClamAV are new again");
    }
    is_old
}

fn tell(state: &AppState, event: &str, subject: &str, text: String) {
    if let Err(err) = tell_administrators(state, event, subject, text) {
        error!("could not tell the administrators: {err}");
    }
}

pub fn spawn_dates_watch(state: AppState, mut shutdown: watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let (mut said, mut is_old, mut ticks) = (Said::new(), false, 0u64);
        let mut told = HashMap::new();
        for engine in ScannerSettings::of(&state).strict_without_address() {
            warn!(engine, "files must wait for this engine, but its address is not set, so they go without it");
        }
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = ticker.tick() => {}
            }
            crate::tls::renew_certificates();
            look_at_certificates(&state, &mut said, Utc::now());
            look_at_new_files(&state, &mut told);
            // Whoever brings new definitions wants to see that they have arrived.
            if ticks.is_multiple_of(ONCE_IN) || is_old {
                is_old = look_at_definitions(&state, is_old, Utc::now()).await;
            }
            ticks += 1;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn people_hear_about_a_certificate_more_often_the_nearer_its_end_is() {
        let steps = [31, 30, 29, 14, 13, 6, 1, 0, -1, -9].map(step);
        assert_eq!(steps, [0, 0, 1, 1, 2, 3, 3, 4, 5, 5]);
    }

    #[tokio::test]
    async fn old_definitions_are_noticed_and_new_ones_too() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut asked = [0; 64];
                let read = stream.read(&mut asked).await.unwrap_or(0);
                let answer = match String::from_utf8_lossy(&asked[..read]).contains("VERSION") {
                    true => "ClamAV 1.4.3/27800/Mon Nov 16 08:00:00 2026",
                    false => "PONG",
                };
                let _ = stream.write_all(format!("{answer}\0").as_bytes()).await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let engine = crate::smtp_gateway::tests::test_engine(dir.path());
        let mut state = AppState::new(engine, false, None, 500).with_definitions_days(7);
        let made_at: DateTime<Utc> = "2026-11-16T08:00:00Z".parse().unwrap();
        for (days, is_old) in [(6, false), (7, true), (40, true)] {
            let now = made_at + chrono::Duration::days(days);
            assert_eq!(
                look_at(&state, &address, false, now).await,
                is_old,
                "{days}"
            );
        }
        assert!(definitions().unwrap().is_old);
        state.definitions_days = 0;
        assert!(!look_at_definitions(&state, true, made_at).await);
    }
}

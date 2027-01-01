//! Sends a mail to its recipients after a reviewer has approved the part of it that was held.
//!
//! The message goes through the gateway once more, and an approval covers only what was wrong with that part when it
//! was held. Whatever else is found holds the message again, and the reviewer decides about that next.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result};
use chrono::{DateTime, Utc};
use futures::StreamExt as _;
use gantry_core::smtp_client::SmtpRefusal;
use gantry_models::{
    HeldMail, MailDelivery, MailDeliveryState, QuarantineStatus, TransferQuarantineItem,
};
use gantry_store::BlobStore as _;
use serde_json::{json, Value};
use tokio::sync::watch;
use tracing::{error, warn};

use crate::error::ApiError;
use crate::smtp_gateway::{
    process_and_relay_message, recipient_allowed, Arrived, CannotBeSent, MessageOutcome,
};
use crate::state::AppState;

const TICK: Duration = Duration::from_secs(60);
const AT_ONCE: usize = 4;
/// Mail servers give up after about this long too.
const LONGEST: chrono::Duration = chrono::Duration::days(5);
/// Tries that a mail gets at least, which take some hours.
const LEAST_TRIES: u32 = 8;

/// Those that are being sent, so that nobody gets a mail twice.
static UNDER_WAY: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

pub(crate) struct Claim(String);

impl Claim {
    pub(crate) fn on(state: &AppState, id: &str) -> Option<Self> {
        // Tests run several servers in one program.
        let key = format!("{} {id}", state.data_dir().display());
        let mut under_way = UNDER_WAY.lock().unwrap_or_else(|e| e.into_inner());
        under_way.insert(key.clone()).then(|| Self(key))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut under_way = UNDER_WAY.lock().unwrap_or_else(|e| e.into_inner());
        under_way.remove(&self.0);
    }
}

/// An approved mail does not expire while Gantry still tries to send it.
pub fn keep_until_sent(item: &mut TransferQuarantineItem) {
    if item.mail.is_some() && item.status == QuarantineStatus::ApprovedReleased {
        let end = item.updated_at + LONGEST + chrono::Duration::days(1);
        item.expires_at = item.expires_at.map(|it| it.max(end));
    }
}

/// Send the mail that `item` belongs to, if there is one. Whoever approved it does not wait for that.
pub fn deliver_soon(state: &AppState, item: &TransferQuarantineItem) {
    if item.mail.is_some() {
        let (state, id) = (state.clone(), item.id.clone());
        tokio::spawn(async move { deliver(&state, &id).await });
    }
}

/// A backup can have mails in it that were approved and waited for the mail server. By now, they may have arrived, and
/// the restore may only be a test. So a person decides about them again, and nothing is sent by itself.
pub(crate) fn hold_after_restore(state: &AppState) -> Result<usize> {
    let data_dir = state.data_dir();
    let Some(made_at) = crate::backup::restored_from(&data_dir)? else {
        return Ok(0);
    };
    let action = crate::routes::log_checks::HELD_AFTER_RESTORE;
    for mut item in state.db().approved_mail_to_deliver(0, MOST_AFTER_RESTORE)? {
        let before = item.updated_at;
        // If the start before broke off after this one, somebody may have approved it again. The times do not show that:
        // people decide while a backup is made, and clocks differ.
        let entries = state.db().audit_logs_about(&item.id, &[action])?;
        if entries.iter().any(|it| it.detail["backup"] == *made_at) {
            continue;
        }
        item.status = QuarantineStatus::PendingReview;
        item.updated_at = Utc::now().max(before + chrono::Duration::microseconds(1));
        item.approvals.clear();
        // An old backup must not leave people without time to decide.
        let soon = Utc::now() + chrono::Duration::days(7);
        item.expires_at = item.expires_at.map(|it| it.max(soon));
        item.reason_details.insert(0, AFTER_RESTORE.to_string());
        if let Some(mail) = &mut item.mail {
            mail.delivery = None;
        }
        let detail = json!({ "backup": made_at });
        let entry = ("system", action, detail);
        let released = QuarantineStatus::ApprovedReleased;
        let changed =
            (state.db()).decide_about_quarantine_item(&item.id, released, before, &item, entry)?;
        anyhow::ensure!(changed, "the mail {} changed meanwhile", item.id);
    }
    // Those that waited for a decision then can have been decided and sent since, too.
    for mut item in state.db().transfers_for_somebody()? {
        let is_told = item
            .reason_details
            .iter()
            .any(|it| it == AFTER_RESTORE || it == DECIDED_SINCE);
        if item.status != QuarantineStatus::PendingReview || item.mail.is_none() || is_told {
            continue;
        }
        item.reason_details.insert(0, DECIDED_SINCE.to_string());
        state.db().put_quarantine_item(&item)?;
    }
    // Also those that a start before held, if it broke off after that.
    let held = state.db().transfers_held_after(action, &made_at)?;
    state.db().append_audit_log(
        "system",
        "system.restored",
        "backup",
        "success",
        json!({ "backup": made_at, "mails_held": held }),
    )?;
    if held > 0 {
        warn!(
            held,
            "approved mails from the backup wait for a new decision"
        );
        let text = format!(
            "Gantry was restored from a backup, in which {held} approved mails still waited to be sent. They may have \
             arrived since, so Gantry does not send them by itself. Look at them under Transfers, ask the recipients, \
             and approve those that are missing."
        );
        let subject = "Approved mails wait after a restore";
        // The mails are in the queue whether or not this works, so it must not stop the others.
        let told = crate::notices::tell_administrators(state, "mail.after_restore", subject, text);
        if let Err(err) = told {
            error!(
                error = format!("{err:#}"),
                "nobody was told about the mails from the backup"
            );
        }
    }
    crate::backup::forget_restore(&data_dir)?;
    Ok(held)
}

/// No server has as many mails waiting.
const MOST_AFTER_RESTORE: usize = 1_000_000;

const AFTER_RESTORE: &str = "This mail was approved before, and waited to be sent when the backup was made. It may have arrived since. Ask the recipients before you approve it again";

const DECIDED_SINCE: &str = "This mail comes from a restored backup. Somebody may have decided about it since, and it may have arrived. Ask the recipients before you approve it";

/// Whether a restored backup brought it back, so that it may have arrived.
pub(crate) fn is_from_backup(item: &TransferQuarantineItem) -> bool {
    let mut details = item.reason_details.iter();
    details.any(|it| it == AFTER_RESTORE || it == DECIDED_SINCE)
}

/// Send approved mails that could not be sent at once, also those from before a restart.
pub fn spawn_deliveries(state: AppState, mut shutdown: watch::Receiver<bool>) {
    if let Err(err) = hold_after_restore(&state) {
        // Better none than twice. The next start tries again.
        error!(
            error = format!("{err:#}"),
            "approved mails from the backup could not be held, so no approved mail is sent"
        );
        return;
    }
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Whoever restarts Gantry has often just repaired what they waited for, so none waits for its next turn.
        let mut now_or_later = Utc::now() + LONGEST;
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    deliver_due(&state, now_or_later.max(Utc::now())).await;
                    now_or_later = Utc::now();
                }
            }
        }
    });
}

/// Try at once to send an approved mail that waits, or that Gantry has given up, for example after the mail server was
/// repaired. It was approved, so nobody has to decide again, and everything is checked again on the way.
pub(crate) fn send_now(
    state: &AppState,
    who: &str,
    item: TransferQuarantineItem,
) -> Result<TransferQuarantineItem, ApiError> {
    let conflict = |why: &str| Err(ApiError::Conflict(why.to_string()));
    let _claim = match Claim::on(state, &item.id) {
        Some(claim) => claim,
        None => return conflict("The mail is just being sent. Look again in a minute"),
    };
    // It can have arrived since it was read.
    let mut item = (state.db().get_quarantine_item(&item.id)?)
        .ok_or_else(|| ApiError::NotFound("The transfer is gone".to_string()))?;
    crate::partner_stops::ensure_item_not_stopped(state, who, &item)?;
    let Some(mail) = item.mail.as_mut() else {
        return conflict("This is a file and not a mail, so there is nothing to send");
    };
    if item.status != QuarantineStatus::ApprovedReleased {
        return conflict("Somebody has to approve the mail before it is sent");
    }
    match mail.delivery.as_mut() {
        Some(it) if it.state == MailDeliveryState::Failed => it.state = MailDeliveryState::Waiting,
        Some(it) if it.state != MailDeliveryState::Waiting => {
            return conflict("The mail has gone to the mail server already");
        }
        _ => {}
    }
    state.db().append_audit_log(
        who,
        "transfer.mail.send_now",
        &item.id,
        "success",
        json!({ "recipients": mail.recipients }),
    )?;
    state.db().put_quarantine_item(&item)?;
    deliver_soon(state, &item);
    Ok(item)
}

fn is_due(state: &AppState, item: &TransferQuarantineItem, now: DateTime<Utc>) -> bool {
    let last = item.mail.as_ref().and_then(|mail| mail.delivery.as_ref());
    let Some(last) = last else {
        return true;
    };
    // While its partner is stopped, there is only something to do now and then, so that it does not expire.
    let is_kept = item.expires_at.is_none_or(|end| end > now + LONGEST);
    if last.tries == 0 && is_kept && is_stopped(state, item) {
        return false;
    }
    let minutes = 1i64 << last.tries.min(6);
    now >= last.at + chrono::Duration::minutes(minutes)
}

fn is_stopped(state: &AppState, item: &TransferQuarantineItem) -> bool {
    let names = crate::partner_stops::names_in(state, item).unwrap_or_default();
    let stop = crate::partner_stops::stop_of(state.db(), names.iter().map(String::as_str));
    stop.is_ok_and(|it| it.is_some())
}

pub(crate) async fn deliver_due(state: &AppState, now: DateTime<Utc>) {
    const PAGE: usize = 200;
    // Those that cannot go yet must not keep the others from their turn, however many they are.
    let mut due = Vec::new();
    for page in 0.. {
        let waiting = match state.db().approved_mail_to_deliver(page * PAGE, PAGE) {
            Ok(waiting) => waiting,
            Err(err) => return warn!(error = %err, "could not look for approved mail"),
        };
        let is_last = waiting.len() < PAGE;
        due.extend(waiting.into_iter().filter(|item| is_due(state, item, now)));
        if is_last || due.len() >= PAGE {
            break;
        }
    }
    let due = due.into_iter();
    // One that takes minutes does not stop the others.
    futures::stream::iter(due)
        .for_each_concurrent(
            AT_ONCE,
            |item| async move { deliver(state, &item.id).await },
        )
        .await;
}

async fn deliver(state: &AppState, id: &str) {
    let Some(_claim) = Claim::on(state, id) else {
        return;
    };
    // Somebody else may have sent it since it was looked up.
    let Ok(Some(item)) = state.db().get_quarantine_item(id) else {
        return;
    };
    let Some(mail) = item.mail.clone() else {
        return;
    };
    let is_open = |it: &MailDelivery| it.state == MailDeliveryState::Waiting;
    let is_approved = item.status == QuarantineStatus::ApprovedReleased;
    if !is_approved || !mail.delivery.as_ref().is_none_or(is_open) {
        return;
    }
    // It is not lost, and does not use up its tries: it goes when the partner is let back in.
    match crate::partner_stops::ensure_item_not_stopped(state, "smtp-gateway", &item) {
        Ok(()) => {}
        Err(why) => {
            let why = why.to_string();
            let is_new = (mail.delivery.as_ref()).is_none_or(|it| it.detail.as_ref() != Some(&why));
            // However long that takes, it has days to go after that.
            let soon = Utc::now() + LONGEST + chrono::Duration::days(1);
            if item.expires_at.is_some_and(|end| end <= soon) {
                let mut kept = item.clone();
                kept.expires_at = Some(soon + LONGEST);
                if let Err(err) = state.db().put_quarantine_item(&kept) {
                    warn!(transfer_id = id, error = %err, "could not keep an approved mail for longer");
                }
            }
            let waits = MailDelivery {
                state: MailDeliveryState::Waiting,
                detail: Some(why),
                tries: 0,
                at: Utc::now(),
            };
            if let Some(err) = is_new.then(|| note(state, id, &waits, &[]).err()).flatten() {
                warn!(transfer_id = id, error = %err, "could not note why an approved mail waits");
            }
            return;
        }
    }
    let tries = mail.delivery.as_ref().map_or(0, |it| it.tries) + 1;
    // If this cannot be written, what becomes of the mail cannot be written either, and it would go again and again.
    let begun = MailDelivery {
        state: MailDeliveryState::Waiting,
        detail: None,
        tries,
        at: Utc::now(),
    };
    if let Err(err) = note(state, id, &begun, &[]) {
        return warn!(transfer_id = id, error = %err, "an approved mail waits, because nothing can be written");
    }
    let mut checks = Vec::new();
    let (delivery, detail) = match send(state, &item, &mail).await {
        Ok(MessageOutcome::Forwarded {
            refused,
            checks: inspected,
            ..
        }) => {
            checks = inspected;
            let detail = (!refused.is_empty())
                .then(|| format!("The mail server refused it for {}", refused.join(", ")));
            (MailDeliveryState::Delivered, detail)
        }
        Ok(MessageOutcome::Quarantined { quarantine_id, .. }) => {
            (MailDeliveryState::HeldAgain, Some(quarantine_id))
        }
        Err(err) => {
            let is_refused = err
                .downcast_ref::<SmtpRefusal>()
                .is_some_and(SmtpRefusal::is_final);
            // One that waited while a partner was stopped has only begun to try.
            let is_late = tries >= LEAST_TRIES && Utc::now() >= item.updated_at + LONGEST;
            let is_over = is_refused || err.is::<CannotBeSent>() || is_late;
            warn!(
                transfer_id = id,
                tries,
                is_over,
                error = format!("{err:#}"),
                "an approved mail was not delivered"
            );
            // What went wrong inside is for the log.
            let why = match (is_refused, err.downcast_ref::<CannotBeSent>()) {
                (true, _) => "The mail server refused it".to_string(),
                (_, Some(why)) => why.to_string(),
                _ => "The mail server or a check does not answer".to_string(),
            };
            let state = match is_over {
                true => MailDeliveryState::Failed,
                false => MailDeliveryState::Waiting,
            };
            (state, Some(why))
        }
    };
    let said = match delivery {
        MailDeliveryState::Delivered => "delivered",
        MailDeliveryState::HeldAgain => "held_again",
        MailDeliveryState::Waiting => "waiting",
        MailDeliveryState::Failed => "failed",
    };
    let _ = state.db().append_audit_log(
        "smtp-gateway",
        "smtp.gateway.release",
        id,
        said,
        json!({ "recipients": mail.recipients, "tries": tries, "detail": detail }),
    );
    let done = MailDelivery {
        state: delivery,
        detail,
        tries,
        at: Utc::now(),
    };
    // Nobody else sends it until this is written.
    while let Err(err) = note(state, id, &done, &checks) {
        warn!(transfer_id = id, error = %err, "could not note what became of an approved mail");
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// `updated_at` stays, because the time for trying again counts from the approval.
fn note(state: &AppState, id: &str, delivery: &MailDelivery, checks: &[Value]) -> Result<()> {
    // Sending can take minutes, and the item can have changed meanwhile.
    let Some(mut item) = state.db().get_quarantine_item(id)? else {
        return Ok(());
    };
    if let Some(mail) = &mut item.mail {
        // Approval covers one part. Later parts may have been inspected for
        // the first time during delivery. Keep the original decision intact.
        if !checks.is_empty() {
            let summary = &mut item.gatekeeper_summary;
            if !summary.is_object() {
                *summary = json!({});
            }
            let mut all = summary["checks"].as_array().cloned().unwrap_or_default();
            for check in checks {
                if !all.contains(check) {
                    all.push(check.clone());
                }
            }
            summary["checks"] = Value::Array(all);
        }
        mail.delivery = Some(delivery.clone());
        state.db().put_quarantine_item(&item)?;
    }
    Ok(())
}

async fn send(
    state: &AppState,
    item: &TransferQuarantineItem,
    mail: &HeldMail,
) -> Result<MessageOutcome> {
    let config = state
        .mail_gateway()
        .context("the mail gateway is not turned on")?;
    // The policy can have changed since, and so can what is known about the file. Whether that can be looked up has to
    // be known first, because the check refuses in both cases.
    state.db().get_directional_policy(&item.policy_name)?;
    let who = "smtp-gateway";
    crate::routes::transfers::authorise_release_blob(state, item)
        .and_then(|sha256| {
            crate::routes::transfers::refuse_if_malicious_since(state, item, &sha256, who)
        })
        .map_err(|err| match err {
            ApiError::Forbidden(_) => {
                warn!(transfer_id = item.id, error = %err, "an approved mail may not go any more");
                anyhow::Error::new(CannotBeSent("The policy does not allow it any more".into()))
            }
            err => anyhow::anyhow!("the release cannot be checked: {err}"),
        })?;
    if !(mail.recipients.iter()).all(|it| recipient_allowed(config, it)) {
        let why = "Gantry does not accept mail for one of the recipients any more";
        return Err(CannotBeSent(why.to_string()).into());
    }
    let message = state
        .filestore()
        .get(&mail.message_sha256)
        .await?
        .ok_or_else(|| CannotBeSent("The message is not stored any more".to_string()))?;
    let mut approved = mail.approved.clone();
    approved.push(mail.part.clone());
    let arrived = Arrived {
        sender: &mail.sender,
        recipients: &mail.recipients,
        trace: &mail.trace,
        message: &message,
        approved: &approved,
    };
    process_and_relay_message(&state.engine, config, &arrived).await
}

#[cfg(test)]
#[path = "../tests/support/clamd.rs"]
mod clamd;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use gantry_core::smtp_client::MailServer;
    use gantry_models::{ApprovalDecision, DlpGateMode, QuarantineReason};

    use super::*;
    use crate::smtp_gateway::tests::{start_mock_upstream_exchange, test_engine};
    use crate::{SmtpGatewayConfig, SmtpGatewayMetrics};

    fn state(dir: &std::path::Path, upstream: &str) -> AppState {
        let config = SmtpGatewayConfig {
            upstream: Some(MailServer::plain(upstream)),
            cdr_sandbox: false,
            ..SmtpGatewayConfig::default()
        };
        let metrics = Arc::new(SmtpGatewayMetrics::new());
        AppState::new(test_engine(dir), false, None, 500).with_smtp_gateway(
            "127.0.0.1:0".into(),
            config,
            metrics,
        )
    }

    /// Send a message for the first time, and return what is held of it.
    async fn hold(state: &AppState, message: &str) -> TransferQuarantineItem {
        let arrived = Arrived {
            sender: "a@x.test",
            recipients: &["b@y.test".to_string(), "c@y.test".to_string()],
            trace: "Received: from x.test\r\n",
            message: message.as_bytes(),
            approved: &[],
        };
        let config = state.mail_gateway().unwrap();
        let sent = process_and_relay_message(&state.engine, config, &arrived).await;
        let Ok(MessageOutcome::Quarantined { quarantine_id, .. }) = sent else {
            panic!("it is not held");
        };
        get(state, &quarantine_id)
    }

    fn get(state: &AppState, id: &str) -> TransferQuarantineItem {
        state.db().get_quarantine_item(id).unwrap().unwrap()
    }

    fn decide(state: &AppState, id: &str, status: QuarantineStatus) {
        let mut item = get(state, id);
        item.status = status;
        item.approvals.push(ApprovalDecision {
            reviewer: "kim".into(),
            action: "approve".into(),
            justification: "Payroll expects it".into(),
            urgent_override: true,
            decided_at: Utc::now(),
            looked_at: None,
        });
        state.db().put_quarantine_item(&item).unwrap();
        let what = json!({ "action": "approve" });
        let log =
            (state.db()).append_audit_log("kim", "transfer.review", id, status.as_str(), what);
        log.unwrap();
    }

    fn outcome(state: &AppState, id: &str) -> Option<MailDelivery> {
        get(state, id).mail.unwrap().delivery
    }

    async fn with_antivirus(state: &AppState, answer: fn(&[u8]) -> &'static [u8]) {
        state.db().set_without_antivirus(None).unwrap();
        let address = clamd::antivirus(answer).await;
        let service = gantry_services::ClamAvService::with_addr(&address);
        state.engine.registry().register_native(Arc::new(service));
    }

    fn page(text: &str) -> String {
        let page = STANDARD.encode(format!("<p>{text}</p><script>track()</script>"));
        format!(
            "{HEAD}Content-Type: text/html; name=forms.html\r\nContent-Disposition: attachment; filename=forms.html\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{page}\r\n"
        )
    }

    fn is_copy(file: &[u8]) -> bool {
        let text = String::from_utf8_lossy(file);
        text.contains("<p>") && !text.contains("track()")
    }

    /// The copy is only made once somebody has accepted the sensitive data, so nobody has seen what is wrong with it.
    #[tokio::test]
    async fn malware_in_a_copy_that_is_made_after_the_approval_is_never_delivered() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        with_antivirus(&state, |file| match is_copy(file) {
            true => clamd::MALWARE,
            false => clamd::NOTHING,
        })
        .await;
        let first = hold(&state, &page("Card 4111 1111 1111 1111")).await;
        assert_eq!(
            first.gatekeeper_summary["malware_evidence"]["known_malware"],
            false
        );
        decide(&state, &first.id, QuarantineStatus::ApprovedReleased);
        deliver(&state, &first.id).await;
        let next = outcome(&state, &first.id).unwrap();
        assert_eq!(next.state, MailDeliveryState::HeldAgain);

        let second = get(&state, &next.detail.unwrap());
        assert_eq!(
            second.gatekeeper_summary["malware_evidence"]["known_malware"],
            true
        );
        assert!(second
            .reasons
            .contains(&QuarantineReason::ThreatScoreExceeded));
        // The page for approvals refuses this one. Even if it did not, the mail does not go.
        decide(&state, &second.id, QuarantineStatus::ApprovedReleased);
        deliver(&state, &second.id).await;
        assert!(delivered.lock().await.is_empty());
    }

    /// Whoever approves has to be able to do so for a file that nobody has checked.
    #[tokio::test]
    async fn a_mail_that_no_antivirus_has_scanned_is_not_checked() {
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), "127.0.0.1:1");
        state.db().set_without_antivirus(None).unwrap();
        let message = format!("{HEAD}Content-Type: text/plain\r\n\r\nLunch is at noon.\r\n");
        let held = hold(&state, &message).await;
        assert!(
            held.reasons.contains(&QuarantineReason::NotChecked),
            "{:?}",
            held.reasons
        );
        assert!(
            !held.reasons.contains(&QuarantineReason::ManualHold),
            "{:?}",
            held.reasons
        );

        // The antivirus takes the page, and never its copy. The sender would try again for days.
        with_antivirus(&state, |file| match is_copy(file) {
            true => clamd::FAILS,
            false => clamd::NOTHING,
        })
        .await;
        let held = hold(&state, &page("Lunch")).await;
        assert!(
            held.reasons.contains(&QuarantineReason::NotChecked),
            "{:?}",
            held.reasons
        );
    }

    const HEAD: &str =
        "From: a@x.test\r\nTo: b@y.test\r\nSubject: New starter\r\nMIME-Version: 1.0\r\n";

    /// Otherwise the answer would not say that the file has just gone there.
    #[tokio::test]
    async fn a_release_is_not_taken_back_while_a_connector_delivers_the_file() {
        use axum::http::{header, Request, StatusCode};
        use tower::ServiceExt as _;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), "127.0.0.1:1");
        let item = json!({
            "id": "tx-under-way", "filename": "plan.txt", "sha256": "ab".repeat(32), "submitter": "connector:drop",
            "status": "approved_released", "direction": "lateral", "policy_name": "default",
            "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR",
        });
        let db = state.db();
        db.put_quarantine_item(&serde_json::from_value(item).unwrap())
            .unwrap();
        let kim = json!({ "username": "kim", "name": "Kim", "classification": "TLP:RED", "is_admin": true,
            "is_active": true, "roles": ["user"], "password_hash": "x", "created": Utc::now() });
        db.put_user(&serde_json::from_value(kim).unwrap()).unwrap();
        let session = db.create_session("kim", 3600).unwrap().token;
        let app = crate::build_router(state.clone());
        let take_back = async || {
            let body = json!({ "action": "withdraw", "justification": "The wrong file" });
            let request = Request::post("/api/v4/transfer/quarantine/tx-under-way/review")
                .header(header::COOKIE, format!("gantry_session={session}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(body.to_string()));
            let answer = app.clone().oneshot(request.unwrap()).await.unwrap();
            answer.status()
        };
        let claim = Claim::on(&state, "tx-under-way").unwrap();
        assert_eq!(take_back().await, StatusCode::CONFLICT);
        drop(claim);
        assert_eq!(take_back().await, StatusCode::OK);
    }

    /// The administrator has repaired the mail server, or takes Gantry out and wants to know that nothing is left.
    #[tokio::test]
    async fn a_mail_that_waits_or_was_given_up_can_be_sent_at_once() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let away = state(dir.path(), "127.0.0.1:1");
        let message = format!("{HEAD}Content-Type: text/plain\r\n\r\nTFN 123 456 782\r\n");
        let held = hold(&away, &message).await;
        let send = |state: &AppState| send_now(state, "kim", get(state, &held.id));
        send(&away).unwrap_err();
        decide(&away, &held.id, QuarantineStatus::ApprovedReleased);
        deliver_due(&away, Utc::now()).await;
        let mut item = get(&away, &held.id);
        let delivery = item.mail.as_mut().unwrap().delivery.as_mut().unwrap();
        delivery.state = MailDeliveryState::Failed;
        away.db().put_quarantine_item(&item).unwrap();

        let back = state(dir.path(), &upstream);
        deliver_due(&back, Utc::now() + LONGEST).await;
        assert!(delivered.lock().await.is_empty(), "it was given up");
        // The cleaning up leaves its message there.
        let message = get(&back, &held.id).mail.unwrap().message_sha256;
        assert!(back.db().is_blob_referenced(&message).unwrap());
        send(&back).unwrap();
        for _ in 0..100 {
            if !delivered.lock().await.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(delivered.lock().await.len(), 1);
        while Claim::on(&back, &held.id).is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        send(&back).unwrap_err();
        assert_eq!(delivered.lock().await.len(), 1, "nobody gets it twice");
        let entries = back
            .db()
            .audit_logs_about(&held.id, &["transfer.mail.send_now"]);
        assert_eq!(entries.unwrap()[0].actor, "kim");
    }

    /// The restore can be a test, or the mail can have arrived since the backup.
    #[tokio::test]
    async fn an_approved_mail_waits_while_its_partner_is_stopped() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        let message = format!("{HEAD}Content-Type: text/plain\r\n\r\nTFN 123 456 782\r\n");
        let held = hold(&state, &message).await;
        decide(&state, &held.id, QuarantineStatus::ApprovedReleased);
        let stop = json!({ "id": "s1", "name": "Pilots", "words": [], "mail_domains": ["x.test"], "reason": "Test",
            "stopped_by": "dana", "stopped_at": Utc::now() });
        (state
            .db()
            .add_partner_stop(&serde_json::from_value(stop).unwrap()))
        .unwrap();
        for hours in 1..4 {
            deliver_due(&state, Utc::now() + chrono::Duration::hours(hours)).await;
        }
        let waits = get(&state, &held.id).mail.unwrap().delivery.unwrap();
        assert_eq!((waits.state, waits.tries), (MailDeliveryState::Waiting, 0));
        assert!(waits
            .detail
            .unwrap()
            .contains("Nothing goes to or comes from Pilots"));
        assert!(send_now(&state, "kim", get(&state, &held.id)).is_err());
        assert!(delivered.lock().await.is_empty());

        // The stop lasts, and the time that the mail would have been kept is nearly over.
        let mut item = get(&state, &held.id);
        item.expires_at = Some(Utc::now() + chrono::Duration::hours(1));
        state.db().put_quarantine_item(&item).unwrap();
        // Many others wait for the same reason, and are older than one that can go.
        for n in 0..250 {
            let mut other = get(&state, &held.id);
            other.id = format!("tx-stopped-{n}");
            other.updated_at = Utc::now() - chrono::Duration::days(1);
            other.expires_at = Some(Utc::now() + chrono::Duration::days(30));
            state.db().put_quarantine_item(&other).unwrap();
        }
        let mut free = get(&state, &held.id);
        free.id = "tx-free".into();
        free.source_domain = "SMTP:a@z.test".into();
        let mail = free.mail.as_mut().unwrap();
        (mail.sender, mail.from, mail.from_addresses) = ("a@z.test".into(), None, Vec::new());
        mail.delivery = None;
        state.db().put_quarantine_item(&free).unwrap();
        deliver_due(&state, Utc::now() + chrono::Duration::hours(1)).await;
        let gone = get(&state, "tx-free").mail.unwrap().delivery.unwrap();
        assert!(gone.tries > 0, "it had its turn: {gone:?}");
        let kept = get(&state, &held.id).expires_at.unwrap();
        assert!(kept > Utc::now() + LONGEST, "{kept}");
        let before = delivered.lock().await.len();

        assert!(state.db().end_partner_stop("s1", "root", "Back").unwrap());
        deliver(&state, &held.id).await;
        assert_eq!(delivered.lock().await.len(), before + 1);
    }

    #[tokio::test]
    async fn a_mail_that_waited_in_a_backup_is_not_sent_again_by_itself() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        let held = hold(
            &state,
            &format!("{HEAD}Content-Type: text/plain\r\n\r\nTFN 123 456 782\r\n"),
        )
        .await;
        decide(&state, &held.id, QuarantineStatus::ApprovedReleased);
        let other = format!("{HEAD}Content-Type: text/plain\r\n\r\nAnother TFN 123 456 782\r\n");
        let undecided = hold(&state, &other).await;
        assert_eq!(hold_after_restore(&state).unwrap(), 0, "a usual start");
        assert!(!is_from_backup(&get(&state, &undecided.id)));

        // The backup began before the approval, which is in it all the same.
        let note = state.data_dir().join("restored");
        std::fs::write(&note, "2026-12-29T18:00:00Z").unwrap();
        assert_eq!(hold_after_restore(&state).unwrap(), 1);
        deliver_due(&state, Utc::now()).await;
        assert!(delivered.lock().await.is_empty());
        let item = get(&state, &held.id);
        assert_eq!(item.status, QuarantineStatus::PendingReview);
        assert!(item.approvals.is_empty() && item.reason_details[0].contains("may have arrived"));
        // Somebody may have approved this one after the backup.
        assert!(is_from_backup(&get(&state, &undecided.id)));
        assert_eq!(hold_after_restore(&state).unwrap(), 0, "only once");
        // Something is there, and cannot be read.
        std::fs::create_dir(&note).unwrap();
        hold_after_restore(&state).unwrap_err();
        std::fs::remove_dir(&note).unwrap();

        decide(&state, &held.id, QuarantineStatus::ApprovedReleased);
        // The start before broke off after this one. What people have decided since then stays.
        std::fs::write(&note, "2026-12-29T18:00:00Z").unwrap();
        assert_eq!(
            hold_after_restore(&state).unwrap(),
            1,
            "counted, and left alone"
        );
        assert_eq!(
            get(&state, &held.id).status,
            QuarantineStatus::ApprovedReleased
        );
        deliver_due(&state, Utc::now()).await;
        assert_eq!(delivered.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn declared_versions_after_approval_stay_with_the_delivered_mail() {
        use axum::http::{header, Request, StatusCode};
        use tower::ServiceExt as _;
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        let db = state.db();
        let message = format!(
            "{HEAD}Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\n\
             Tax file number: 123 456 782\r\n--B\r\nContent-Type: text/plain; name=requirements.txt\r\n\
             Content-Disposition: attachment; filename=requirements.txt\r\n\r\nrequests>=2.0\r\n--B--\r\n"
        );
        let held = hold(&state, &message).await;
        assert!(!held
            .gatekeeper_summary
            .to_string()
            .contains("no fixed version"));
        let kim = json!({ "username": "kim", "name": "Kim", "classification": "TLP:RED", "is_admin": true,
            "is_active": true, "roles": ["user"], "password_hash": "x", "created": Utc::now() });
        db.put_user(&serde_json::from_value(kim).unwrap()).unwrap();
        let session = db.create_session("kim", 3600).unwrap().token;
        let app = crate::build_router(state.clone());
        let body = json!({"action":"approve","urgent_override":true,"justification":"Payroll expects this information for the new starter"});
        let request = Request::post(format!("/api/v4/transfer/quarantine/{}/review", held.id))
            .header(header::COOKIE, format!("gantry_session={session}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let answer = app.oneshot(request).await.unwrap();
        let status = answer.status();
        if status != StatusCode::OK {
            let bytes = axum::body::to_bytes(answer.into_body(), 4096)
                .await
                .unwrap();
            panic!("{status} {}", String::from_utf8_lossy(&bytes));
        }
        for _ in 0..200 {
            if outcome(&state, &held.id).is_some_and(|d| d.state == MailDeliveryState::Delivered) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            outcome(&state, &held.id).unwrap().state,
            MailDeliveryState::Delivered
        );
        assert!(delivered.lock().await[0].contains("outcome=incomplete"));
        let updated = get(&state, &held.id);
        assert_eq!(
            held.gatekeeper_summary["stages"],
            updated.gatekeeper_summary["stages"]
        );
        assert!(updated.gatekeeper_summary["checks"]
            .to_string()
            .contains("no fixed version"));
    }

    #[tokio::test]
    async fn an_approved_mail_arrives_once_with_everything_else_cleaned() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        let page = STANDARD.encode("<p>Forms</p><script>alert(1)</script>");
        let message = format!(
            "{HEAD}Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\n\
             Tax file number: 123 456 782\r\n--B\r\nContent-Type: text/html; name=forms.html\r\n\
             Content-Disposition: attachment; filename=forms.html\r\nContent-Transfer-Encoding: base64\r\n\r\n\
             {page}\r\n--B--\r\n"
        );
        let held = hold(&state, &message).await;
        deliver(&state, &held.id).await;
        assert!(delivered.lock().await.is_empty(), "nobody has approved it");

        decide(&state, &held.id, QuarantineStatus::ApprovedReleased);
        tokio::join!(deliver(&state, &held.id), deliver(&state, &held.id));
        deliver_due(&state, Utc::now() + chrono::Duration::days(1)).await;
        let mails = delivered.lock().await;
        assert_eq!(mails.len(), 1);
        assert!(mails[0].contains("123 456 782"), "{}", mails[0]);
        assert!(mails[0].contains("Received: from x.test"));
        assert!(!mails[0].contains(&page), "the script is still in it");
        let sent = outcome(&state, &held.id).unwrap();
        assert_eq!((sent.state, sent.tries), (MailDeliveryState::Delivered, 1));
    }

    #[tokio::test]
    async fn each_part_that_is_held_has_to_be_approved() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        let message = format!(
            "{HEAD}Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\n\
             Tax file number: 123 456 782\r\n--B\r\nContent-Type: text/csv\r\n\
             Content-Disposition: attachment; filename=cards.csv\r\n\r\n\
             name,card\r\nLee,4111 1111 1111 1111\r\n--B--\r\n"
        );
        let first = hold(&state, &message).await;
        decide(&state, &first.id, QuarantineStatus::ApprovedReleased);
        deliver(&state, &first.id).await;
        assert!(delivered.lock().await.is_empty());
        let next = outcome(&state, &first.id).unwrap();
        assert_eq!(next.state, MailDeliveryState::HeldAgain);

        let second = get(&state, &next.detail.unwrap());
        assert_eq!(second.filename, "cards.csv");
        assert_eq!(second.status, QuarantineStatus::PendingReview);
        decide(&state, &second.id, QuarantineStatus::ApprovedReleased);
        deliver(&state, &second.id).await;
        let mails = delivered.lock().await;
        assert_eq!(mails.len(), 1);
        assert!(mails[0].contains("123 456 782"), "{}", mails[0]);
    }

    /// Mail programs send the text as plain text and as a page.
    #[tokio::test]
    async fn the_same_text_is_approved_once_but_nothing_new_with_it() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        let message = |more: &str| {
            format!(
                "{HEAD}Content-Type: multipart/alternative; boundary=B\r\n\r\n--B\r\n\
                 Content-Type: text/plain\r\n\r\nTax file number: 123 456 782\r\n--B\r\n\
                 Content-Type: text/html\r\n\r\n<p>Tax file number: <b>123 456 782</b></p>{more}\r\n--B--\r\n"
            )
        };
        let same = hold(&state, &message("")).await;
        decide(&state, &same.id, QuarantineStatus::ApprovedReleased);
        deliver(&state, &same.id).await;
        let sent = outcome(&state, &same.id).unwrap();
        assert_eq!(sent.state, MailDeliveryState::Delivered, "{sent:?}");
        assert_eq!(delivered.lock().await.len(), 1);

        let more = hold(&state, &message("<p>Card 4111 1111 1111 1111</p>")).await;
        decide(&state, &more.id, QuarantineStatus::ApprovedReleased);
        deliver(&state, &more.id).await;
        let sent = outcome(&state, &more.id).unwrap();
        assert_eq!(sent.state, MailDeliveryState::HeldAgain);
        assert_eq!(delivered.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn a_mail_waits_for_the_server_and_a_rejected_one_never_goes() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let message =
            format!("{HEAD}Content-Type: text/plain\r\n\r\nTax file number: 123 456 782\r\n");
        // Nobody listens there.
        let away = state(dir.path(), "127.0.0.1:1");
        let held = hold(&away, &message).await;
        let rejected = hold(&away, &message.replace("starter", "leaver")).await;
        decide(&away, &rejected.id, QuarantineStatus::Rejected);
        decide(&away, &held.id, QuarantineStatus::ApprovedReleased);
        deliver_due(&away, Utc::now()).await;
        let waits = outcome(&away, &held.id).unwrap();
        assert_eq!((waits.state, waits.tries), (MailDeliveryState::Waiting, 1));

        let back = state(dir.path(), &upstream);
        deliver_due(&back, Utc::now()).await;
        assert!(
            delivered.lock().await.is_empty(),
            "it is too early to try again"
        );
        deliver_due(&back, Utc::now() + chrono::Duration::minutes(3)).await;
        assert_eq!(delivered.lock().await.len(), 1);
        assert_eq!(outcome(&back, &rejected.id), None);
        let sent = outcome(&back, &held.id).unwrap();
        assert_eq!((sent.state, sent.tries), (MailDeliveryState::Delivered, 2));
    }

    /// A mail with files, as (name, type, content).
    fn with_files(files: &[(&str, &str, &str)]) -> String {
        let parts = files.iter().map(|(name, kind, content)| {
            format!(
                "--B\r\nContent-Type: {kind}\r\nContent-Disposition: attachment; filename={name}\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
                STANDARD.encode(content)
            )
        });
        let parts: String = parts.collect();
        format!("{HEAD}Content-Type: multipart/mixed; boundary=B\r\n\r\n{parts}--B--\r\n")
    }

    /// Approve what is held, and return what is held next.
    async fn approve(state: &AppState, id: &str) -> TransferQuarantineItem {
        decide(state, id, QuarantineStatus::ApprovedReleased);
        deliver(state, id).await;
        let sent = outcome(state, id).unwrap();
        assert_eq!(sent.state, MailDeliveryState::HeldAgain, "{sent:?}");
        get(state, &sent.detail.unwrap())
    }

    const CARD: &str = "name,card\r\nLee,4111 1111 1111 1111\r\n";

    #[tokio::test]
    async fn an_approval_is_for_one_file_and_not_for_a_copy_with_another_name() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        let message = with_files(&[("a.csv", "text/csv", CARD), ("b.csv", "text/csv", CARD)]);
        let first = hold(&state, &message).await;
        assert_eq!(first.filename, "a.csv");
        let second = approve(&state, &first.id).await;
        assert_eq!(second.filename, "b.csv");
        assert!(delivered.lock().await.is_empty());
    }

    #[tokio::test]
    async fn a_file_that_cannot_be_cleaned_needs_an_approval_for_that_too() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        let broken = format!("%PDF-1.4\n{CARD}");
        let message = with_files(&[("a.pdf", "application/pdf", &broken)]);
        let mut held = hold(&state, &message).await;
        let first = held.mail.clone().unwrap().part.problems;
        assert!(first.iter().any(|it| it.starts_with("data: ")), "{first:?}");
        // Cleaning may only be tried after the first approval.
        if !first.contains(&"not cleaned".to_string()) {
            held = approve(&state, &held.id).await;
            let next = held.mail.clone().unwrap().part.problems;
            assert!(next.contains(&"not cleaned".to_string()), "{next:?}");
        }
        assert!(delivered.lock().await.is_empty());
        decide(&state, &held.id, QuarantineStatus::ApprovedReleased);
        deliver(&state, &held.id).await;
        let mails = delivered.lock().await;
        assert_eq!(mails.len(), 1, "{:?}", outcome(&state, &held.id));
        assert!(mails[0].contains(&STANDARD.encode(&broken)));
    }

    #[tokio::test]
    async fn a_file_that_became_known_as_malware_after_its_approval_is_held_again() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        let other = CARD.replace("Lee", "Kim");
        let message = with_files(&[("a.csv", "text/csv", CARD), ("b.csv", "text/csv", &other)]);
        let first = hold(&state, &message).await;
        let second = approve(&state, &first.id).await;
        assert_eq!(second.filename, "b.csv");
        let listed = crate::smtp_gateway::tests::listed(&first.sha256);
        state.db().put_badlist(&listed).unwrap();
        let again = approve(&state, &second.id).await;
        assert_eq!(again.filename, "a.csv");
        assert!(delivered.lock().await.is_empty());
    }

    /// Of a number that is found, only the ends are told, and they can be the same.
    #[tokio::test]
    async fn another_number_with_the_same_ends_is_not_approved_with_the_text() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        for page in [
            "<p>Tax file number: 129 999 082</p>",
            "<p>Tax file number: １２９ ９９９ ０８２</p>",
            "<p>Tax file number: 12\u{200b}9 9\u{200b}99 0\u{200b}82</p>",
            "<p>Tax file number: 123 456 782</p><p style=\"display:none\">Tax file number: 129 999 082</p>",
        ] {
            let message = format!(
                "{HEAD}Content-Type: multipart/alternative; boundary=B\r\n\r\n--B\r\n\
                 Content-Type: text/plain\r\n\r\nTax file number: 123 456 782\r\n--B\r\n\
                 Content-Type: text/html\r\n\r\n{page}\r\n--B--\r\n"
            );
            let text = hold(&state, &message).await;
            let next = approve(&state, &text.id).await;
            assert_eq!(next.mail.unwrap().part.content_type, "text/html");
        }
        assert!(delivered.lock().await.is_empty());
    }

    #[tokio::test]
    async fn who_may_get_it_is_checked_again_and_one_refusal_does_not_stop_the_others() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        let text =
            format!("{HEAD}Content-Type: text/plain\r\n\r\nTax file number: 123 456 782\r\n");
        let change = |id: &str, change: &dyn Fn(&mut TransferQuarantineItem)| {
            decide(&state, id, QuarantineStatus::ApprovedReleased);
            let mut item = get(&state, id);
            change(&mut item);
            state.db().put_quarantine_item(&item).unwrap();
        };

        let held = hold(&state, &text).await;
        change(&held.id, &|it| {
            it.mail
                .as_mut()
                .unwrap()
                .recipients
                .push("gone@y.test".into());
        });
        deliver(&state, &held.id).await;
        let sent = outcome(&state, &held.id).unwrap();
        assert_eq!(sent.state, MailDeliveryState::Delivered, "{sent:?}");
        assert!(sent.detail.unwrap().contains("gone@y.test"));
        assert_eq!(delivered.lock().await.len(), 1);

        let late = hold(&state, &text.replace("starter", "leaver")).await;
        assert!(late.expires_at.unwrap() > Utc::now() + chrono::Duration::days(29));
        change(&late.id, &|it| it.expires_at = Some(Utc::now()));
        deliver(&state, &late.id).await;
        assert_eq!(
            outcome(&state, &late.id).unwrap().state,
            MailDeliveryState::Failed
        );

        let away = hold(&state, &text.replace("starter", "mover")).await;
        change(&away.id, &|_| ());
        let mut strict = state.clone();
        let config = SmtpGatewayConfig {
            allowed_recipient_domains: vec!["z.test".into()],
            ..state.mail_gateway().unwrap().clone()
        };
        strict = strict.with_smtp_gateway(
            "127.0.0.1:0".into(),
            config,
            Arc::new(SmtpGatewayMetrics::new()),
        );
        deliver(&strict, &away.id).await;
        assert_eq!(
            outcome(&state, &away.id).unwrap().state,
            MailDeliveryState::Failed
        );
        assert_eq!(delivered.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn a_locked_file_that_got_on_the_badlist_after_its_approval_is_held_again_once() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .with_aes_encryption(zip::AesMode::Aes256, "nobody knows");
        zip.start_file("a.txt", options).unwrap();
        std::io::Write::write_all(&mut zip, b"Minutes").unwrap();
        let zip = STANDARD.encode(zip.finish().unwrap().into_inner());
        let message = format!(
            "{HEAD}Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: application/zip\r\n\
             Content-Disposition: attachment; filename=a.zip\r\nContent-Transfer-Encoding: base64\r\n\r\n{zip}\r\n\
             --B\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=b.csv\r\n\r\n{CARD}--B--\r\n"
        );
        let locked = hold(&state, &message).await;
        assert_eq!(locked.filename, "a.zip");
        let card = approve(&state, &locked.id).await;
        assert_eq!(card.filename, "b.csv");
        let listed = crate::smtp_gateway::tests::listed(&locked.sha256);
        state.db().put_badlist(&listed).unwrap();
        let again = approve(&state, &card.id).await;
        assert_eq!(again.filename, "a.zip");
        assert!(delivered.lock().await.is_empty());
        // Nobody can let known malware go, whatever they write.
        decide(&state, &again.id, QuarantineStatus::ApprovedReleased);
        deliver(&state, &again.id).await;
        let sent = outcome(&state, &again.id).unwrap();
        assert_eq!(sent.state, MailDeliveryState::Failed, "{sent:?}");
        assert!(delivered.lock().await.is_empty());
    }

    #[tokio::test]
    async fn an_approved_mail_does_not_expire_while_it_waits() {
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), "127.0.0.1:1");
        let text =
            format!("{HEAD}Content-Type: text/plain\r\n\r\nTax file number: 123 456 782\r\n");
        for (status, expired) in [
            (QuarantineStatus::ApprovedReleased, 0),
            (QuarantineStatus::PendingReview, 1),
        ] {
            let mut item = hold(&state, &text).await;
            item.expires_at = Some(Utc::now());
            item.status = status;
            keep_until_sent(&mut item);
            state.db().put_quarantine_item(&item).unwrap();
            assert_eq!(state.db().expire_quarantine_items().unwrap(), expired);
        }
    }

    #[test]
    fn more_points_are_a_new_problem() {
        let accepted = ["threat: 500", "malware"].into();
        let is_accepted = crate::smtp_gateway::is_accepted;
        assert!(is_accepted("malware", &accepted) && is_accepted("threat: 400", &accepted));
        assert!(!is_accepted("threat: 900", &accepted) && !is_accepted("locked", &accepted));
    }

    /// What happens to a message that arrives for the first time.
    async fn arrive(state: &AppState, message: &str) -> MessageOutcome {
        let arrived = Arrived {
            sender: "a@x.test",
            recipients: &["b@y.test".to_string()],
            trace: "Received: from x.test\r\n",
            message: message.as_bytes(),
            approved: &[],
        };
        let config = state.mail_gateway().unwrap();
        process_and_relay_message(&state.engine, config, &arrived)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_piece_of_a_split_mail_and_a_file_written_as_text_are_held() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        for message in [
            format!("{HEAD}Content-Type: message/partial; id=\"a@b\"; number=1; total=2\r\n\r\nPGh0bWw+\r\n"),
            format!("{HEAD}Content-Type: text/plain\r\n\r\nSee below.\r\nbegin 644 a.exe\r\n#35H,\r\n`\r\nend\r\n"),
            format!("{HEAD}Content-Type: text/plain\r\n\r\n=ybegin line=128 size=4 name=a.exe\r\nxxxx\r\n=yend size=4\r\n"),
        ] {
            let held = arrive(&state, &message).await;
            assert!(matches!(held, MessageOutcome::Quarantined { .. }), "{message}");
        }
        assert!(delivered.lock().await.is_empty());
    }

    #[tokio::test]
    async fn a_name_that_reads_backwards_is_not_passed_on() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        let message = format!(
            "{HEAD}Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\
             Content-Disposition: attachment; filename*=UTF-8''invoice%E2%80%AEfdp.txt\r\n\r\nwords\r\n--B--\r\n"
        );
        let sent = arrive(&state, &message).await;
        assert!(matches!(sent, MessageOutcome::Forwarded { .. }));
        let mails = delivered.lock().await;
        assert!(mails[0].contains("invoicefdp.txt"), "{}", mails[0]);
        assert!(
            !mails[0].contains("E2%80%AE") && !mails[0].contains('\u{202E}'),
            "{}",
            mails[0]
        );
        drop(mails);
        // The text is passed on in UTF-8, and says so.
        let message = format!(
            "{HEAD}Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\
             Content-Transfer-Encoding: base64\r\n\
             Content-Disposition: attachment; filename*=UTF-8''a%E2%80%AEb.txt\r\n\r\nQ2Fm6SwgdHLocyBiaWVuDQo=\r\n--B--\r\n"
        );
        let sent = arrive(&state, &message).await;
        assert!(matches!(sent, MessageOutcome::Forwarded { .. }));
        let mails = delivered.lock().await;
        assert!(
            mails[1].contains("charset=\"utf-8\"")
                && mails[1].contains("Q2Fmw6ksIHRyw6hzIGJpZW4NCg=="),
            "{}",
            mails[1]
        );
        drop(mails);
        let message = format!(
            "{HEAD}Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: message/rfc822\r\n\
             Content-Disposition: attachment; filename*=UTF-8''a%E2%80%AElme.eml\r\n\r\n\
             Subject: Hi\r\n\r\nwords\r\n--B--\r\n"
        );
        let sent = arrive(&state, &message).await;
        assert!(matches!(sent, MessageOutcome::Forwarded { .. }));
        let mails = delivered.lock().await;
        assert!(
            mails[2].contains("almeeml.eml") || mails[2].contains("alme.eml"),
            "{}",
            mails[2]
        );
        assert!(!mails[2].contains("E2%80%AE"), "{}", mails[2]);
    }

    #[tokio::test]
    async fn sensitive_data_in_the_subject_or_a_name_holds_the_mail_until_somebody_approves() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path(), &upstream);
        let subject = format!(
            "{}Content-Type: text/plain\r\n\r\nhello\r\n",
            HEAD.replace("New starter", "Tax file number 123 456 782")
        );
        let held = hold(&state, &subject).await;
        assert_eq!(held.filename, "message.eml");
        assert_eq!(
            held.mail.as_ref().unwrap().subject.as_deref(),
            Some("Tax file number 123 456 782")
        );
        decide(&state, &held.id, QuarantineStatus::ApprovedReleased);
        deliver(&state, &held.id).await;
        assert_eq!(
            outcome(&state, &held.id).unwrap().state,
            MailDeliveryState::Delivered
        );
        assert_eq!(delivered.lock().await.len(), 1);

        let number = "Tax file number 123 456 782";
        let text = "Content-Type: text/plain\r\n\r\nhello\r\n";
        let inner = |subject: &str| format!("From: c@x.test\r\nSubject: {subject}\r\n{text}");
        let attached = |name: &str, subject: &str| {
            format!(
                "{HEAD}Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: message/rfc822\r\n\
                 Content-Disposition: attachment; filename=\"{name}\"\r\n\r\n{}\r\n--B--\r\n",
                inner(subject)
            )
        };
        for message in [
            with_files(&[("Tax file number 123 456 782.txt", "text/plain", "hello")]),
            // Behind more than anybody reads at once, folded, and in a second subject.
            format!("Subject: {}\r\n {number}\r\n{text}", "Minutes ".repeat(60)),
            format!("{HEAD}Subject: {number}\r\n{text}"),
            format!("{HEAD}Subject: =?utf-8?q?Tax_file_number_123=20456=20782?=\r\n{text}"),
            attached("old.eml", number),
            attached(&format!("{number}.eml"), "Minutes"),
            // Nobody looks into a file without content.
            with_files(&[("\"Tax file number 123 456 782.txt\"", "text/plain", "")])
                .replace("New starter", "Tax file number 123 456 782.txt"),
        ] {
            let held = arrive(&state, &message).await;
            assert!(
                matches!(held, MessageOutcome::Quarantined { .. }),
                "{message}"
            );
        }
        let fine = arrive(&state, &attached("old.eml", "Minutes")).await;
        assert!(matches!(fine, MessageOutcome::Forwarded { .. }));

        // What should be blacked out cannot be in a subject, and what is only reported does not hold a mail.
        let mut profile = state
            .db()
            .get_gatekeeper_profile("email-gateway")
            .unwrap()
            .unwrap();
        for (mode, is_held) in [(DlpGateMode::Redact, true), (DlpGateMode::Detect, false)] {
            profile.dlp_mode = mode;
            state.db().put_gatekeeper_profile(&profile).unwrap();
            let sent = arrive(&state, &subject).await;
            assert_eq!(
                matches!(sent, MessageOutcome::Quarantined { .. }),
                is_held,
                "{mode:?}"
            );
        }
    }
}

//! Sends a mail to its recipients after a reviewer has approved the part of it that was held.
//!
//! The message goes through the gateway once more, so everything else in it is checked and cleaned as always. If
//! another part has to be held too, the reviewer decides about that next.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result};
use chrono::{DateTime, Utc};
use gantry_core::smtp_client::SmtpRefusal;
use gantry_models::{HeldMail, MailDelivery, MailDeliveryState, TransferQuarantineItem};
use gantry_store::BlobStore as _;
use serde_json::json;
use tokio::sync::watch;
use tracing::warn;

use crate::smtp_gateway::{process_and_relay_message, Arrived, CannotBeSent, MessageOutcome};
use crate::state::AppState;

const TICK: Duration = Duration::from_secs(60);
/// Mail servers give up after about this long too.
const LONGEST: chrono::Duration = chrono::Duration::days(5);

/// Those that are being sent, so that nobody gets a mail twice.
static UNDER_WAY: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

struct Claim(String);

impl Claim {
    fn on(id: &str) -> Option<Self> {
        let mut under_way = UNDER_WAY.lock().unwrap_or_else(|e| e.into_inner());
        under_way
            .insert(id.to_string())
            .then(|| Self(id.to_string()))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut under_way = UNDER_WAY.lock().unwrap_or_else(|e| e.into_inner());
        under_way.remove(&self.0);
    }
}

/// Send the mail that `item` belongs to, if there is one. Whoever approved it does not wait for that.
pub fn deliver_soon(state: &AppState, item: &TransferQuarantineItem) {
    if item.mail.is_some() {
        let (state, id) = (state.clone(), item.id.clone());
        tokio::spawn(async move { deliver(&state, &id).await });
    }
}

/// Send approved mails that could not be sent at once, also those from before a restart.
pub fn spawn_deliveries(state: AppState, mut shutdown: watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => deliver_due(&state, Utc::now()).await,
            }
        }
    });
}

pub(crate) async fn deliver_due(state: &AppState, now: DateTime<Utc>) {
    let waiting = match state.db().approved_mail_to_deliver(200) {
        Ok(waiting) => waiting,
        Err(err) => return warn!(error = %err, "could not look for approved mail"),
    };
    for item in waiting {
        let last = item.mail.as_ref().and_then(|mail| mail.delivery.as_ref());
        let is_due = last.is_none_or(|last| {
            let minutes = 1i64 << last.tries.min(6);
            now >= last.at + chrono::Duration::minutes(minutes)
        });
        if is_due {
            deliver(state, &item.id).await;
        }
    }
}

async fn deliver(state: &AppState, id: &str) {
    let Some(_claim) = Claim::on(id) else {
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
    let is_approved = item.status == gantry_models::QuarantineStatus::ApprovedReleased;
    if !is_approved || !mail.delivery.as_ref().is_none_or(is_open) {
        return;
    }
    let tries = mail.delivery.as_ref().map_or(0, |it| it.tries) + 1;
    let (delivery, detail) = match send(state, &item, &mail).await {
        Ok(MessageOutcome::Forwarded { .. }) => (MailDeliveryState::Delivered, None),
        Ok(MessageOutcome::Quarantined { quarantine_id, .. }) => {
            (MailDeliveryState::HeldAgain, Some(quarantine_id))
        }
        Err(err) => {
            let is_refused = err
                .downcast_ref::<SmtpRefusal>()
                .is_some_and(SmtpRefusal::is_final);
            let is_over =
                is_refused || err.is::<CannotBeSent>() || Utc::now() >= item.updated_at + LONGEST;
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
    // Sending can take minutes, and the item can have changed meanwhile.
    let Ok(Some(mut item)) = state.db().get_quarantine_item(id) else {
        return;
    };
    // `updated_at` stays, because the time for trying again counts from the approval.
    item.mail = Some(HeldMail {
        delivery: Some(MailDelivery {
            state: delivery,
            detail,
            tries,
            at: Utc::now(),
        }),
        ..mail
    });
    if let Err(err) = state.db().put_quarantine_item(&item) {
        warn!(transfer_id = id, error = %err, "could not note what became of an approved mail");
    }
}

async fn send(
    state: &AppState,
    item: &TransferQuarantineItem,
    mail: &HeldMail,
) -> Result<MessageOutcome> {
    let config = state
        .mail_gateway()
        .context("the mail gateway is not turned on")?;
    // The policy can have changed since, and so can what is known about the file.
    let who = "smtp-gateway";
    crate::routes::transfers::authorise_release_blob(state, item)
        .and_then(|sha256| {
            crate::routes::transfers::refuse_if_malicious_since(state, item, &sha256, who)
        })
        .map_err(|err| CannotBeSent(err.to_string()))?;
    let message = state
        .filestore()
        .get(&mail.message_sha256)
        .await?
        .ok_or_else(|| CannotBeSent("The message is not stored any more".to_string()))?;
    let mut approved = mail.approved.clone();
    approved.push(item.sha256.clone());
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
mod tests {
    use std::sync::Arc;

    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use gantry_core::smtp_client::MailServer;
    use gantry_models::{ApprovalDecision, QuarantineStatus};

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
    }

    fn outcome(state: &AppState, id: &str) -> Option<MailDelivery> {
        get(state, id).mail.unwrap().delivery
    }

    const HEAD: &str =
        "From: a@x.test\r\nTo: b@y.test\r\nSubject: New starter\r\nMIME-Version: 1.0\r\n";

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
}

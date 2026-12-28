//! Passkeys and security keys (WebAuthn). Each works only at the address that it was made for, so nobody can
//! ask for one on a false page (ISM-1682).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use gantry_store::PasskeyRecord;
use sha2::{Digest, Sha256};
use url::{Host, Url};
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, PasskeyAuthentication, PasskeyRegistration};
use webauthn_rs::{Webauthn, WebauthnBuilder};

use crate::client_ip::ClientIp;

/// How long somebody has to answer. Finding a key and typing its PIN takes a while.
const TIME_TO_ANSWER: Duration = Duration::from_secs(5 * 60);
/// For each account and address. Somebody who starts again and again takes nothing from the others.
const MOST_OPEN: usize = 5;

/// What Gantry asked a device for, and waits for the answer to. Each question can be answered once.
pub struct Question {
    pub username: String,
    /// The password was right for this one. Another one since then ends it.
    pub password_hash: String,
    pub about: About,
}

pub enum About {
    Adding {
        state: PasskeyRegistration,
        /// The hash of the code from an administrator, if one was needed
        setup_code: Option<String>,
    },
    SigningIn {
        /// What was stored about each passkey, by its ID
        passkeys: Vec<(String, Passkey, String)>,
        state: PasskeyAuthentication,
    },
}

struct Open {
    until: Instant,
    /// Who asked for it: an account, from an address, and for what. Whoever only knows the password can
    /// push out their own questions, and not those of the owner.
    by: String,
    question: Question,
}

/// Asks devices for passkeys, if Gantry knows its own address.
#[derive(Default)]
pub struct Passkeys {
    checker: Option<Webauthn>,
    address: Option<String>,
    host: String,
    open: Mutex<HashMap<String, Open>>,
}

impl Passkeys {
    /// For Gantry at this address in the browser, such as `https://gantry.agency.gov.au`.
    pub fn at(address: &str) -> Result<Self, String> {
        let address = Url::parse(address.trim()).map_err(|why| why.to_string())?;
        let Some(Host::Domain(host)) = address.host() else {
            return Err("it needs a name, and not only an IP address".to_string());
        };
        let is_local = host == "localhost" || host.ends_with(".localhost");
        if address.scheme() != "https" && !(address.scheme() == "http" && is_local) {
            return Err("it has to start with https://".to_string());
        }
        if !matches!(address.path(), "" | "/") || address.query().is_some() {
            return Err("it has to end after the name or the port".to_string());
        }
        let builder = WebauthnBuilder::new(host, &address).map_err(|why| why.to_string())?;
        let builder = builder.rp_name("Gantry").timeout(TIME_TO_ANSWER);
        Ok(Self {
            checker: Some(builder.build().map_err(|why| why.to_string())?),
            address: Some(address.origin().ascii_serialization()),
            host: host.to_string(),
            open: Mutex::default(),
        })
    }

    pub fn checker(&self) -> Option<&Webauthn> {
        self.checker.as_ref()
    }

    /// Where passkeys work, or `None` if nobody told Gantry its address.
    pub fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }

    /// The name that passkeys are made for, which is empty if nobody told Gantry its address.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Keep a question until it is answered. Returns its ID. The oldest of the same account and address
    /// goes if there are too many.
    pub fn ask(&self, client: Option<ClientIp>, question: Question) -> String {
        let what = match question.about {
            About::Adding { .. } => "adding",
            About::SigningIn { .. } => "signing in",
        };
        let address = client.map_or_else(String::new, ClientIp::rate_key);
        let by = format!("{what} {address} {}", question.username);
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        open.retain(|_, open| open.until > now);
        let own = open.iter().filter(|(_, open)| open.by == by);
        let mut own: Vec<(Instant, String)> =
            own.map(|(id, open)| (open.until, id.clone())).collect();
        own.sort();
        let too_many = (own.len() + 1).saturating_sub(MOST_OPEN);
        for (_, id) in own.into_iter().take(too_many) {
            open.remove(&id);
        }
        let id = Uuid::new_v4().simple().to_string();
        let until = now + TIME_TO_ANSWER;
        let asked = Open {
            until,
            by,
            question,
        };
        open.insert(id.clone(), asked);
        id
    }

    /// The question with this ID, which nobody can answer again.
    pub fn answered(&self, id: &str) -> Option<Question> {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let open = open.remove(id)?;
        (open.until > Instant::now()).then_some(open.question)
    }
}

/// The number of an account for devices. It says nothing about who that is.
pub fn number_of(username: &str, server_key: &str) -> Uuid {
    let hash = Sha256::digest(format!("passkeys\0{server_key}\0{username}"));
    let mut number = [0; 16];
    number.copy_from_slice(&hash[..16]);
    Uuid::from_bytes(number)
}

/// What the device said when it was added. One that cannot be read is an error: leaving it out would let
/// its owner in with less.
pub fn read(record: &PasskeyRecord) -> Result<Passkey, serde_json::Error> {
    serde_json::from_str(&record.data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passkeys_need_an_address_that_a_browser_takes_for_them() {
        for good in [
            "https://gantry.agency.gov.au",
            "https://gantry.agency.gov.au:8443/",
            "http://localhost:8080",
        ] {
            let passkeys = Passkeys::at(good).unwrap();
            assert_eq!(passkeys.address(), Some(good.trim_end_matches('/')));
        }
        for (bad, why) in [
            ("http://gantry.agency.gov.au", "https"),
            ("https://10.0.0.5", "IP address"),
            ("https://[::1]:8443", "IP address"),
            ("https://gantry.agency.gov.au/console", "end after"),
            ("gantry.agency.gov.au", ""),
            ("", ""),
        ] {
            let Err(found) = Passkeys::at(bad) else {
                panic!("{bad} was taken");
            };
            assert!(found.contains(why), "{bad}: {found}");
        }
    }

    #[test]
    fn a_question_is_answered_once_and_an_account_has_few() {
        let passkeys = Passkeys::at("http://localhost:8080").unwrap();
        assert_eq!(passkeys.host(), "localhost");
        let person = number_of("ada", "key");
        let checker = passkeys.checker().unwrap();
        let ask_from = |username: &str, address: &str| {
            let client = address.parse().ok().map(ClientIp);
            let started = checker.start_passkey_registration(person, "ada", "Ada", None);
            let about = About::Adding {
                state: started.unwrap().1,
                setup_code: None,
            };
            let question = Question {
                username: username.to_string(),
                password_hash: String::new(),
                about,
            };
            passkeys.ask(client, question)
        };
        let ask = |username: &str| ask_from(username, "10.0.0.1");
        let (one, other) = (ask("ada"), ask("ada"));
        assert_ne!(one, other);
        assert!(passkeys.answered(&one).is_some());
        assert!(passkeys.answered(&one).is_none());
        assert!(passkeys.answered("").is_none());
        let (of_bo, elsewhere) = (ask("bo"), ask_from("ada", "10.0.0.2"));
        let later: Vec<String> = (0..MOST_OPEN).map(|_| ask("ada")).collect();
        assert!(passkeys.answered(&other).is_none(), "too many");
        assert!(passkeys.answered(&of_bo).is_some());
        assert!(passkeys.answered(&elsewhere).is_some());
        assert!(later.iter().all(|id| passkeys.answered(id).is_some()));
        assert_ne!(number_of("ada", "key"), number_of("ada", "other"));
    }
}

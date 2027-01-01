//! What people ran into who used Gantry for a day's work: a partner on a phone, a deputy, a records officer, and everybody
//! who comes to work at the same time.

#[path = "support/mail.rs"]
mod mail;
#[path = "support/server.rs"]
mod server;

use axum::body::{to_bytes, Body};
use axum::http::Request;
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;

/// The `api_response`, or all of the answer if there is none.
async fn call(server: &Server, who: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let (status, reply) = server.call(who, method, path, &body).await;
    let mut reply: Value = serde_json::from_str(&reply).unwrap_or(json!(reply));
    let answer = reply["api_response"].take();
    (status, if answer.is_null() { reply } else { answer })
}

fn person(server: &Server, name: &str, full_name: &str, roles: &[&str]) -> String {
    let session = server.person(name, false);
    let mut user = server.engine.db().get_user(name).unwrap().unwrap();
    (user.classification, user.name) = ("TLP:RED".into(), full_name.into());
    user.roles.extend(roles.iter().map(|it| it.to_string()));
    server.engine.db().put_user(&user).unwrap();
    session
}

async fn send(
    server: &Server,
    who: &str,
    to: &str,
    name: &str,
    marking: &str,
    more: &str,
) -> Value {
    let to = to.replace(' ', "%20");
    let path = format!(
        "/api/v4/transfer/submit?filename={name}&policy=external-exchange&classification={marking}\
         &target_classification=TLP:CLEAR&target_domain={to}{more}"
    );
    let content = match name {
        "bidders.csv" => "bidder,tax file number\nBo Lind,123 456 782\n".to_string(),
        _ => format!("The {name} for {to}\n"),
    };
    let request = Request::post(path).header("cookie", who);
    let request = request.header("content-type", "application/octet-stream");
    let request = request.body(Body::from(content)).unwrap();
    let answer = server.app.clone().oneshot(request).await.unwrap();
    let body = to_bytes(answer.into_body(), 1 << 20).await.unwrap();
    let mut body: Value = serde_json::from_slice(&body).unwrap();
    assert!(body["api_response"]["transfer"]["id"].is_string(), "{body}");
    body["api_response"].take()
}

fn review(id: &Value) -> String {
    let id = id.as_str().unwrap();
    format!("/api/v4/transfer/quarantine/{id}/review")
}

fn decide(action: &str, why: &str) -> Value {
    json!({ "action": action, "justification": why })
}

/// Eight passwords are checked at a time. On a Monday at nine, many more people than that sign in.
#[tokio::test(flavor = "multi_thread")]
async fn many_people_can_sign_in_at_the_same_moment() {
    let server = Server::new();
    let ada = server.person("ada", true);
    let body = json!({ "password": "seven grey herons" });
    let (status, reply) = call(&server, &ada, "post", "/api/v4/user/kim", body).await;
    assert_eq!(status, 200, "{reply}");
    let sign_in = json!({ "username": "kim", "password": "seven grey herons" }).to_string();
    let all = (0..14).map(|_| {
        let request =
            Request::post("/api/v4/auth/login").header("content-type", "application/json");
        let request = request.body(Body::from(sign_in.clone())).unwrap();
        let app = server.app.clone();
        tokio::spawn(async move { app.oneshot(request).await.unwrap().status().as_u16() })
    });
    let all = futures::future::join_all(all.collect::<Vec<_>>()).await;
    let all: Vec<u16> = all.into_iter().map(Result::unwrap).collect();
    assert_eq!(all, [200; 14]);
}

const PERIOD: &str = "from=2020-01-01T00:00:00Z&to=2099-01-01T00:00:00Z";

#[tokio::test]
async fn the_report_says_whom_it_did_not_find_and_who_the_people_were() {
    let server = Server::new();
    let ada = server.person("ada", true);
    let maya = person(&server, "maya", "Maya Lindqvist", &[]);
    let peter = person(&server, "peter", "Peter Voss", &["approver"]);
    let ruth = person(&server, "ruth", "Ruth Amari", &["auditor"]);
    let plan = send(&server, &maya, "Fairlight", "plan.txt", "TLP:AMBER", "").await;
    let approve = decide("approve", "Agreed");
    let (status, reply) = call(
        &server,
        &peter,
        "post",
        &review(&plan["transfer"]["id"]),
        approve,
    )
    .await;
    assert_eq!(status, 200, "{reply}");
    let tides = send(
        &server,
        &maya,
        "Fair Light Shipyard",
        "tides.txt",
        "TLP:CLEAR",
        "",
    )
    .await;
    assert_eq!(tides["released"], true, "{tides}");
    // The policy let it go, and she took it back.
    let back = decide("withdraw", "An old one");
    call(
        &server,
        &maya,
        "post",
        &review(&tides["transfer"]["id"]),
        back,
    )
    .await;
    send(&server, &maya, "FSY", "crane.txt", "TLP:CLEAR", "").await;
    // Their accounts are gone when somebody asks, and the name belongs to somebody else.
    for gone in ["maya", "peter"] {
        let path = format!("/api/v4/user/{gone}");
        assert_eq!(
            call(&server, &ada, "delete", &path, Value::Null).await.0,
            200
        );
    }
    person(&server, "peter", "Peter Zhang", &[]);

    let report = async |partner: &str, more: &str| {
        let path = format!("/api/v4/transfer/report?partner={partner}&{PERIOD}{more}");
        let (status, answer) = call(&server, &ruth, "get", &path, Value::Null).await;
        assert_eq!(status, 200, "{answer}");
        answer
    };
    let found = report("fairlight", "").await;
    assert_eq!(found["total"], 1);
    let others = json!({ "FSY": 1, "Fair Light Shipyard": 1 });
    assert_eq!(found["other_names"], others);
    assert!(found["records_since"].is_string());
    // The signed file says so too.
    let signed: Value = serde_json::from_str(found["payload"].as_str().unwrap()).unwrap();
    assert_eq!(signed["other_names"], others);
    let line = &signed["lines"][0];
    assert_eq!(line["sent_by_name"], "Maya Lindqvist", "{line}");
    assert_eq!(line["decisions"][0]["name"], "Peter Voss");

    let all = report("Fairlight;%20fair%20light;FSY", "&format=csv").await;
    assert_eq!(
        (&all["total"], &all["other_names"]),
        (&json!(3), &json!({}))
    );
    let csv = all["payload"].as_str().unwrap();
    assert!(csv.contains("Peter Voss (peter) approve"), "{csv}");
    let line = csv.lines().find(|it| it.contains("tides.txt")).unwrap();
    assert!(
        line.contains("released by the policy, without a person") && line.contains("An old one"),
        "{line}"
    );
    // Whoever gets only the spreadsheet reads what was not looked for.
    let signed = report("fairlight", "&format=csv&sign=true").await;
    let csv = signed["payload"].as_str().unwrap();
    assert!(
        csv.contains("FSY (1)") && csv.contains("Report about,fairlight"),
        "{csv}"
    );
    // A name can have a comma in it. It is one name.
    assert_eq!(report("Fairlight,%20Inc", "").await["total"], 0);
    let nobody = report("fairlite", "").await;
    assert_eq!(nobody["total"], 0);
    assert_eq!(nobody["other_names"].as_object().unwrap().len(), 3);
}

#[tokio::test]
async fn an_old_transfer_is_found_without_loading_all_newer_ones() {
    let server = Server::new();
    let maya = person(&server, "maya", "Maya", &[]);
    let tom = person(&server, "tom", "Tom", &["approver"]);
    send(
        &server,
        &maya,
        "Überlingen Hafen",
        "old.txt",
        "TLP:CLEAR",
        "",
    )
    .await;
    for n in 0..3 {
        send(
            &server,
            &tom,
            "Pilots",
            &format!("n{n}.txt"),
            "TLP:CLEAR",
            "",
        )
        .await;
    }
    let find = async |who: &str, text: &str| {
        let path = format!("/api/v4/transfer/quarantine?limit=2&q={text}");
        let (_, found) = call(&server, who, "get", &path, Value::Null).await;
        let names = found["items"].as_array().unwrap().iter();
        let names: Vec<_> = names
            .map(|it| it["filename"].as_str().unwrap().to_string())
            .collect();
        (names, found["has_more"].as_bool().unwrap())
    };
    for text in ["%C3%9CBERLINGEN", "OLD.t", "maya", "%C3%BC"] {
        assert_eq!(find(&tom, text).await, (vec!["old.txt".to_string()], false));
    }
    assert_eq!(
        find(&tom, "pilots").await,
        (vec!["n2.txt".into(), "n1.txt".into()], true)
    );
    // Paging through search results with offset finds the remaining match past limit.
    let (_, page2) = call(
        &server,
        &tom,
        "get",
        "/api/v4/transfer/quarantine?limit=2&offset=2&q=pilots",
        Value::Null,
    )
    .await;
    assert_eq!(
        page2["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["filename"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["n0.txt"]
    );
    assert_eq!(page2["has_more"], false);
    // Sponsor, hold reason code, and status+q filtering work on the server.
    let mut sponsored = server
        .engine
        .db()
        .list_quarantine_items(None, 10)
        .unwrap()
        .into_iter()
        .find(|it| it.filename == "old.txt")
        .unwrap();
    sponsored.sponsor = Some("sponsor-dana".to_string());
    sponsored.status = gantry_models::QuarantineStatus::PendingReview;
    sponsored
        .reasons
        .push(gantry_models::QuarantineReason::ManualHold);
    server.engine.db().put_quarantine_item(&sponsored).unwrap();
    let (_, by_sponsor) = call(
        &server,
        &tom,
        "get",
        "/api/v4/transfer/quarantine?status=pending_review&q=sponsor-dana",
        Value::Null,
    )
    .await;
    assert_eq!(by_sponsor["items"][0]["filename"], "old.txt");
    let (_, by_reason) = call(
        &server,
        &tom,
        "get",
        "/api/v4/transfer/quarantine?status=pending_review&q=manual_hold",
        Value::Null,
    )
    .await;
    assert_eq!(by_reason["items"][0]["filename"], "old.txt");
    let (_, wrong_status) = call(
        &server,
        &tom,
        "get",
        "/api/v4/transfer/quarantine?status=approved_released&q=sponsor-dana",
        Value::Null,
    )
    .await;
    assert_eq!(wrong_status["items"], json!([]));
    // Nobody finds what they may not see.
    assert_eq!(find(&maya, "pilots").await, (vec![], false));
}

/// What a reviewer reads about a file is true for what leaves.
#[tokio::test]
async fn a_file_whose_data_was_blacked_out_leaves_without_it() {
    let server = Server::new();
    let (alice, maya) = (
        server.person("alice", true),
        person(&server, "maya", "Maya", &[]),
    );
    let sent = send(
        &server,
        &maya,
        "Pump Works",
        "bidders.csv",
        "TLP:CLEAR",
        "&profile=zero-trust",
    )
    .await;
    assert_eq!(
        (&sent["released"], &sent["gatekeeper"]["redacted"]),
        (&json!(false), &json!(true)),
        "{sent}"
    );
    let id = &sent["transfer"]["id"];
    // Those who may decide are the same as before.
    let tom = person(&server, "tom", "Tom", &["approver"]);
    let approve = decide("approve", "x");
    assert_eq!(
        call(&server, &tom, "post", &review(id), approve).await.0,
        403
    );
    let approve = json!({ "action": "approve", "justification": "Without the numbers", "urgent_override": true });
    let (status, reply) = call(&server, &alice, "post", &review(id), approve).await;
    assert_eq!(status, 200, "{reply}");
    let path = format!(
        "/api/v4/transfer/quarantine/{}/download",
        id.as_str().unwrap()
    );
    let (status, got) = server.call(&alice, "get", &path, &Value::Null).await;
    assert_eq!(status, 200, "{got}");
    assert!(got.contains("Bo Lind") && !got.contains("456"), "{got}");
}

/// The copy has everything in it but the numbers, so it is no cleaned one.
#[tokio::test]
async fn blacking_out_does_not_let_more_people_release_a_file() {
    let server = Server::new();
    let db = server.engine.db();
    let mut profile = gantry_models::GatekeeperProfile::preset_zero_trust();
    profile.name = "own".into();
    profile.is_builtin = false;
    profile.on_threat_action = gantry_models::GatekeeperAction::Quarantine;
    profile.max_threat_score = 100_000;
    db.put_gatekeeper_profile(&profile).unwrap();
    let mut policy = gantry_models::DirectionalPolicy::preset_external_exchange();
    policy.name = "own".into();
    policy.require_dlp_clean = false;
    db.put_directional_policy(&policy).unwrap();
    let (maya, tom) = (
        person(&server, "maya", "Maya", &[]),
        person(&server, "tom", "Tom", &["approver"]),
    );
    let pom = "<project><modelVersion>4.0.0</modelVersion><!-- 4111 1111 1111 1111 --><dependencies><dependency>\
               <groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version>\
               </dependency></dependencies></project>";
    let path =
        "/api/v4/transfer/submit?filename=pom.xml&policy=own&profile=own&classification=TLP:CLEAR\
                &target_classification=TLP:CLEAR&target_domain=Pilots";
    let request = Request::post(path)
        .header("cookie", &maya)
        .header("content-type", "application/octet-stream");
    let request = request.body(Body::from(pom)).unwrap();
    let answer = server.app.clone().oneshot(request).await.unwrap();
    let body = to_bytes(answer.into_body(), 1 << 20).await.unwrap();
    let sent: Value = serde_json::from_slice(&body).unwrap();
    let item = &sent["api_response"]["transfer"];
    let summary = &item["gatekeeper_summary"];
    assert_eq!(summary["redacted"], true, "{sent}");
    assert_eq!(summary["copy_only_lacks_data"], true, "{summary}");
    let approve = decide("approve", "x");
    let (status, reply) = call(&server, &tom, "post", &review(&item["id"]), approve).await;
    assert_eq!(status, 403, "{reply}");
}

struct Partner<'a> {
    server: &'a Server,
    link: String,
    cookie: String,
}

impl<'a> Partner<'a> {
    async fn new(server: &'a Server, who: &str, uses: u32) -> Self {
        let share = json!({ "entity_name": "Fairlight", "folder_label": "Contracts", "mode": "write_only",
            "classification": "TLP:CLEAR", "max_uses": uses });
        let (status, link) = call(server, who, "post", "/api/v4/shares", share).await;
        assert_eq!(status, 200, "{link}");
        let link = link["api_url"].as_str().unwrap().to_string();
        let mut partner = Self {
            server,
            link,
            cookie: String::new(),
        };
        partner.cookie = partner.ask("GET", "", None).await.2;
        partner
    }

    async fn ask(
        &self,
        method: &str,
        path: &str,
        file: Option<(&str, &str, &str)>,
    ) -> (u16, Value, String) {
        let request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.link));
        let request = request.header("cookie", &self.cookie);
        let request = match file {
            None => request.body(Body::empty()),
            Some((number, name, content)) => {
                let body = format!(
                    "--x\r\ncontent-disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\r\n{content}\r\n--x--\r\n"
                );
                let request = request.header("content-type", "multipart/form-data; boundary=x");
                request
                    .header("x-upload-number", number)
                    .body(Body::from(body))
            }
        };
        let answer = self
            .server
            .app
            .clone()
            .oneshot(request.unwrap())
            .await
            .unwrap();
        let status = answer.status().as_u16();
        let cookie = answer.headers().get("set-cookie");
        let cookie = cookie.map_or(String::new(), |it| {
            it.to_str().unwrap().split(';').next().unwrap().into()
        });
        let body = to_bytes(answer.into_body(), 1 << 20).await.unwrap();
        let mut body: Value = serde_json::from_slice(&body).unwrap();
        let reply = body["api_response"].take();
        (status, if reply.is_null() { body } else { reply }, cookie)
    }

    async fn send(&self, number: &str, name: &str, content: &str) -> (u16, Value) {
        let (status, reply, _) = self
            .ask("POST", "/upload", Some((number, name, content)))
            .await;
        (status, reply)
    }

    /// The names of the files that were sent, and what became of them.
    async fn sent(&self) -> Vec<(String, String)> {
        let (status, page, _) = self.ask("GET", "", None).await;
        assert_eq!(status, 200, "{page}");
        let sent = page["sent"].as_array().unwrap().iter();
        let text = |it: &Value| it.as_str().unwrap().to_string();
        sent.map(|it| (text(&it["filename"]), text(&it["state"])))
            .collect()
    }
}

/// The connection breaks after the last byte. The page asks what arrived, and may send the same file again.
#[tokio::test]
async fn a_partner_whose_answer_was_lost_sees_the_file_and_uses_the_link_once() {
    let server = Server::new();
    let sam = person(&server, "sam", "Sam", &[]);
    let partner = Partner::new(&server, &sam, 1).await;
    assert_eq!(
        partner.send("upload-0001", "scan.txt", "A page\n").await.0,
        200
    );
    let arrived = [("scan.txt".to_string(), "arrived".to_string())];
    // Also when the link is used up.
    assert_eq!(partner.sent().await, arrived);
    let (status, again) = partner.send("upload-0001", "scan.txt", "A page\n").await;
    assert_eq!(
        (status, &again["came_before"]),
        (200, &json!(true)),
        "{again}"
    );
    assert_eq!(partner.sent().await, arrived);
    assert_eq!(partner.send("upload-0002", "more.txt", "B\n").await.0, 403);
    // What Gantry refused by itself looks like one that waits. Else, somebody could try out what gets through.
    let db = server.engine.db();
    let mut item = db.list_quarantine_items(None, 9).unwrap().remove(0);
    let was = item.status;
    item.status = gantry_models::QuarantineStatus::Rejected;
    db.put_quarantine_item(&item).unwrap();
    let waits = partner.ask("GET", "", None).await.1["sent"][0].clone();
    assert_eq!(
        (&waits["state"], &waits["can_take_back"]),
        (&json!("held"), &json!(true))
    );
    // One that nobody decided about in time was never cleared.
    item.status = gantry_models::QuarantineStatus::Expired;
    item.reasons = vec![gantry_models::QuarantineReason::ManualHold];
    db.put_quarantine_item(&item).unwrap();
    assert_eq!(partner.sent().await[0].1, "ended");
    item.reasons.clear();
    db.put_quarantine_item(&item).unwrap();
    assert_eq!(partner.sent().await[0].1, "arrived", "its time is over");
    item.status = was;
    db.put_quarantine_item(&item).unwrap();
    // Others with the link learn nothing about it.
    let stranger = Partner {
        cookie: "gantry_link=0123456789012345678901234567890123456789012".into(),
        ..partner
    };
    assert_eq!(stranger.ask("GET", "", None).await.0, 403);
    assert_eq!(
        stranger.send("upload-0001", "scan.txt", "A page\n").await.0,
        403
    );
    let back = stranger
        .ask("POST", "/sent/upload-0001/withdraw", None)
        .await;
    assert_eq!(back.0, 403);
}

#[tokio::test]
async fn a_partner_can_take_the_wrong_file_back_and_send_the_right_one() {
    let server = Server::new();
    let sam = person(&server, "sam", "Sam", &[]);
    let dana = person(&server, "dana", "Dana", &["approver"]);
    let partner = Partner::new(&server, &sam, 1).await;
    partner
        .send("upload-0001", "contract-old.txt", "Old\n")
        .await;
    let (_, list) = call(&server, &sam, "get", "/api/v4/shares", Value::Null).await;
    let file = &list["items"][0]["uploaded_files"][0];
    assert_eq!(file["state"], "approved_released", "{file}");
    let id = file["quarantine_id"].as_str().unwrap().to_string();
    let path = format!("/api/v4/transfer/quarantine/{id}/download");
    assert_eq!(server.call(&dana, "get", &path, &Value::Null).await.0, 200);

    let (status, reply, _) = partner
        .ask("POST", "/sent/upload-0001/withdraw", None)
        .await;
    assert_eq!(
        (status, &reply["remaining_uses"]),
        (200, &json!(1)),
        "{reply}"
    );
    assert_eq!(reply["sent"][0]["state"], "taken_back");
    assert_ne!(server.call(&dana, "get", &path, &Value::Null).await.0, 200);
    let (_, list) = call(&server, &sam, "get", "/api/v4/shares", Value::Null).await;
    assert_eq!(list["items"][0]["uploaded_files"][0]["state"], "taken_back");
    // Twice does not give two uses.
    assert_eq!(
        partner
            .ask("POST", "/sent/upload-0001/withdraw", None)
            .await
            .0,
        409
    );

    assert_eq!(
        partner
            .send("upload-0002", "contract-new.txt", "New\n")
            .await
            .0,
        200
    );
    // A link for one file must not take any number of them.
    let (status, reply, _) = partner
        .ask("POST", "/sent/upload-0002/withdraw", None)
        .await;
    assert_eq!(
        (status, &reply["remaining_uses"]),
        (200, &json!(0)),
        "{reply}"
    );
    assert_eq!(partner.send("upload-0003", "third.txt", "C\n").await.0, 403);
}

/// The mail server is a setting of the whole process, so everything about mails is in one test.
#[tokio::test]
async fn those_whom_it_concerns_hear_of_it() {
    let (address, kept) = mail::mail_server().await;
    std::env::set_var("GANTRY_NOTIFY_SMTP_ADDR", address);
    let server = Server::new();
    let (alice, _) = (server.person("alice", true), server.person("grace", true));
    let sam = person(&server, "sam", "Sam", &[]);
    let dana = person(&server, "dana", "Dana", &["approver"]);
    person(&server, "ruth", "Ruth", &["auditor"]);
    let hears = async |who: &str, what: &[&str]| {
        for _ in 0..200 {
            let mails = kept.lock().unwrap().clone();
            let own = mails
                .iter()
                .filter(|(to, _)| *to == format!("{who}@example.test"));
            let texts: Vec<_> = own
                .map(|(_, text)| text.replace("=\r\n", "").replace("\r\n", " "))
                .collect();
            if texts
                .iter()
                .any(|text| what.iter().all(|it| text.contains(it)))
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        panic!("{who} did not hear {what:?}: {:?}", kept.lock().unwrap());
    };
    let partner = Partner::new(&server, &sam, 5).await;
    partner.send("upload-0001", "contract.txt", "Old\n").await;
    hears(
        "sam",
        &["Fairlight sent a file", "Contracts", "contract.txt"],
    )
    .await;
    let hours = "name,tax file number\nBo Lind,123 456 782\n";
    partner.send("upload-0002", "hours.csv", hours).await;
    assert_eq!(partner.sent().await[1].1, "held");
    let (_, list) = call(&server, &sam, "get", "/api/v4/shares", Value::Null).await;
    let files = &list["items"][0]["uploaded_files"];
    let reject = decide("reject", "Without the numbers, please");
    let (status, reply) = call(
        &server,
        &dana,
        "post",
        &review(&files[1]["quarantine_id"]),
        reject,
    )
    .await;
    assert_eq!(status, 200, "{reply}");
    // The partner learns that, and not why. Whoever made the link learns both.
    assert_eq!(partner.sent().await[1].1, "refused");
    hears(
        "sam",
        &[
            "Rejected",
            "hours.csv",
            "Without the numbers, please",
            "Tell the partner",
        ],
    )
    .await;

    let id = files[0]["quarantine_id"].as_str().unwrap();
    let path = format!("/api/v4/transfer/quarantine/{id}/download");
    assert_eq!(server.call(&dana, "get", &path, &Value::Null).await.0, 200);
    partner
        .ask("POST", "/sent/upload-0001/withdraw", None)
        .await;
    hears("dana", &["Delete your copy", "contract.txt"]).await;
    hears("sam", &["Taken back", "contract.txt"]).await;

    // Kim is not cleared for what the partner sends, so not even its name is in a mail to them.
    let kim = server.person("kim", false);
    let other = Partner::new(&server, &kim, 1).await;
    let secret = "TLP:RED\n\nThe names of the sources\n";
    other.send("upload-0003", "sources.txt", secret).await;
    hears("kim", &["marked higher than", "Ask a reviewer about tx-"]).await;
    let mails = kept.lock().unwrap().clone();
    let is_named =
        |(to, text): &(String, String)| to.starts_with("kim") && text.contains("sources.txt");
    assert!(!mails.iter().any(is_named));

    let sent = send(&server, &sam, "Pump Works", "bidders.csv", "TLP:CLEAR", "").await;
    let approve = json!({ "action": "approve", "justification": "Now", "urgent_override": true });
    let (status, reply) = call(
        &server,
        &alice,
        "post",
        &review(&sent["transfer"]["id"]),
        approve,
    )
    .await;
    assert_eq!(status, 200, "{reply}");
    for who in ["grace", "ruth"] {
        hears(
            who,
            &["urgent override", sent["transfer"]["id"].as_str().unwrap()],
        )
        .await;
    }
    hears("sam", &["Released", "bidders.csv", "they need a link"]).await;
    let mails = kept.lock().unwrap().clone();
    let about = |who: &str, what: &[&str]| {
        let mut own = mails.iter().filter(|(to, _)| to.starts_with(who));
        own.any(|(_, text)| what.iter().all(|it| text.contains(it)))
    };
    assert!(
        !about("alice", &["urgent override"]),
        "whoever did it knows"
    );
    assert!(!about("sam", &["Released:", "Take it out"]));
}

/// Without that, the disk fills with files that everybody has forgotten.
#[tokio::test]
async fn a_transfer_ends_by_itself_if_the_administrator_wants_that() {
    let server = Server::new();
    let maya = person(&server, "maya", "Maya", &[]);
    let end = async |more: &str| {
        let sent = send(&server, &maya, "Pilots", "tides.txt", "TLP:CLEAR", more).await;
        let end = sent["transfer"]["expires_at"]
            .as_str()
            .map(str::to_string)?;
        let end: chrono::DateTime<chrono::Utc> = end.parse().unwrap();
        Some((end - chrono::Utc::now()).num_hours() / 24 + 1)
    };
    assert_eq!(end("").await, None);
    server.engine.db().keep_transfers_for(90);
    assert_eq!(end("").await, Some(90));
    // Whoever sends it can say something else.
    assert_eq!(end("&retention_days=5").await, Some(5));
}

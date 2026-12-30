//! What the audit log says about a change to a setting.

use std::collections::{BTreeMap, BTreeSet};

use gantry_models::{is_secret_name, secrets_in_addresses, TransferQuarantineItem};
use serde::Serialize;
use serde_json::{json, Map, Value};

/// How many changed fields one entry lists.
const MAX_CHANGES: usize = 60;
const MAX_VALUE_CHARS: usize = 200;
/// These always change, or say nothing about how Gantry behaves. That goes for the fields of a setting
/// itself: deeper inside, a name can be one that somebody chose, such as that of a group.
const LEFT_OUT: &[&str] = &[
    "updated",
    "updated_at",
    "last_modified",
    "last_edit",
    "edited_by",
    "configured_by",
    "last_run",
    "last_login",
    "last_used",
    "last_error",
    "files_processed",
    "files_quarantined",
    "hit_count",
    "stats",
];
/// Stands for a value that is not recorded.
pub(crate) const HIDDEN: &str = "[hidden]";
/// That these changed is recorded, but not what they are.
const SECRET: &[&str] = &[
    "secret",
    "password",
    "token",
    "key",
    "credential",
    "pattern",
    "dirty_words",
];

/// The text without the passwords in its addresses.
pub(crate) fn hide_in_addresses(text: &str) -> String {
    let mut text = text.to_string();
    for secret in secrets_in_addresses(&text).into_iter().rev() {
        text.replace_range(secret, HIDDEN);
    }
    text
}

/// Whether the path to a setting of a service, from [`flat`], leads to a secret: everything inside of a key is
/// one, and a parameter has its value under its name.
pub(crate) fn is_key_of_a_service(path: &str) -> bool {
    let is_setting = path.starts_with("config.") || path.starts_with("submission_params.");
    is_setting && path.split('.').any(is_secret_name)
}

/// Add to `detail` which fields differ between two versions of a setting, with both values. Without
/// a version before, it says that the setting is new.
pub(crate) fn with_changes<T: Serialize>(
    mut detail: Value,
    before: Option<&T>,
    after: &T,
) -> Value {
    let Some(fields) = detail.as_object_mut() else {
        return detail;
    };
    let Some(before) = before else {
        fields.insert("created".to_string(), Value::Bool(true));
        return detail;
    };
    let (before, after) = (flat(before), flat(after));
    let mut paths: Vec<&String> = before.keys().chain(after.keys()).collect();
    paths.sort();
    paths.dedup();
    let mut changes = Map::new();
    let mut left = 0;
    for path in paths {
        let (from, to) = (before.get(path), after.get(path));
        if from == to {
            continue;
        }
        if changes.len() >= MAX_CHANGES {
            left += 1;
            continue;
        }
        changes.insert(
            path.clone(),
            json!({ "from": shown(path, from), "to": shown(path, to) }),
        );
    }
    fields.insert("changes".to_string(), Value::Object(changes));
    if left > 0 {
        fields.insert("more_changes".to_string(), json!(left));
    }
    detail
}

/// Add to `detail` what a transfer was when it came into the record. The checks of the log compare
/// the record with it, so every transfer needs such an entry.
pub(crate) fn with_arrival(mut detail: Value, item: &TransferQuarantineItem) -> Value {
    let facts = json!({
        "filename": item.filename,
        "sha256": item.sha256,
        "clean_sha256": item.clean_sha256,
        "sponsor": item.sponsor,
        "from": item.source_domain,
        "to": item.target_domain,
        "purpose": item.retention_purpose,
        "direction": item.direction,
        "classification": item.classification,
        "target_classification": item.target_classification,
        "highest_detected_marking": item.highest_detected_marking,
        "policy_name": item.policy_name,
        "profile_name": item.profile_name,
        "urgent": item.urgent,
        "reasons": item.reasons,
        "signatures": item.signatures,
    });
    if let (Some(detail), Value::Object(facts)) = (detail.as_object_mut(), facts) {
        detail.extend(facts);
    }
    detail
}

fn shown(path: &str, value: Option<&Value>) -> Value {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Value::Null;
    };
    let name = path.rsplit('.').next().unwrap_or(path).to_ascii_lowercase();
    if SECRET.iter().any(|secret| name.contains(secret)) || is_key_of_a_service(path) {
        return json!(HIDDEN);
    }
    let hide = |value: &Value| match value {
        Value::String(text) => json!(hide_in_addresses(text)),
        other => other.clone(),
    };
    let (value, text) = match value {
        Value::Array(items) => {
            let items: Value = items.iter().map(hide).collect();
            let text = items.to_string();
            (items, text)
        }
        Value::String(text) => (hide(value), hide_in_addresses(text)),
        other => return other.clone(),
    };
    if text.chars().count() <= MAX_VALUE_CHARS {
        return value;
    }
    let start: String = text.chars().take(MAX_VALUE_CHARS).collect();
    json!(format!("{start}…"))
}

/// A setting without the fields that always change.
pub(crate) fn without_volatile(setting: &Value) -> Value {
    let mut setting = setting.clone();
    if let Some(fields) = setting.as_object_mut() {
        fields.retain(|name, _| !LEFT_OUT.contains(&name.as_str()));
    }
    setting
}

/// Every value with the path to it, such as `pdf.javascript`.
pub(crate) fn flat<T: Serialize>(setting: &T) -> BTreeMap<String, Value> {
    fn add(path: String, value: Value, out: &mut BTreeMap<String, Value>) {
        let join = |name: &str| {
            // Else `a.b` could also be `b` in `a`, and one would hide the other.
            let name = match name.contains(['.', '"']) {
                true => format!("{name:?}"),
                false => name.to_string(),
            };
            match path.as_str() {
                "" => name,
                path => format!("{path}.{name}"),
            }
        };
        match value {
            Value::Object(fields) => {
                let is_setting = path.is_empty();
                let is_key = path.starts_with("api_keys.");
                for (name, value) in fields {
                    let is_left_out = is_setting && LEFT_OUT.contains(&name.as_str());
                    if !is_left_out && !(is_key && name == "last_used") {
                        add(join(&name), value, out);
                    }
                }
            }
            Value::Array(items) if items.iter().any(|it| it.is_object() || it.is_array()) => {
                let mut names = BTreeSet::new();
                for (index, item) in items.into_iter().enumerate() {
                    let name = ["id", "name"]
                        .iter()
                        .find_map(|key| item.get(key)?.as_str());
                    let mut name = name.map_or_else(|| index.to_string(), str::to_string);
                    // One must not hide another.
                    while !names.insert(name.clone()) {
                        name = format!("{name} ({index})");
                    }
                    add(join(&name), item, out);
                }
            }
            value => {
                out.insert(path, value);
            }
        }
    }
    let mut out = BTreeMap::new();
    add(
        String::new(),
        serde_json::to_value(setting).unwrap_or_default(),
        &mut out,
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secret_parameter_of_a_service_is_not_recorded() {
        let spec = |key: &str, limit: u32| {
            let config = json!({ "auth_header": key, "api_keys": { "vt": key }, "a.auth_key": key, "Login (password)": key, "in": [[{ "pwd": key }]] });
            json!({ "config": config, "submission_params": [
                { "name": "api_key", "value": key, "default": key, "list": [key] },
                { "name": "limit", "value": limit, "default": 1 },
            ] })
        };
        let detail = with_changes(json!({}), Some(&spec("CANARY-1", 1)), &spec("CANARY-2", 2));
        assert!(!detail.to_string().contains("CANARY"), "{detail}");
        let changes = &detail["changes"];
        assert_eq!(changes["submission_params.api_key.value"]["to"], HIDDEN);
        assert_eq!(changes["submission_params.limit.value"]["to"], 2);
    }

    #[test]
    fn a_password_in_an_address_is_not_recorded() {
        let setting = |password: &str| {
            let address = format!("https://jo:{password}@host.example.org/in");
            json!({ "target": address, "all": [address, "x"] })
        };
        let detail = with_changes(json!({}), Some(&setting("CANARY-1")), &setting("CANARY-2"));
        assert!(!detail.to_string().contains("CANARY"), "{detail}");
        let to = &detail["changes"]["target"]["to"];
        assert_eq!(to, "https://jo:[hidden]@host.example.org/in");
    }

    #[test]
    fn a_name_with_a_dot_hides_nothing() {
        let all = flat(&json!({ "a": { "b": 1 }, "a.b": 2, "\"a": { "b\"": 3 } }));
        assert_eq!(all.len(), 3, "{all:?}");
        assert_eq!(all["a.b"], 1);
        assert_eq!(all["\"a.b\""], 2);
    }

    #[test]
    fn names_that_somebody_chose_do_not_hide_a_change() {
        let changes = |before: Value, after: Value| {
            with_changes(json!({}), Some(&before), &after)["changes"].take()
        };
        let groups = |names: Value| json!({ "role_mappings": names, "stats": { "runs": 1 } });
        let after = groups(json!({ "stats": ["admin"], "updated": ["user"] }));
        let found = changes(groups(json!({})), after);
        let found: Vec<&String> = found.as_object().unwrap().keys().collect();
        assert_eq!(found, ["role_mappings.stats", "role_mappings.updated"]);

        let rules = |second: &str| json!({ "rules": [{ "name": "a", "on": "yes" }, { "name": "a", "on": second }] });
        let found = changes(rules("yes"), rules("no"));
        assert_eq!(
            found,
            json!({ "rules.a (1).on": { "from": "yes", "to": "no" } })
        );

        let used = |at: &str| json!({ "api_keys": { "ci": { "last_used": at, "acl": ["R"] } } });
        assert_eq!(changes(used("today"), used("now")), json!({}));
    }

    #[test]
    fn only_what_changed_is_listed_and_no_secrets() {
        let before = json!({
            "pdf": { "javascript": "sanitise", "forms": "allow" },
            "enabled": true, "updated_at": "yesterday", "roles": ["a"],
            "rules": [{ "id": "r1", "pattern": "CANARY-one" }, { "id": "r2", "score": 1 }],
        });
        let after = json!({
            "pdf": { "javascript": "allow", "forms": "allow" },
            "enabled": false, "updated_at": "today", "roles": ["a", "b"],
            "rules": [{ "id": "r1", "pattern": "CANARY-two" }],
            "text": "x".repeat(1000),
        });
        let detail = with_changes(json!({ "name": "strict" }), Some(&before), &after);
        assert_eq!(detail["name"], "strict");
        let changes = detail["changes"].as_object().unwrap();
        assert_eq!(
            changes["pdf.javascript"],
            json!({ "from": "sanitise", "to": "allow" })
        );
        assert_eq!(changes["enabled"], json!({ "from": true, "to": false }));
        assert_eq!(changes["roles"], json!({ "from": ["a"], "to": ["a", "b"] }));
        assert_eq!(
            changes["rules.r1.pattern"],
            json!({ "from": "[hidden]", "to": "[hidden]" })
        );
        assert_eq!(changes["rules.r2.score"], json!({ "from": 1, "to": null }));
        assert_eq!(changes["text"]["to"].as_str().unwrap().chars().count(), 201);
        assert_eq!(changes.len(), 7, "{changes:?}");
        assert!(!detail.to_string().contains("CANARY"));
        assert_eq!(
            with_changes(json!({}), None, &after),
            json!({ "created": true })
        );
    }

    #[test]
    fn an_entry_does_not_grow_without_limit() {
        let many = |n: usize| -> BTreeMap<String, usize> {
            (0..500).map(|i| (format!("f{i}"), i * n)).collect()
        };
        let detail = with_changes(json!({}), Some(&many(1)), &many(2));
        assert_eq!(detail["changes"].as_object().unwrap().len(), MAX_CHANGES);
        // The first field is zero in both.
        assert_eq!(detail["more_changes"], 499 - MAX_CHANGES);
    }
}

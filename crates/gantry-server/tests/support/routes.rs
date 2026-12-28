//! The routes of Gantry.

/// The path and method of every route.
pub fn routes() -> Vec<(String, &'static str)> {
    let source = include_str!("../../src/routes/mod.rs");
    let mut found = Vec::new();
    for route in source.split(".route(").skip(1) {
        let mut quoted = route.splitn(3, '"');
        let path = quoted.nth(1).unwrap();
        let handlers = quoted.next().unwrap();
        let handlers = handlers.split("\n        .").next().unwrap();
        for method in ["get", "post", "put", "delete", "patch"] {
            if handlers.contains(&format!("{method}(")) {
                found.push((path.to_string(), method));
            }
        }
    }
    assert!(found.len() > 130, "the router could not be read");
    found
}

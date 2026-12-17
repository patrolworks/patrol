mod support;

use patrol_server::{start, ServerConfig};
use patrol_store::{Store, StoreConfig};
use serde_json::Value;
use support::*;

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn bearer(pat: &str) -> String {
    format!("Bearer {pat}")
}

fn post_card(addr: std::net::SocketAddr, pat: &str, body: &str) -> HttpResponse {
    let auth = bearer(pat);
    request(
        addr,
        "POST",
        "/api/cards",
        &[("Authorization", auth.as_str())],
        Some(body),
    )
}

fn get_bearer(addr: std::net::SocketAddr, pat: &str, path: &str) -> HttpResponse {
    let auth = bearer(pat);
    request(
        addr,
        "GET",
        path,
        &[
            ("Authorization", auth.as_str()),
            ("Content-Type", "application/json"),
        ],
        None,
    )
}

fn keys_contain(value: &Value, needle: &str) -> bool {
    match value {
        Value::Object(map) => map
            .iter()
            .any(|(key, nested)| key == needle || keys_contain(nested, needle)),
        Value::Array(items) => items.iter().any(|item| keys_contain(item, needle)),
        _ => false,
    }
}

#[test]
fn card_add_replay_canonical_mismatch_dto_authz_and_audit() {
    run_async(async {
        let dir = TestDir::new("cards-add");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let viewer_pat = pat_for(addr, "viewer", "viewer-password-123");
        let operator_pat = pat_for(addr, "operator", "operator-password-123");

        // Missing auth -> 401.
        let unauth = request(
            addr,
            "POST",
            "/api/cards",
            &[],
            Some(r#"{"request_id":"u","repo":"repo","key":"U","title":"T"}"#),
        );
        assert_eq!(unauth.status, 401);

        // Minimal add (kind/payload omitted, defaults canonicalized).
        let first_body = r#"{"request_id":"r1","repo":"repo","key":"R1","title":"First"}"#;
        let first = post_card(addr, &admin_pat, first_body);
        assert_eq!(first.status, 200, "{}", first.body_text());
        let first_json = first.json();
        let card_id = first_json["card"]["id"].as_str().unwrap().to_string();
        assert!(card_id.starts_with("card_"));
        assert_eq!(first_json["card"]["repo"], "repo");
        assert_eq!(first_json["card"]["key"], "R1");
        assert_eq!(first_json["card"]["kind"], "card");
        assert_eq!(first_json["card"]["title"], "First");
        assert_eq!(first_json["card"]["state"], "backlog");
        assert!(first_json["card"]["stage"].is_null());
        assert_eq!(first_json["card"]["version"], 0);
        assert_eq!(first_json["card"]["created_by"], "u-admin");
        assert!(first_json["card"]["parent_id"].is_null());
        assert!(first_json["card"]["parent"].is_null());
        assert!(!keys_contain(&first_json, "payload"));
        assert!(!keys_contain(&first_json, "outbox"));

        // Replay with reordered keys, whitespace, actor_id injection, explicit defaults -> same
        // stored result and id; no duplicate card/audit.
        let replay_body = r#"{
            "actor_id": "evil-actor",
            "payload": {},
            "kind": "card",
            "title": "First",
            "key": "R1",
            "repo": "repo",
            "request_id": "r1"
        }"#;
        let replay = post_card(addr, &admin_pat, replay_body);
        assert_eq!(replay.status, 200, "{}", replay.body_text());
        assert_eq!(replay.body_text(), first.body_text());
        assert_eq!(replay.json()["card"]["id"], card_id.as_str());

        // Same request_id with divergent intent -> 409 request_mismatch (no old result/card).
        let mismatch = post_card(
            addr,
            &admin_pat,
            r#"{"request_id":"r1","repo":"repo","key":"R1","title":"Different"}"#,
        );
        assert_eq!(mismatch.status, 409, "{}", mismatch.body_text());
        let mismatch_json = mismatch.json();
        assert_eq!(mismatch_json["error"]["code"], "request_mismatch");
        assert!(mismatch_json.get("card").is_none());
        assert!(!mismatch.body_text().contains(&card_id));

        // Canonical payload object ordering: same semantic payload replays identically.
        let ordered1 = post_card(
            addr,
            &admin_pat,
            r#"{"request_id":"r-order","repo":"repo","key":"R-ORDER","title":"Order","payload":{"b":1,"a":2}}"#,
        );
        assert_eq!(ordered1.status, 200, "{}", ordered1.body_text());
        let ordered2 = post_card(
            addr,
            &admin_pat,
            r#"{"request_id":"r-order","repo":"repo","key":"R-ORDER","title":"Order","payload":{"a":2,"b":1}}"#,
        );
        assert_eq!(ordered2.status, 200, "{}", ordered2.body_text());
        assert_eq!(ordered1.body_text(), ordered2.body_text());

        // DTO deny_unknown_fields + validation matrix (no card created).
        for (body, expected, label) in [
            (
                r#"{"request_id":"bad1","repo":"repo","key":"B1","title":"T","expected_version":0}"#,
                400,
                "expected_version rejected on add",
            ),
            (
                r#"{"request_id":"bad2","repo":"repo","key":"B2","title":"T","card_id":"x"}"#,
                400,
                "card_id rejected on add",
            ),
            (
                r#"{"request_id":"bad3","repo":"repo","key":"B3","title":"T","unknown":true}"#,
                400,
                "unknown field rejected",
            ),
            (
                r#"{"request_id":"bad4","repo":"repo","key":" B4 ","title":"T"}"#,
                400,
                "whitespace key rejected",
            ),
            (
                r#"{"request_id":"bad5","repo":"repo","key":"B5","title":"T","kind":"epic"}"#,
                400,
                "invalid kind rejected",
            ),
            (
                r#"{"request_id":"bad6","repo":"repo","key":"B6","title":" "}"#,
                400,
                "empty title rejected",
            ),
            (
                r#"{"request_id":"bad7","repo":"","key":"B7","title":"T"}"#,
                400,
                "empty repo rejected",
            ),
            (
                r#"{"request_id":"bad8","repo":"repo","key":"","title":"T"}"#,
                400,
                "empty key rejected",
            ),
            (
                r#"{"repo":"repo","key":"B9","title":"T"}"#,
                400,
                "missing request_id rejected",
            ),
            (
                r#"{"request_id":"bad10","repo":"repo","key":"B10","title":"T","kind":"wave","parent":"some"}"#,
                400,
                "wave with parent rejected",
            ),
        ] {
            let response = post_card(addr, &admin_pat, body);
            assert_eq!(
                response.status,
                expected,
                "{label}: {}",
                response.body_text()
            );
            assert_eq!(response.json()["error"]["code"], "validation", "{label}");
        }
        // Nit r3.1: SQLite constraint/trigger text never leaks in 400 validation bodies.
        let nested_without_parent = post_card(
            addr,
            &admin_pat,
            r#"{"request_id":"bad-dot","repo":"repo","key":"X.1","title":"T"}"#,
        );
        assert_eq!(
            nested_without_parent.status,
            400,
            "{}",
            nested_without_parent.body_text()
        );
        assert_eq!(nested_without_parent.json()["error"]["code"], "validation");
        let body = nested_without_parent.body_text();
        for leaked in [
            "CHECK",
            "constraint",
            "instr(",
            "parent_id",
            "SQLite",
            "sqlite",
            "TRIGGER",
            "UNIQUE",
        ] {
            assert!(!body.contains(leaked), "leaked {leaked:?} in {body}");
        }
        // Missing parent card -> 404.
        let missing_parent = post_card(
            addr,
            &admin_pat,
            r#"{"request_id":"bad-parent","repo":"repo","key":"P.1","title":"T","parent_id":"missing"}"#,
        );
        assert_eq!(missing_parent.status, 404, "{}", missing_parent.body_text());

        // Parent-child wave/subcard + duplicate key typed conflict snapshot.
        let wave = post_card(
            addr,
            &admin_pat,
            r#"{"request_id":"r-wave","repo":"repo","key":"W","title":"Wave","kind":"wave"}"#,
        );
        assert_eq!(wave.status, 200, "{}", wave.body_text());
        let wave_id = wave.json()["card"]["id"].as_str().unwrap().to_string();
        let child = post_card(
            addr,
            &admin_pat,
            &format!(
                r#"{{"request_id":"r-child","repo":"repo","key":"W.1","title":"Child","parent":"{wave_id}"}}"#
            ),
        );
        assert_eq!(child.status, 200, "{}", child.body_text());
        assert_eq!(child.json()["card"]["parent_id"], wave_id.as_str());
        assert_eq!(child.json()["card"]["parent"], wave_id.as_str());
        let duplicate = post_card(
            addr,
            &admin_pat,
            r#"{"request_id":"r-dup","repo":"repo","key":"W","title":"Dup","kind":"wave"}"#,
        );
        assert_eq!(duplicate.status, 409, "{}", duplicate.body_text());
        let duplicate_json = duplicate.json();
        assert_eq!(duplicate_json["error"]["code"], "invalid_transition");
        assert_eq!(duplicate_json["card"]["id"], wave_id.as_str());
        assert_eq!(duplicate_json["card"]["version"], 0);
        assert_eq!(duplicate_json["card"]["state"], "backlog");
        assert!(duplicate_json["card"]["stage"].is_null());

        // Operator can add; actor_id in body is ignored (created_by from Principal).
        let operator_add = post_card(
            addr,
            &operator_pat,
            r#"{"request_id":"r-op","repo":"repo","key":"OP","title":"Op","actor_id":"u-admin"}"#,
        );
        assert_eq!(operator_add.status, 200, "{}", operator_add.body_text());
        assert_eq!(operator_add.json()["card"]["created_by"], "u-operator");

        // Viewer cannot Command/add (403 audited); viewer can read show/board.
        let viewer_add = post_card(
            addr,
            &viewer_pat,
            r#"{"request_id":"r-viewer","repo":"repo","key":"VIEW","title":"Viewer"}"#,
        );
        assert_eq!(viewer_add.status, 403, "{}", viewer_add.body_text());
        assert_eq!(viewer_add.json()["error"]["code"], "forbidden");
        assert_eq!(
            get_bearer(addr, &viewer_pat, &format!("/api/cards/{wave_id}")).status,
            200
        );
        assert_eq!(
            get_bearer(addr, &viewer_pat, "/api/board?repo=repo").status,
            200
        );

        // Web add: valid Origin required, CSRF missing denied/audited, valid CSRF succeeds.
        let (cookie, csrf, _) = web_login(addr, "admin", "admin-password-123");
        let origin = format!("http://127.0.0.1:{}", addr.port());
        let web_body = r#"{"request_id":"r-web","repo":"repo","key":"WEB","title":"Web"}"#;
        let web_missing_csrf = request(
            addr,
            "POST",
            "/api/cards",
            &[("Cookie", cookie.as_str()), ("Origin", origin.as_str())],
            Some(web_body),
        );
        assert_eq!(
            web_missing_csrf.status,
            403,
            "{}",
            web_missing_csrf.body_text()
        );
        let web_ok = request(
            addr,
            "POST",
            "/api/cards",
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf.as_str()),
            ],
            Some(web_body),
        );
        assert_eq!(web_ok.status, 200, "{}", web_ok.body_text());
        assert_eq!(web_ok.json()["card"]["created_by"], "u-admin");

        // Replay cannot be stolen by another actor using the same request_id: per-actor scope.
        let other_actor_same_request = post_card(
            addr,
            &operator_pat,
            r#"{"request_id":"r1","repo":"repo","key":"OTHER-R1","title":"Other actor r1"}"#,
        );
        assert_eq!(
            other_actor_same_request.status,
            200,
            "{}",
            other_actor_same_request.body_text()
        );
        assert_ne!(
            other_actor_same_request.json()["card"]["id"],
            card_id.as_str()
        );

        server.shutdown().await;

        // Audit/request/card persistence assertions on the released store.
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let audits = view.audit_entries().unwrap();
        let ok_adds: Vec<_> = audits
            .iter()
            .filter(|entry| entry.action == "card.add" && entry.result == "ok")
            .collect();
        // Created cards: R1, R-ORDER, W, W.1, OP, WEB, OTHER-R1 = 7; replays/conflicts add no audit.
        assert_eq!(ok_adds.len(), 7, "{ok_adds:?}");
        let r1_audit = ok_adds
            .iter()
            .find(|entry| entry.request_id.as_deref() == Some("r1") && entry.actor_id == "u-admin")
            .expect("r1 success audit");
        assert_eq!(r1_audit.target_type, "card");
        assert_eq!(r1_audit.target_id.as_deref(), Some(card_id.as_str()));
        assert_eq!(r1_audit.card_version, Some(0));
        assert_eq!(r1_audit.origin, patrol_store::Origin::Cli);
        assert_eq!(r1_audit.repo.as_deref(), Some("repo"));
        assert_eq!(r1_audit.actor_kind, patrol_store::ActorKind::Human);
        let web_audit = ok_adds
            .iter()
            .find(|entry| entry.request_id.as_deref() == Some("r-web"))
            .expect("web success audit");
        assert_eq!(web_audit.origin, patrol_store::Origin::Web);
        assert_eq!(web_audit.actor_id, "u-admin");
        assert!(web_audit.session_or_token_id.is_some());
        let denied: Vec<_> = audits
            .iter()
            .filter(|entry| entry.action == "card.add" && entry.result == "denied")
            .collect();
        assert!(
            denied
                .iter()
                .any(|entry| entry.actor_id == "u-viewer"
                    && entry.origin == patrol_store::Origin::Cli)
        );
        assert!(denied
            .iter()
            .any(|entry| entry.actor_id == "u-admin" && entry.origin == patrol_store::Origin::Web));
        // Replay/mismatch/conflicts did not duplicate request rows.
        let r1_request = view
            .request_by_actor_request("u-admin", "r1")
            .unwrap()
            .expect("r1 request row");
        assert_eq!(r1_request.action, "card.add");
        assert_eq!(r1_request.result, Some(first.body_text()));
        assert!(!r1_request.payload.contains("evil-actor"));
        assert_eq!(r1_request.payload_sha256.len(), 64);
        assert!(view
            .request_by_actor_request("u-viewer", "r-viewer")
            .unwrap()
            .is_none());
        let card = view.card_by_id(&card_id).unwrap().unwrap();
        assert_eq!(card.created_by, "u-admin");
        assert_eq!(card.version, 0);
        let all_cards = view.cards_by_repo("repo").unwrap();
        assert_eq!(all_cards.len(), 7, "{all_cards:?}");
        // No secrets in audit/card debug renderings.
        let rendered = format!("{:?}{:?}{:?}", audits, card, r1_request);
        assert!(!rendered.contains(&admin_pat));
        assert!(!rendered.contains(&viewer_pat));
        assert!(!rendered.contains("admin-password-123"));
        drop(view);
        drop(store);
    });
}

#[test]
fn show_board_dtos_access_limits_and_no_payload() {
    run_async(async {
        let dir = TestDir::new("cards-show-board");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let viewer_pat = pat_for(addr, "viewer", "viewer-password-123");
        let operator_pat = pat_for(addr, "operator", "operator-password-123");

        let add = |request_id: &str,
                   repo: &str,
                   key: &str,
                   title: &str,
                   kind: &str,
                   parent: Option<&str>| {
            let mut body = serde_json::json!({
                "request_id": request_id,
                "repo": repo,
                "key": key,
                "title": title,
                "kind": kind,
            });
            if let Some(parent) = parent {
                body["parent_id"] = Value::String(parent.to_string());
            }
            post_card(addr, &admin_pat, &body.to_string())
        };
        let wave = add("w1", "repo-a", "W1", "Wave", "wave", None);
        assert_eq!(wave.status, 200, "{}", wave.body_text());
        let wave_id = wave.json()["card"]["id"].as_str().unwrap().to_string();
        let child = add("c1", "repo-a", "W1.1", "Child", "card", Some(&wave_id));
        assert_eq!(child.status, 200, "{}", child.body_text());
        let child_id = child.json()["card"]["id"].as_str().unwrap().to_string();
        let root_card = add("a2", "repo-a", "A2", "Root card", "card", None);
        assert_eq!(root_card.status, 200, "{}", root_card.body_text());
        let root_id = root_card.json()["card"]["id"].as_str().unwrap().to_string();
        let other_repo = add("b1", "repo b", "B1", "Other", "card", None);
        assert_eq!(other_repo.status, 200, "{}", other_repo.body_text());
        let other_id = other_repo.json()["card"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Show DTO: card + executions [] + null selection/digest/revision; no payload/outbox.
        for (pat, id) in [
            (&admin_pat, &wave_id),
            (&viewer_pat, &child_id),
            (&operator_pat, &root_id),
        ] {
            let show = get_bearer(addr, pat, &format!("/api/cards/{id}"));
            assert_eq!(show.status, 200, "{}", show.body_text());
            let json = show.json();
            assert_eq!(json["executions"], serde_json::json!([]));
            assert!(json["selection_id"].is_null());
            assert!(json["digest"].is_null());
            assert!(json["revision"].is_null());
            assert_eq!(json["card"]["id"], id.as_str());
            assert_eq!(json["card"]["version"], 0);
            assert_eq!(json["card"]["state"], "backlog");
            assert!(json["card"]["stage"].is_null());
            assert!(!keys_contain(&json, "payload"));
            assert!(!keys_contain(&json, "outbox"));
            assert!(!show.body_text().contains("selection\":{"));
        }
        // Parent linkage in show/board.
        let show_child = get_bearer(addr, &viewer_pat, &format!("/api/cards/{child_id}"));
        assert_eq!(show_child.json()["card"]["parent_id"], wave_id.as_str());
        assert_eq!(show_child.json()["card"]["parent"], wave_id.as_str());

        // Access and not-found cases.
        assert_eq!(
            request(addr, "GET", &format!("/api/cards/{wave_id}"), &[], None).status,
            401
        );
        let missing = get_bearer(addr, &admin_pat, "/api/cards/card_missing");
        assert_eq!(missing.status, 404, "{}", missing.body_text());
        assert_eq!(missing.json()["error"]["code"], "not_found");
        assert_eq!(get_bearer(addr, &admin_pat, "/api/cards/").status, 404);
        assert_eq!(get_bearer(addr, &admin_pat, "/api/cards/a/b").status, 404);

        // Board query validation: repo required; limit 1..=100 max.
        for path in [
            "/api/board",
            "/api/board?repo=",
            "/api/board?repo=repo-a&limit=0",
            "/api/board?repo=repo-a&limit=101",
            "/api/board?repo=repo-a&limit=abc",
            "/api/board?repo=repo-a&limit=-1",
            "/api/board?repo=repo-a&limit=999999",
        ] {
            let response = get_bearer(addr, &admin_pat, path);
            assert_eq!(response.status, 400, "{path}: {}", response.body_text());
            assert_eq!(response.json()["error"]["code"], "validation");
        }
        assert_eq!(
            request(addr, "GET", "/api/board?repo=repo-a", &[], None).status,
            401
        );

        // Board ordering (key, id), repo filtering, percent-decoded repo, fields/no payload.
        let board = get_bearer(addr, &viewer_pat, "/api/board?repo=repo-a");
        assert_eq!(board.status, 200, "{}", board.body_text());
        let json = board.json();
        let cards = json["cards"].as_array().unwrap();
        assert_eq!(cards.len(), 3);
        assert_eq!(cards[0]["key"], "A2");
        assert_eq!(cards[1]["key"], "W1");
        assert_eq!(cards[2]["key"], "W1.1");
        assert_eq!(cards[0]["id"], root_id.as_str());
        assert_eq!(cards[1]["id"], wave_id.as_str());
        assert_eq!(cards[2]["id"], child_id.as_str());
        for card in cards {
            let object = card.as_object().unwrap();
            for field in [
                "id",
                "repo",
                "key",
                "parent_id",
                "parent",
                "kind",
                "state",
                "stage",
                "version",
            ] {
                assert!(object.contains_key(field), "missing {field}: {card:?}");
            }
            assert_eq!(object["parent"], object["parent_id"]);
            assert!(!object.contains_key("payload"));
            assert!(!object.contains_key("title"));
        }
        assert!(!keys_contain(&json, "payload"));
        assert!(!keys_contain(&json, "outbox"));

        // Limit enforcement and other repo filter.
        let limited = get_bearer(addr, &operator_pat, "/api/board?repo=repo-a&limit=1");
        assert_eq!(limited.status, 200);
        assert_eq!(limited.json()["cards"].as_array().unwrap().len(), 1);
        assert_eq!(limited.json()["cards"][0]["key"], "A2");
        let max = get_bearer(addr, &viewer_pat, "/api/board?repo=repo-a&limit=100");
        assert_eq!(max.json()["cards"].as_array().unwrap().len(), 3);
        let encoded = get_bearer(addr, &viewer_pat, "/api/board?repo=repo%20b");
        assert_eq!(encoded.status, 200, "{}", encoded.body_text());
        let encoded_cards = encoded.json()["cards"].as_array().unwrap().clone();
        assert_eq!(encoded_cards.len(), 1);
        assert_eq!(encoded_cards[0]["id"], other_id.as_str());
        let none = get_bearer(addr, &viewer_pat, "/api/board?repo=missing");
        assert_eq!(none.status, 200);
        assert_eq!(none.json()["cards"].as_array().unwrap().len(), 0);

        server.shutdown().await;
    });
}

#[test]
fn payload_preserves_large_integers_negative_and_legitimate_floats() {
    run_async(async {
        let dir = TestDir::new("cards-big-payload");
        let state = dir.state();
        seed_admin(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let body = r#"{"request_id":"big-int","repo":"repo","key":"BIG","title":"Big","payload":{"big":123456789012345678901234567890,"neg":-123456789012345678901234567890,"float":1.5,"small":0.0001}}"#;
        let response = post_card(addr, &admin_pat, body);
        assert_eq!(response.status, 200, "{}", response.body_text());
        let card_id = response.json()["card"]["id"].as_str().unwrap().to_string();
        // Replay with reordered payload keys must be the same canonical intent.
        let replay = post_card(
            addr,
            &admin_pat,
            r#"{"request_id":"big-int","repo":"repo","key":"BIG","title":"Big","payload":{"small":0.0001,"float":1.5,"neg":-123456789012345678901234567890,"big":123456789012345678901234567890}}"#,
        );
        assert_eq!(replay.status, 200, "{}", replay.body_text());
        assert_eq!(replay.body_text(), response.body_text());
        server.shutdown().await;
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let card = view.card_by_id(&card_id).unwrap().unwrap();
        assert_eq!(
            card.payload,
            r#"{"big":123456789012345678901234567890,"float":1.5,"neg":-123456789012345678901234567890,"small":0.0001}"#,
            "large integers and floats must be preserved exactly, never rounded/scientific"
        );
        assert!(!card.payload.contains("e+"));
        drop(view);
        drop(store);
    });
}

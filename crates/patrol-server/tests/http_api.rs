mod support;

use patrol_server::{start, ServerConfig};
use support::*;

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn smoke_health_login_add_show_board() {
    run_async(async {
        let dir = TestDir::new("smoke");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.expect("start");
        let addr = server.local_addr();
        let health = request(addr, "GET", "/api/health", &[], None);
        assert_eq!(health.status, 200, "{}", health.body_text());
        assert_eq!(health.body_text(), "{\"status\":\"ok\"}");
        let pat = pat_for(addr, "admin", "admin-password-123");
        let auth = format!("Bearer {pat}");
        let add_body =
            r#"{"request_id":"req-1","repo":"repo","key":"R1","title":"Card","kind":"card"}"#;
        let add = request(
            addr,
            "POST",
            "/api/cards",
            &[("Authorization", auth.as_str())],
            Some(add_body),
        );
        assert_eq!(add.status, 200, "{}", add.body_text());
        let json = add.json();
        let id = json["card"]["id"].as_str().unwrap().to_string();
        assert_eq!(json["card"]["version"], 0);
        assert_eq!(json["card"]["state"], "backlog");
        let show = request(
            addr,
            "GET",
            &format!("/api/cards/{id}"),
            &[
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(show.status, 200, "{}", show.body_text());
        let show_json = show.json();
        assert_eq!(show_json["executions"], serde_json::json!([]));
        assert!(show_json["selection_id"].is_null());
        assert_eq!(show_json["card"]["id"], id);
        let board = request(
            addr,
            "GET",
            "/api/board?repo=repo",
            &[
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(board.status, 200, "{}", board.body_text());
        assert_eq!(board.json()["cards"][0]["id"], id);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

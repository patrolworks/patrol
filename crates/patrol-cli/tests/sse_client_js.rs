use std::path::PathBuf;
use std::process::Command;

#[test]
fn web_sse_cursor_client_node_tests() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("web");
    let script = root.join("sse-cursor-client.test.mjs");
    assert!(script.is_file(), "web client test file missing");
    let output = Command::new("node")
        .arg("--test")
        .arg(&script)
        .current_dir(&root)
        .output()
        .expect("node executable is required for web client tests");
    assert!(
        output.status.success(),
        "node web client tests failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

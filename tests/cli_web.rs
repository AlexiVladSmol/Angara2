//! M12 CLI surface: web service and root-only account management.

mod common;

use std::process::{Command, Output};

fn angara() -> Command {
    Command::new(env!("CARGO_BIN_EXE_angara"))
}

fn run(args: &[&str]) -> Output {
    angara().args(args).output().expect("run angara")
}

fn status(output: &Output) -> i32 {
    output.status.code().expect("process exited with a code")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr is UTF-8")
}

#[test]
fn cli_web_help_lists_the_service_and_account_commands() {
    let output = run(&["--help"]);
    assert_eq!(status(&output), 0);
    let text = String::from_utf8(output.stdout).expect("stdout");
    assert!(text.contains("web serve --config <path>"), "{text}");
    assert!(text.contains("web user add"), "{text}");
    assert!(text.contains("web user passwd"), "{text}");
    assert!(text.contains("web user list"), "{text}");

    let output = run(&["web", "--help"]);
    assert_eq!(status(&output), 0);
    let text = String::from_utf8(output.stdout).expect("stdout");
    assert!(text.contains("angara web serve"), "{text}");
    assert!(text.contains("--password-stdin"), "{text}");

    let output = run(&["web", "user", "--help"]);
    assert_eq!(status(&output), 0);
    assert!(
        String::from_utf8(output.stdout)
            .expect("stdout")
            .contains("angara web user revoke")
    );
}

#[test]
fn cli_web_usage_errors_are_reported_before_root_checks() {
    for args in [
        vec!["web", "user", "add", "--role", "admin"],
        vec!["web", "user", "add", "--username", "operator"],
        vec![
            "web",
            "user",
            "add",
            "--username",
            "operator",
            "--role",
            "root",
        ],
        vec!["web", "user", "passwd"],
        vec!["web", "user", "role", "--username", "operator"],
        vec!["web", "user", "revoke"],
        vec!["web", "user", "list", "--username", "operator"],
        vec!["web", "serve"],
    ] {
        let output = run(&args);
        assert_eq!(status(&output), 2, "{args:?}: {}", stderr(&output));
        assert!(!stderr(&output).contains("требует root"), "{args:?}");
    }
}

#[test]
fn cli_web_serve_rejects_bad_configuration() {
    let dir = common::TempDir::new("cli-web-config");
    let path = dir.path().join("web.toml");
    std::fs::write(
        &path,
        r#"
schema_version = 1

[server]
bind = "0.0.0.0:7029"

[tls]
cert_chain_file = "/tmp/does-not-exist-chain.pem"
private_key_file = "/tmp/does-not-exist-key.pem"
"#,
    )
    .expect("write web config");
    let output = angara()
        .arg("web")
        .arg("serve")
        .arg("--config")
        .arg(&path)
        .output()
        .expect("run angara");
    assert_eq!(status(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("web configuration"));
    assert!(!stderr(&output).contains("0.0.0.0"));

    let output = angara()
        .args(["web", "serve", "--config", "/nonexistent/web.toml"])
        .output()
        .expect("run angara");
    assert_eq!(status(&output), 1);
}

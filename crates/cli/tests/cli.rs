use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_stack-check-scan");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

/// A bare run scans: give it a temp project and cache, and no npm config.
fn scan_command(test_name: &str, files: &[&str]) -> Command {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("cli")
        .join(test_name);
    let _ = fs::remove_dir_all(&dir);
    let project = dir.join("project");
    fs::create_dir_all(project.join("node_modules")).unwrap();
    for file in files {
        let contents = if *file == "package.json" {
            "{}"
        } else {
            r#"{"lockfileVersion":3,"packages":{}}"#
        };
        fs::write(project.join(file), contents).unwrap();
    }
    let mut command = Command::new(BIN);
    command.current_dir(project);
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_lowercase()
            .starts_with("npm_")
        {
            command.env_remove(key);
        }
    }
    for key in ["XDG_CACHE_HOME", "HOME", "LOCALAPPDATA"] {
        command.env(key, dir.join("cache"));
    }
    command
}

#[test]
fn second_run_is_silent() {
    let mut command = scan_command(
        "second",
        &[
            "package.json",
            "package-lock.json",
            "node_modules/.package-lock.json",
        ],
    );
    let first = command.output().unwrap();
    assert_eq!(first.status.code(), Some(0));
    assert!(first.stderr.starts_with(b"[stack-check] "));
    let second = command.output().unwrap();
    assert_eq!(second.status.code(), Some(0));
    assert!(second.stdout.is_empty());
    assert_eq!(String::from_utf8_lossy(&second.stderr), "");
}

#[test]
fn launcher_spawns_this_binary_name() {
    let launcher = include_str!("../../../packages/npm/launcher.mjs");
    assert!(launcher.contains("export const CHECKER = 'stack-check-scan';"));
}

#[test]
fn bare_run_exits_while_stdin_stays_open() {
    let mut child = scan_command("stdin", &["package.json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // held so that wait() does not close it
    let _stdin = child.stdin.take();
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

#[test]
fn version_and_help_go_to_stdout() {
    let version = run(&["--version"]);
    assert_eq!(version.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&version.stdout),
        "stack-check-scan 0.0.0\n"
    );

    let help = run(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(help.stdout.starts_with(b"usage: stack-check-scan"));
}

#[test]
fn unknown_arguments_exit_2_with_usage_on_stderr() {
    for args in [
        &["nope"][..],
        &["--version", "extra"],
        &["check", "--now"],
        &["status", "x"],
        &["cache"],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(
            out.stderr.starts_with(b"usage: stack-check-scan"),
            "{args:?}"
        );
    }
}

#[test]
fn manual_commands_answer_on_stdout() {
    let out = scan_command("status", &["package.json"])
        .arg("status")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"No check has run yet.\n");
    let out = scan_command("clear", &["package.json"])
        .args(["cache", "clear"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"[stack-check] Cache cleared.\n");
}

#[test]
fn a_manual_command_that_cannot_run_exits_1() {
    let out = scan_command("unreadable", &[])
        .arg("sources")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(out.stderr.starts_with(b"[stack-check] "));
}

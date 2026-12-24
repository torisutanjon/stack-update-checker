use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_stack-check-scan");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

#[test]
fn launcher_spawns_this_binary_name() {
    let launcher = include_str!("../../../packages/npm/launcher.mjs");
    assert!(launcher.contains("export const CHECKER = 'stack-check-scan';"));
}

#[test]
fn bare_run_exits_while_stdin_stays_open() {
    let mut child = Command::new(BIN)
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
    for args in [&["nope"][..], &["--version", "extra"]] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(
            out.stderr.starts_with(b"usage: stack-check-scan"),
            "{args:?}"
        );
    }
}

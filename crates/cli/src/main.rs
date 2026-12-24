use stack_check_scan::registry::{self, FetchError};
use stack_check_scan::{net, scan};
use std::io::{IsTerminal, Write, stderr, stdout};
use std::process::ExitCode;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage: stack-check-scan [--help | --version]";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let args: Vec<_> = args.iter().map(|a| a.to_str()).collect();
    // write errors are ignored: println! would panic on a closed pipe
    let _ = match args[..] {
        [] => stderr().write_all(scan_here().as_bytes()),
        [Some("--version")] => writeln!(
            stdout(),
            "{} {}",
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION")
        ),
        [Some("--help")] => writeln!(stdout(), "{USAGE}"),
        _ => {
            let _ = writeln!(stderr(), "{USAGE}");
            return ExitCode::from(2);
        }
    };
    ExitCode::SUCCESS
}

/// The block to print for the current directory.
fn scan_here() -> String {
    let Ok(dir) = std::env::current_dir() else {
        return "[stack-check] The current directory is not available; nothing was checked.\n"
            .to_owned();
    };
    let env: Vec<_> = std::env::vars_os().collect();
    // built on the first fetch only: a cached run needs no TLS setup
    let client = LazyLock::new(|| net::Client::new(std::env::vars_os()));
    let color = !cfg!(windows)
        && stderr().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
        && std::env::var_os("TERM").is_none_or(|term| term != "dumb");
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    };
    scan::run(&dir, &env, color, now, |name, old| match &*client {
        Some(client) => registry::packument(client, name, old),
        None => Err(FetchError::Proxied),
    })
}

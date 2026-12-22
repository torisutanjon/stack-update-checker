use std::io::{Write, stderr, stdout};
use std::process::ExitCode;

const USAGE: &str = "usage: stack-check-scan [--help | --version]";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let args: Vec<_> = args.iter().map(|a| a.to_str()).collect();
    // write errors are ignored: println! would panic on a closed pipe
    let _ = match args[..] {
        [] => writeln!(stderr(), "[stack-check] scanning is not implemented yet"),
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

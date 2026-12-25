use semver::Version;
use stack_check_scan::config::{self, Config};
use stack_check_scan::kev::{self, Kev};
use stack_check_scan::osv::{self, Advisory, Found};
use stack_check_scan::pages::{self, Page};
use stack_check_scan::privacy::{NpmName, PublicName};
use stack_check_scan::registry::{self, FetchError, Packument};
use stack_check_scan::releases::{self, Releases};
use stack_check_scan::scan::Mode;
use stack_check_scan::sources::{self, Site, Sources};
use stack_check_scan::{github, net, npm, scan};
use std::io::{IsTerminal, Write, stderr, stdout};
use std::process::ExitCode;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage: stack-check-scan [check [--force] | status | security | sources | cache clear | --help | --version]";

enum Command {
    Scan(Mode),
    Status,
    Sources,
    Clear,
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let args: Vec<_> = args.iter().map(|a| a.to_str()).collect();
    let command = match args[..] {
        [] => Command::Scan(Mode::Auto),
        [Some("check")] => Command::Scan(Mode::Check { force: false }),
        [Some("check"), Some("--force")] => Command::Scan(Mode::Check { force: true }),
        [Some("security")] => Command::Scan(Mode::Security),
        [Some("status")] => Command::Status,
        [Some("sources")] => Command::Sources,
        [Some("cache"), Some("clear")] => Command::Clear,
        // write errors are ignored: println! would panic on a closed pipe
        [Some("--version")] => {
            let (name, version) = (env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
            let _ = writeln!(stdout(), "{name} {version}");
            return ExitCode::SUCCESS;
        }
        [Some("--help")] => {
            let _ = writeln!(stdout(), "{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            let _ = writeln!(stderr(), "{USAGE}");
            return ExitCode::from(2);
        }
    };
    // next to `dev` nothing goes to stdout, and nothing fails
    let auto = matches!(command, Command::Scan(Mode::Auto));
    let _ = match execute(command) {
        Ok(text) if !auto => stdout().write_all(text.as_bytes()),
        Ok(text) => stderr().write_all(text.as_bytes()),
        Err(text) => {
            let _ = stderr().write_all(text.as_bytes());
            return ExitCode::from(u8::from(!auto));
        }
    };
    ExitCode::SUCCESS
}

struct Network {
    config: Config,
    client: OnceLock<Option<net::Client>>,
}

impl Network {
    /// None: a proxy is configured. Built on the first fetch only: a cached run needs no TLS setup.
    fn client(&self) -> Option<&net::Client> {
        self.client
            .get_or_init(|| net::Client::new(std::env::vars_os(), &self.config))
            .as_ref()
    }
}

impl scan::Fetch for Network {
    fn packument(&self, name: &NpmName, old: Option<&Packument>) -> Result<Packument, FetchError> {
        match self.client() {
            Some(client) => registry::packument(client, name, old),
            None => Err(FetchError::Proxied),
        }
    }

    fn sources(&self, name: &NpmName) -> Result<Sources, net::Error> {
        let client = self.client().ok_or(net::Error::Blocked)?;
        sources::manifest(client, name)
    }

    fn releases(&self, repo: &str, old: Option<&Releases>) -> Result<Releases, net::Error> {
        let client = self.client().ok_or(net::Error::Blocked)?;
        releases::releases(client, repo, old)
    }

    fn site(&self, url: &str) -> Result<Site, net::Error> {
        let client = self.client().ok_or(net::Error::Blocked)?;
        sources::site(client, url)
    }

    fn page(&self, url: &str, old: Option<&Page>) -> Result<Page, net::Error> {
        let client = self.client().ok_or(net::Error::Blocked)?;
        pages::read(client, url, old)
    }

    fn public(&self, name: &NpmName) -> Result<bool, net::Error> {
        let client = self.client().ok_or(net::Error::Blocked)?;
        registry::public(client, name)
    }

    fn affecting(&self, packages: &[(PublicName, Version)]) -> Result<Vec<Found>, net::Error> {
        let client = self.client().ok_or(net::Error::Blocked)?;
        osv::affecting(client, packages)
    }

    fn advisory(&self, id: &str) -> Result<Advisory, net::Error> {
        let client = self.client().ok_or(net::Error::Blocked)?;
        osv::advisory(client, id)
    }

    fn github(&self, packages: &[(PublicName, Version)]) -> Result<github::Answer, net::Error> {
        let client = self.client().ok_or(net::Error::Blocked)?;
        github::advisories(client, packages)
    }

    fn kev(&self, old: Option<&Kev>) -> Result<Kev, net::Error> {
        let client = self.client().ok_or(net::Error::Blocked)?;
        kev::catalog(client, old)
    }
}

/// What `command` has to say about the current directory.
fn execute(command: Command) -> Result<String, String> {
    let dir = std::env::current_dir().map_err(|_| {
        "[stack-check] The current directory is not available; nothing was checked.\n".to_owned()
    })?;
    let env: Vec<_> = std::env::vars_os().collect();
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    };
    let config = config::load(&npm::root(&dir));
    match command {
        Command::Status => scan::status(&dir, &env, now()),
        Command::Sources => scan::sources(&dir, &env, &config),
        Command::Clear => scan::clear(&dir, &env),
        Command::Scan(mode) => {
            // the automatic report goes to stderr, a manual one to stdout
            let terminal = if mode == Mode::Auto {
                stderr().is_terminal()
            } else {
                stdout().is_terminal()
            };
            let color = !cfg!(windows)
                && terminal
                && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
                && std::env::var_os("TERM").is_none_or(|term| term != "dumb");
            let network = Network {
                config: config.clone(),
                client: OnceLock::new(),
            };
            scan::run(&dir, &env, mode, &config, color, now, network)
        }
    }
}

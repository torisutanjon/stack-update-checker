use semver::Version;
use stack_check_scan::config::{self, Config};
use stack_check_scan::kev::{self, Kev};
use stack_check_scan::osv::{self, Advisory, Found};
use stack_check_scan::pages::{self, Page};
use stack_check_scan::privacy::{NpmName, PublicName};
use stack_check_scan::registry::{self, FetchError, Packument};
use stack_check_scan::releases::{self, Releases};
use stack_check_scan::sources::{self, Site, Sources};
use stack_check_scan::{github, net, npm, scan};
use std::io::{IsTerminal, Write, stderr, stdout};
use std::process::ExitCode;
use std::sync::OnceLock;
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

/// The block to print for the current directory.
fn scan_here() -> String {
    let Ok(dir) = std::env::current_dir() else {
        return "[stack-check] The current directory is not available; nothing was checked.\n"
            .to_owned();
    };
    let env: Vec<_> = std::env::vars_os().collect();
    let config = config::load(&npm::root(&dir));
    let network = Network {
        config: config.clone(),
        client: OnceLock::new(),
    };
    let color = !cfg!(windows)
        && stderr().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
        && std::env::var_os("TERM").is_none_or(|term| term != "dumb");
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    };
    scan::run(&dir, &env, &config, color, now, network)
}

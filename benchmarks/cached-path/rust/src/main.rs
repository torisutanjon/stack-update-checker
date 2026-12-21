use serde_json::{Value, json};
use std::fs;
use std::io;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const CACHE: &str = ".stack-check/cache.json";
const TTL_MS: u64 = 6 * 60 * 60 * 1000;

fn fingerprint() -> io::Result<String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&fs::read("package.json")?);
    hasher.update(&[0]);
    hasher.update(&fs::read("package-lock.json")?);
    Ok(hasher.finalize().to_hex().to_string())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

// None (missing or corrupt files) is a miss
fn is_fresh() -> Option<bool> {
    let cache: Value = serde_json::from_slice(&fs::read(CACHE).ok()?).ok()?;
    let age = now_ms().checked_sub(cache["checkedAt"].as_u64()?)?;
    Some(
        age < TTL_MS
            && cache["findings"].is_array()
            && cache["fingerprint"].as_str()? == fingerprint().ok()?,
    )
}

fn seed() -> io::Result<()> {
    let cache = json!({ "fingerprint": fingerprint()?, "checkedAt": now_ms(), "findings": [] });
    fs::create_dir_all(".stack-check")?;
    fs::write(CACHE, cache.to_string())
}

fn main() -> ExitCode {
    if std::env::args_os().nth(1).is_some_and(|a| a == "seed") {
        return match seed() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("stack-check-scan: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if is_fresh() == Some(true) {
        return ExitCode::SUCCESS;
    }
    eprintln!("stack-check-scan: cache miss");
    ExitCode::from(3)
}

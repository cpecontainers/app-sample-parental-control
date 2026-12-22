//! Per-device access rules for one household, kept in step with a
//! policy service.
//!
//! The app asks the service for the household's policy, checks it, and
//! makes the gateway's own access control table say the same: a row for
//! each device that is blocked, with the hours when it is. It then tells
//! the service what it did. It decides nothing itself and blocks nothing
//! itself: the policy is the service's and the blocking is the gateway's.

mod dns;
mod enforce;
mod http;
mod policy;
mod rdkb;

use http::Url;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TIMEOUT: Duration = Duration::from_secs(5);
const ENDPOINT: &str = "os::parental-control";

struct Config {
    api: Url,
    poll: u64,
    keep_on_stop: bool,
    socket: Option<String>,
    resolver: Option<SocketAddr>,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

impl Config {
    fn from_env() -> Result<Config, String> {
        let file = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        let api = env("PARENTAL_API_URL").ok_or("PARENTAL_API_URL is not set")?;
        let poll = match env("PARENTAL_POLL_SECONDS") {
            None => 300,
            Some(v) => v
                .parse()
                .ok()
                .filter(|n| (30..=86_400).contains(n))
                .ok_or("PARENTAL_POLL_SECONDS is 30 to 86400")?,
        };
        Ok(Config {
            api: Url::parse(&api).map_err(|e| format!("PARENTAL_API_URL: {e}"))?,
            poll,
            keep_on_stop: env("PARENTAL_KEEP_RULES_ON_STOP")
                .is_some_and(|v| v == "1" || v == "true"),
            socket: env("PARENTAL_USP_SOCKET"),
            resolver: match env("PARENTAL_RESOLVER") {
                Some(r) => Some(SocketAddr::new(
                    r.parse()
                        .map_err(|_| format!("PARENTAL_RESOLVER: {r} is not an address"))?,
                    53,
                )),
                None => dns::system_resolver(&file("/etc/resolv.conf"))
                    .or_else(|| dns::default_gateway(&file("/proc/net/route"))),
            },
        })
    }
}

/// What one pass did, as the line that is printed and sent.
struct Status {
    policy_version: Option<String>,
    /// `tr181-hosts-accesscontrol`, or `unavailable` when the gateway's
    /// data model could not be reached.
    enforcement: &'static str,
    outcome: enforce::Outcome,
}

impl Status {
    fn json(&self) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let errors: Vec<String> = self
            .outcome
            .errors
            .iter()
            .map(|e| format!("\"{}\"", http::escape(e)))
            .collect();
        format!(
            r#"{{"app":"parental-control","version":"{}","time":{now},"policy_version":{},"enforcement":"{}","rules":{},"added":{},"removed":{},"errors":[{}]}}"#,
            env!("CARGO_PKG_VERSION"),
            self.policy_version
                .as_ref()
                .map(|v| format!("\"{}\"", http::escape(v)))
                .unwrap_or_else(|| "null".into()),
            self.enforcement,
            // With nothing read from the gateway this pass, how many rules
            // are in force there is not known.
            if matches!(
                self.enforcement,
                "tr181-hosts-accesscontrol" | "rdkb-managed-devices"
            ) {
                self.outcome.rules.to_string()
            } else {
                "null".into()
            },
            self.outcome.added,
            self.outcome.removed,
            errors.join(","),
        )
    }
}

/// Makes the gateway's table match `devices`.
fn apply(cfg: &Config, devices: &[policy::Device]) -> (&'static str, enforce::Outcome) {
    match usp::client::Client::connect(cfg.socket.as_deref(), ENDPOINT, TIMEOUT) {
        // RDK-B has no Device.Hosts.AccessControl., and its own parental
        // control instead.
        Ok(mut gateway) => {
            if rdkb::available(&mut gateway) {
                (
                    "rdkb-managed-devices",
                    rdkb::reconcile(&mut gateway, devices),
                )
            } else {
                (
                    "tr181-hosts-accesscontrol",
                    enforce::reconcile(&mut gateway, devices),
                )
            }
        }
        Err(e) => {
            let outcome = enforce::Outcome {
                errors: vec![format!("the gateway's data model cannot be reached: {e}")],
                ..Default::default()
            };
            ("unavailable", outcome)
        }
    }
}

/// One pass: fetch, check, apply. A policy that cannot be fetched or
/// does not check leaves the gateway as it is: the rules in force stay
/// in force until the service says otherwise.
fn pass(cfg: &Config) -> Status {
    let fetched = http::resolve(&cfg.api, cfg.resolver, TIMEOUT)
        .and_then(|to| http::get(&cfg.api.join("policy"), to, TIMEOUT))
        .map_err(|e| format!("fetching the policy: {e}"))
        .and_then(|text| policy::parse(&text).map_err(|e| format!("the policy was refused: {e}")));
    match fetched {
        Ok(p) => {
            let (enforcement, outcome) = apply(cfg, &p.devices);
            Status {
                policy_version: Some(p.version),
                enforcement,
                outcome,
            }
        }
        Err(e) => Status {
            policy_version: None,
            enforcement: "unchanged",
            outcome: enforce::Outcome {
                errors: vec![e],
                ..Default::default()
            },
        },
    }
}

fn report(cfg: &Config, status: &Status) {
    let line = status.json();
    println!("{line}");
    let url = cfg.api.join("status");
    if let Err(e) = http::resolve(&url, cfg.resolver, TIMEOUT)
        .and_then(|to| http::post(&url, to, &line, TIMEOUT))
    {
        eprintln!("parental-control: reporting: {e}");
    }
}

fn main() {
    let once = std::env::args().any(|a| a == "--once");
    let cfg = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("parental-control: {e}");
            std::process::exit(2);
        }
    };
    // The app is the first process in its container, and the kernel
    // delivers a signal to that process only if it has asked for it.
    usp::stop::watch();
    loop {
        report(&cfg, &pass(&cfg));
        if once {
            return;
        }
        for _ in 0..cfg.poll {
            if usp::stop::requested() {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        if usp::stop::requested() {
            break;
        }
    }
    // Stopping is usually an uninstall. Rules left behind would block a
    // device with nothing left on the gateway to lift them.
    if !cfg.keep_on_stop {
        let (enforcement, outcome) = apply(&cfg, &[]);
        report(
            &cfg,
            &Status {
                policy_version: None,
                enforcement,
                outcome,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_line_is_json_whatever_the_error_says() {
        let outcome = enforce::Outcome {
            rules: 2,
            added: 1,
            removed: 0,
            errors: vec!["a \"quoted\"\nerror".into()],
        };
        let line = Status {
            policy_version: Some("7".into()),
            enforcement: "tr181-hosts-accesscontrol",
            outcome,
        }
        .json();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            (
                v["policy_version"].as_str(),
                v["rules"].as_u64(),
                v["errors"][0].as_str()
            ),
            (Some("7"), Some(2), Some("a quotederror"))
        );
        let none = Status {
            policy_version: None,
            enforcement: "unchanged",
            outcome: Default::default(),
        }
        .json();
        let none: serde_json::Value = serde_json::from_str(&none).unwrap();
        assert!(none["policy_version"].is_null() && none["rules"].is_null());
    }
}

//! `safereq_sanitizer`: SafeReq TCP reverse-proxy sanitizer hop CLI.

use std::env;
use std::io::{self, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process;
use std::time::Duration;

use safereq_core::{Mode, Profile};
use safereq_support::profile;
use sanitizer::{
    resolve_addrs, serve, Config, DEFAULT_CLIENT_TIMEOUT_SECS, DEFAULT_REQUEST_TIMEOUT_SECS, DEFAULT_MAX_CONNECTIONS,
    DEFAULT_UPSTREAM_TIMEOUT_SECS,
};

const USAGE: &str = "\
usage:
  safereq_sanitizer --listen ADDR --upstream ADDR [--profile FILE] [--mode strict|compat]
                    [--max-connections N] [--client-timeout SECS] [--upstream-timeout SECS]
                    [--request-timeout SECS]
";

fn print_usage() {
    let _ = io::stderr().write_all(USAGE.as_bytes());
}

fn die_usage(msg: &str) -> ! {
    eprintln!("safereq_sanitizer: {}", msg);
    print_usage();
    process::exit(2);
}

fn die_config(msg: &str) -> ! {
    eprintln!("safereq_sanitizer: {}", msg);
    process::exit(2);
}

fn parse_usize_opt(flag: &str, val: &str) -> usize {
    match val.parse::<usize>() {
        Ok(n) => n,
        Err(_) => die_usage(&format!("invalid value '{}' for {}", val, flag)),
    }
}

fn parse_positive_secs(flag: &str, val: &str) -> Duration {
    match val.parse::<u64>() {
        Ok(secs) if secs > 0 => Duration::from_secs(secs),
        _ => die_usage(&format!(
            "invalid value '{}' for {}: expected positive integer seconds",
            val, flag
        )),
    }
}

fn next_arg<'a>(args: &'a [String], i: &mut usize, flag: &str) -> &'a str {
    *i += 1;
    if *i >= args.len() {
        die_usage(&format!("{} requires an argument", flag));
    }
    args[*i].as_str()
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut listen_addr: Option<String> = None;
    let mut upstream_addr: Option<String> = None;
    let mut profile_path: Option<String> = None;
    let mut mode_override: Option<Mode> = None;
    let mut max_connections: Option<usize> = None;
    let mut client_timeout: Option<Duration> = None;
    let mut upstream_timeout: Option<Duration> = None;
    let mut request_timeout: Option<Duration> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            print_usage();
            process::exit(0);
        } else if arg == "--listen" {
            if listen_addr.is_some() {
                die_usage("duplicate --listen option");
            }
            listen_addr = Some(next_arg(&args, &mut i, "--listen").to_string());
        } else if let Some(val) = arg.strip_prefix("--listen=") {
            if listen_addr.is_some() {
                die_usage("duplicate --listen option");
            }
            listen_addr = Some(val.to_string());
        } else if arg == "--upstream" {
            if upstream_addr.is_some() {
                die_usage("duplicate --upstream option");
            }
            upstream_addr = Some(next_arg(&args, &mut i, "--upstream").to_string());
        } else if let Some(val) = arg.strip_prefix("--upstream=") {
            if upstream_addr.is_some() {
                die_usage("duplicate --upstream option");
            }
            upstream_addr = Some(val.to_string());
        } else if arg == "--profile" {
            if profile_path.is_some() {
                die_usage("duplicate --profile option");
            }
            profile_path = Some(next_arg(&args, &mut i, "--profile").to_string());
        } else if let Some(val) = arg.strip_prefix("--profile=") {
            if profile_path.is_some() {
                die_usage("duplicate --profile option");
            }
            profile_path = Some(val.to_string());
        } else if arg == "--mode" {
            if mode_override.is_some() {
                die_usage("duplicate --mode option");
            }
            let val = next_arg(&args, &mut i, "--mode");
            mode_override = Some(match profile::parse_mode(val) {
                Ok(m) => m,
                Err(e) => die_usage(&e),
            });
        } else if let Some(val) = arg.strip_prefix("--mode=") {
            if mode_override.is_some() {
                die_usage("duplicate --mode option");
            }
            mode_override = Some(match profile::parse_mode(val) {
                Ok(m) => m,
                Err(e) => die_usage(&e),
            });
        } else if arg == "--max-connections" {
            if max_connections.is_some() {
                die_usage("duplicate --max-connections option");
            }
            let val = next_arg(&args, &mut i, "--max-connections");
            max_connections = Some(parse_usize_opt("--max-connections", val));
        } else if let Some(val) = arg.strip_prefix("--max-connections=") {
            if max_connections.is_some() {
                die_usage("duplicate --max-connections option");
            }
            max_connections = Some(parse_usize_opt("--max-connections", val));
        } else if arg == "--client-timeout" {
            if client_timeout.is_some() {
                die_usage("duplicate --client-timeout option");
            }
            let val = next_arg(&args, &mut i, "--client-timeout");
            client_timeout = Some(parse_positive_secs("--client-timeout", val));
        } else if let Some(val) = arg.strip_prefix("--client-timeout=") {
            if client_timeout.is_some() {
                die_usage("duplicate --client-timeout option");
            }
            client_timeout = Some(parse_positive_secs("--client-timeout", val));
        } else if arg == "--request-timeout" {
            if request_timeout.is_some() {
                die_usage("duplicate --request-timeout option");
            }
            let val = next_arg(&args, &mut i, "--request-timeout");
            request_timeout = Some(parse_positive_secs("--request-timeout", val));
        } else if let Some(val) = arg.strip_prefix("--request-timeout=") {
            if request_timeout.is_some() {
                die_usage("duplicate --request-timeout option");
            }
            request_timeout = Some(parse_positive_secs("--request-timeout", val));
        } else if arg == "--upstream-timeout" {
            if upstream_timeout.is_some() {
                die_usage("duplicate --upstream-timeout option");
            }
            let val = next_arg(&args, &mut i, "--upstream-timeout");
            upstream_timeout = Some(parse_positive_secs("--upstream-timeout", val));
        } else if let Some(val) = arg.strip_prefix("--upstream-timeout=") {
            if upstream_timeout.is_some() {
                die_usage("duplicate --upstream-timeout option");
            }
            upstream_timeout = Some(parse_positive_secs("--upstream-timeout", val));
        } else {
            die_usage(&format!("unexpected argument '{}'", arg));
        }
        i += 1;
    }

    let listen_addr = match listen_addr {
        Some(a) => a,
        None => die_usage("missing required --listen ADDR"),
    };
    let upstream_addr = match upstream_addr {
        Some(a) => a,
        None => die_usage("missing required --upstream ADDR"),
    };

    let mut prof = match profile_path {
        Some(path) => match profile::load_file(Path::new(&path)) {
            Ok(p) => p,
            Err(e) => die_config(&e),
        },
        None => Profile::strict(),
    };
    if let Some(m) = mode_override {
        prof = prof.with_mode(m);
    }

    let upstream = match resolve_addrs(&upstream_addr) {
        Ok(addrs) => addrs,
        Err(e) => die_config(&e),
    };

    let listener = match TcpListener::bind(&listen_addr) {
        Ok(l) => l,
        Err(e) => die_config(&format!("failed to bind '{}': {}", listen_addr, e)),
    };

    let config = Config {
        upstream,
        profile: prof,
        max_connections: max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS),
        client_timeout: client_timeout.unwrap_or(Duration::from_secs(DEFAULT_CLIENT_TIMEOUT_SECS)),
        request_timeout: request_timeout.unwrap_or(Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS)),
        upstream_timeout: upstream_timeout
            .unwrap_or(Duration::from_secs(DEFAULT_UPSTREAM_TIMEOUT_SECS)),
    };

    serve(listener, config);
}

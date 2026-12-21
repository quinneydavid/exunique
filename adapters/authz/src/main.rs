//! `safereq_authz`: SafeReq HTTP/1.1 decision service CLI.

use std::env;
use std::io::{self, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process;
use std::time::Duration;

use authz::{serve, Config, DEFAULT_MAX_CONNECTIONS, DEFAULT_TIMEOUT_SECS};
use safereq_core::{Mode, ProfileConfig};
use safereq_support::profile;

const USAGE: &str = "\
usage:
  safereq_authz --listen ADDR [--profile FILE] [--mode strict|compat]
                [--max-connections N] [--timeout SECS]
";

fn print_usage() {
    let _ = io::stderr().write_all(USAGE.as_bytes());
}

fn die_usage(msg: &str) -> ! {
    eprintln!("safereq_authz: {}", msg);
    print_usage();
    process::exit(2);
}

fn die_config(msg: &str) -> ! {
    eprintln!("safereq_authz: {}", msg);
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
    let mut profile_path: Option<String> = None;
    let mut mode_override: Option<Mode> = None;
    let mut max_connections: Option<usize> = None;
    let mut timeout: Option<Duration> = None;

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
        } else if arg == "--timeout" {
            if timeout.is_some() {
                die_usage("duplicate --timeout option");
            }
            let val = next_arg(&args, &mut i, "--timeout");
            timeout = Some(parse_positive_secs("--timeout", val));
        } else if let Some(val) = arg.strip_prefix("--timeout=") {
            if timeout.is_some() {
                die_usage("duplicate --timeout option");
            }
            timeout = Some(parse_positive_secs("--timeout", val));
        } else {
            die_usage(&format!("unexpected argument '{}'", arg));
        }
        i += 1;
    }

    let listen_addr = match listen_addr {
        Some(a) => a,
        None => die_usage("missing required --listen ADDR"),
    };

    let mut user_cfg = match profile_path {
        Some(ref path) => match profile::load_config(Path::new(path)) {
            Ok(cfg) => cfg,
            Err(e) => die_config(&e),
        },
        None => ProfileConfig::defaults(),
    };
    if let Some(m) = mode_override {
        user_cfg.mode = m;
    }

    let config = match Config::from_profile_config(
        user_cfg,
        max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS),
        timeout.unwrap_or(Duration::from_secs(DEFAULT_TIMEOUT_SECS)),
    ) {
        Ok(cfg) => cfg,
        Err(e) => {
            let msg = profile::format_profile_error(e);
            match profile_path {
                Some(ref path) => die_config(&format!("in profile '{}': {}", path, msg)),
                None => die_config(&msg),
            }
        }
    };

    let listener = match TcpListener::bind(&listen_addr) {
        Ok(l) => l,
        Err(e) => die_config(&format!("failed to bind '{}': {}", listen_addr, e)),
    };

    serve(listener, config);
}

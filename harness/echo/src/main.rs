//! `safereq_echo`: SafeReq differential harness echo origin CLI.

use std::env;
use std::io::{self, Write};
use std::net::TcpListener;
use std::process;
use std::time::Duration;

use echo::{serve, Config, DEFAULT_IDLE_TIMEOUT_MS};

const USAGE: &str = "\
usage:
  safereq_echo --listen ADDR --control ADDR [--idle-timeout-ms 2000]
";

fn print_usage() {
    let _ = io::stderr().write_all(USAGE.as_bytes());
}

fn die_usage(msg: &str) -> ! {
    eprintln!("safereq_echo: {}", msg);
    print_usage();
    process::exit(2);
}

fn die_config(msg: &str) -> ! {
    eprintln!("safereq_echo: {}", msg);
    process::exit(2);
}

fn next_arg<'a>(args: &'a [String], i: &mut usize, flag: &str) -> &'a str {
    *i += 1;
    if *i >= args.len() {
        die_usage(&format!("{} requires an argument", flag));
    }
    args[*i].as_str()
}

fn parse_positive_ms(flag: &str, val: &str) -> Duration {
    match val.parse::<u64>() {
        Ok(ms) if ms > 0 => Duration::from_millis(ms),
        _ => die_usage(&format!(
            "invalid value '{}' for {}: expected positive integer milliseconds",
            val, flag
        )),
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut listen_addr: Option<String> = None;
    let mut control_addr: Option<String> = None;
    let mut idle_timeout: Option<Duration> = None;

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
        } else if arg == "--control" {
            if control_addr.is_some() {
                die_usage("duplicate --control option");
            }
            control_addr = Some(next_arg(&args, &mut i, "--control").to_string());
        } else if let Some(val) = arg.strip_prefix("--control=") {
            if control_addr.is_some() {
                die_usage("duplicate --control option");
            }
            control_addr = Some(val.to_string());
        } else if arg == "--idle-timeout-ms" {
            if idle_timeout.is_some() {
                die_usage("duplicate --idle-timeout-ms option");
            }
            let val = next_arg(&args, &mut i, "--idle-timeout-ms");
            idle_timeout = Some(parse_positive_ms("--idle-timeout-ms", val));
        } else if let Some(val) = arg.strip_prefix("--idle-timeout-ms=") {
            if idle_timeout.is_some() {
                die_usage("duplicate --idle-timeout-ms option");
            }
            idle_timeout = Some(parse_positive_ms("--idle-timeout-ms", val));
        } else {
            die_usage(&format!("unexpected argument '{}'", arg));
        }
        i += 1;
    }

    let listen_addr = match listen_addr {
        Some(a) => a,
        None => die_usage("missing required --listen ADDR"),
    };
    let control_addr = match control_addr {
        Some(a) => a,
        None => die_usage("missing required --control ADDR"),
    };

    let data_listener = match TcpListener::bind(&listen_addr) {
        Ok(l) => l,
        Err(e) => die_config(&format!("failed to bind --listen '{}': {}", listen_addr, e)),
    };
    let control_listener = match TcpListener::bind(&control_addr) {
        Ok(l) => l,
        Err(e) => die_config(&format!("failed to bind --control '{}': {}", control_addr, e)),
    };

    let config = Config {
        idle_timeout: idle_timeout.unwrap_or(Duration::from_millis(DEFAULT_IDLE_TIMEOUT_MS)),
    };

    serve(data_listener, control_listener, config);
}

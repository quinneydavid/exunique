//! `safereq_harness`: SafeReq differential harness CLI (SPEC.md §C3).

use std::env;
use std::io::{self, Write};
use std::path::Path;
use std::process;
use std::time::Duration;

use driver::{
    expand_with_mutations, load_corpus_cases, load_targets_file, resolve_addrs, run_all,
    write_candidates, write_reports, RunConfig, RunError, DEFAULT_ECHO_INITIAL_WAIT_MS,
    DEFAULT_ECHO_MAX_WAIT_MS, DEFAULT_ECHO_POLL_INTERVAL_MS, DEFAULT_READ_TIMEOUT_MS,
    DEFAULT_SEED,
};
use safereq_core::{Mode, Profile};
use safereq_support::profile;

const USAGE: &str = "\
usage:
  safereq_harness --targets FILE --echo-control ADDR --corpus DIR
                  [--mode strict|compat] [--profile FILE] [--only TARGET]
                  [--mutations N] [--seed S] [--save-candidates DIR] --out DIR
";

fn print_usage() {
    let _ = io::stderr().write_all(USAGE.as_bytes());
}

fn die_usage(msg: &str) -> ! {
    eprintln!("safereq_harness: {}", msg);
    print_usage();
    process::exit(2);
}

fn die_config(msg: &str) -> ! {
    eprintln!("safereq_harness: {}", msg);
    process::exit(2);
}

fn die_unreachable(msg: &str) -> ! {
    eprintln!("safereq_harness: {}", msg);
    process::exit(3);
}

fn next_arg<'a>(args: &'a [String], i: &mut usize, flag: &str) -> &'a str {
    *i += 1;
    if *i >= args.len() {
        die_usage(&format!("{} requires an argument", flag));
    }
    args[*i].as_str()
}

fn parse_usize_arg(flag: &str, val: &str) -> usize {
    val.parse::<usize>()
        .unwrap_or_else(|_| die_usage(&format!("invalid {} value '{}'", flag, val)))
}

fn parse_u64_arg(flag: &str, val: &str) -> u64 {
    val.parse::<u64>()
        .unwrap_or_else(|_| die_usage(&format!("invalid {} value '{}'", flag, val)))
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut targets_path: Option<String> = None;
    let mut echo_control: Option<String> = None;
    let mut corpus_dir: Option<String> = None;
    let mut profile_path: Option<String> = None;
    let mut mode_override: Option<Mode> = None;
    let mut only_target: Option<String> = None;
    let mut out_dir: Option<String> = None;
    let mut mutations_count: Option<usize> = None;
    let mut seed_opt: Option<u64> = None;
    let mut save_candidates_dir: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            print_usage();
            process::exit(0);
        } else if arg == "--targets" {
            if targets_path.is_some() {
                die_usage("duplicate --targets option");
            }
            targets_path = Some(next_arg(&args, &mut i, "--targets").to_string());
        } else if let Some(val) = arg.strip_prefix("--targets=") {
            if targets_path.is_some() {
                die_usage("duplicate --targets option");
            }
            targets_path = Some(val.to_string());
        } else if arg == "--echo-control" {
            if echo_control.is_some() {
                die_usage("duplicate --echo-control option");
            }
            echo_control = Some(next_arg(&args, &mut i, "--echo-control").to_string());
        } else if let Some(val) = arg.strip_prefix("--echo-control=") {
            if echo_control.is_some() {
                die_usage("duplicate --echo-control option");
            }
            echo_control = Some(val.to_string());
        } else if arg == "--corpus" {
            if corpus_dir.is_some() {
                die_usage("duplicate --corpus option");
            }
            corpus_dir = Some(next_arg(&args, &mut i, "--corpus").to_string());
        } else if let Some(val) = arg.strip_prefix("--corpus=") {
            if corpus_dir.is_some() {
                die_usage("duplicate --corpus option");
            }
            corpus_dir = Some(val.to_string());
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
        } else if arg == "--only" {
            if only_target.is_some() {
                die_usage("duplicate --only option");
            }
            only_target = Some(next_arg(&args, &mut i, "--only").to_string());
        } else if let Some(val) = arg.strip_prefix("--only=") {
            if only_target.is_some() {
                die_usage("duplicate --only option");
            }
            only_target = Some(val.to_string());
        } else if arg == "--out" {
            if out_dir.is_some() {
                die_usage("duplicate --out option");
            }
            out_dir = Some(next_arg(&args, &mut i, "--out").to_string());
        } else if let Some(val) = arg.strip_prefix("--out=") {
            if out_dir.is_some() {
                die_usage("duplicate --out option");
            }
            out_dir = Some(val.to_string());
        } else if arg == "--mutations" {
            if mutations_count.is_some() {
                die_usage("duplicate --mutations option");
            }
            let val = next_arg(&args, &mut i, "--mutations");
            mutations_count = Some(parse_usize_arg("--mutations", val));
        } else if let Some(val) = arg.strip_prefix("--mutations=") {
            if mutations_count.is_some() {
                die_usage("duplicate --mutations option");
            }
            mutations_count = Some(parse_usize_arg("--mutations", val));
        } else if arg == "--seed" {
            if seed_opt.is_some() {
                die_usage("duplicate --seed option");
            }
            let val = next_arg(&args, &mut i, "--seed");
            seed_opt = Some(parse_u64_arg("--seed", val));
        } else if let Some(val) = arg.strip_prefix("--seed=") {
            if seed_opt.is_some() {
                die_usage("duplicate --seed option");
            }
            seed_opt = Some(parse_u64_arg("--seed", val));
        } else if arg == "--save-candidates" {
            if save_candidates_dir.is_some() {
                die_usage("duplicate --save-candidates option");
            }
            save_candidates_dir =
                Some(next_arg(&args, &mut i, "--save-candidates").to_string());
        } else if let Some(val) = arg.strip_prefix("--save-candidates=") {
            if save_candidates_dir.is_some() {
                die_usage("duplicate --save-candidates option");
            }
            save_candidates_dir = Some(val.to_string());
        } else {
            die_usage(&format!("unexpected argument '{}'", arg));
        }
        i += 1;
    }

    let targets_path = match targets_path {
        Some(p) => p,
        None => die_usage("missing required --targets FILE"),
    };
    let echo_control = match echo_control {
        Some(a) => a,
        None => die_usage("missing required --echo-control ADDR"),
    };
    let corpus_dir = match corpus_dir {
        Some(d) => d,
        None => die_usage("missing required --corpus DIR"),
    };
    let out_dir = match out_dir {
        Some(d) => d,
        None => die_usage("missing required --out DIR"),
    };

    let mut targets = match load_targets_file(Path::new(&targets_path)) {
        Ok(t) => t,
        Err(e) => die_config(&e),
    };
    if let Some(only) = &only_target {
        targets.retain(|t| t.name == *only);
        if targets.is_empty() {
            die_config(&format!(
                "--only '{}' matched no target in '{}'",
                only, targets_path
            ));
        }
    }

    let echo_addrs = match resolve_addrs(&echo_control) {
        Ok(a) => a,
        Err(e) => die_config(&e),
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

    let corpus_cases = match load_corpus_cases(Path::new(&corpus_dir)) {
        Ok(c) => c,
        Err(e) => die_config(&e),
    };

    let mutations = mutations_count.unwrap_or(0);
    let seed = seed_opt.unwrap_or(DEFAULT_SEED);
    let cases = expand_with_mutations(&corpus_cases, mutations, seed);

    let config = RunConfig {
        targets,
        echo_control: echo_addrs,
        profile: prof,
        read_timeout: Duration::from_millis(DEFAULT_READ_TIMEOUT_MS),
        echo_initial_wait: Duration::from_millis(DEFAULT_ECHO_INITIAL_WAIT_MS),
        echo_poll_interval: Duration::from_millis(DEFAULT_ECHO_POLL_INTERVAL_MS),
        echo_max_wait: Duration::from_millis(DEFAULT_ECHO_MAX_WAIT_MS),
    };

    let reports = match run_all(&config, &cases) {
        Ok(r) => r,
        Err(RunError::Config(e)) => die_config(&e),
        Err(RunError::Unreachable(e)) => die_unreachable(&e),
    };

    if let Err(e) = write_reports(Path::new(&out_dir), &reports) {
        die_config(&e);
    }

    if let Some(cand_dir) = &save_candidates_dir {
        if let Err(e) = write_candidates(Path::new(cand_dir), &config.profile, &cases, &reports) {
            die_config(&e);
        }
    }
}

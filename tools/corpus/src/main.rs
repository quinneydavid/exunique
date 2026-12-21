//! `corpus`: runs the SafeReq conformance corpus and reports pass/fail.

use std::env;
use std::io::{self, Write};
use std::path::Path;
use std::process;

use safereq_core::Profile;
use safereq_support::profile;

const USAGE: &str = "usage: corpus [--profile FILE] DIR\n";

fn print_usage() {
    let _ = io::stderr().write_all(USAGE.as_bytes());
}

fn die_usage(msg: &str) -> ! {
    eprintln!("corpus: {}", msg);
    print_usage();
    process::exit(2);
}

fn die_error(msg: &str) -> ! {
    eprintln!("corpus: {}", msg);
    process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut profile_path: Option<String> = None;
    let mut dir: Option<String> = None;
    let mut i = 0;
    let mut end_opts = false;

    while i < args.len() {
        let arg = &args[i];
        if !end_opts {
            if arg == "-h" || arg == "--help" {
                print_usage();
                process::exit(0);
            }
            if arg == "--" {
                end_opts = true;
                i += 1;
                continue;
            }
            if arg == "--profile" {
                i += 1;
                if i >= args.len() {
                    die_usage("--profile requires a FILE argument");
                }
                if profile_path.is_some() {
                    die_usage("duplicate --profile option");
                }
                profile_path = Some(args[i].clone());
                i += 1;
                continue;
            }
            if let Some(val) = arg.strip_prefix("--profile=") {
                if profile_path.is_some() {
                    die_usage("duplicate --profile option");
                }
                profile_path = Some(val.to_string());
                i += 1;
                continue;
            }
            if arg.starts_with('-') {
                die_usage(&format!("unknown option '{}'", arg));
            }
        }
        if dir.is_some() {
            die_usage("unexpected extra argument");
        }
        dir = Some(arg.clone());
        i += 1;
    }

    let dir = match dir {
        Some(d) => d,
        None => die_usage("missing corpus DIR argument"),
    };

    let base_profile = match profile_path {
        Some(path) => match profile::load_file(Path::new(&path)) {
            Ok(p) => p,
            Err(e) => die_error(&e),
        },
        None => Profile::strict(),
    };

    let report = match corpus_runner::run(Path::new(&dir), &base_profile) {
        Ok(r) => r,
        Err(e) => die_error(&e),
    };

    report.print();
    if report.failed() == 0 {
        process::exit(0);
    } else {
        process::exit(1);
    }
}

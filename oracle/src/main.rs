//! `safereq`: the SafeReq oracle CLI (SPEC.md §C1).

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process;

use safereq_core::{check, Mode, Profile, Verdict, PROFILE_VERSION};
use safereq_support::base64;
use safereq_support::json::JsonWriter;
use safereq_support::profile;

const USAGE: &str = "\
usage:
  safereq check [--profile FILE] [--mode strict|compat] [FILE|-]
  safereq corpus [--profile FILE] DIR
  safereq version
";

fn print_usage() {
    let _ = io::stderr().write_all(USAGE.as_bytes());
}

fn die_usage(msg: &str) -> ! {
    eprintln!("safereq: {}", msg);
    print_usage();
    process::exit(2);
}

fn die_config(msg: &str) -> ! {
    eprintln!("safereq: {}", msg);
    process::exit(2);
}

fn die_internal(msg: &str) -> ! {
    eprintln!("safereq: internal error: {}", msg);
    process::exit(3);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        die_usage("missing subcommand");
    }
    match args[0].as_str() {
        "-h" | "--help" => {
            print_usage();
            process::exit(0);
        }
        "check" => cmd_check(&args[1..]),
        "corpus" => cmd_corpus(&args[1..]),
        "version" => cmd_version(&args[1..]),
        other => die_usage(&format!("unknown subcommand '{}'", other)),
    }
}

fn cmd_version(args: &[String]) {
    if args.len() == 1 && (args[0] == "-h" || args[0] == "--help") {
        print_usage();
        process::exit(0);
    }
    if !args.is_empty() {
        die_usage("version takes no arguments");
    }
    let line = format!("safereq 0.1.0 (profile {})\n", PROFILE_VERSION);
    let mut out = io::stdout();
    if let Err(e) = out.write_all(line.as_bytes()) {
        die_internal(&format!("failed to write stdout: {}", e));
    }
    process::exit(0);
}

fn cmd_check(args: &[String]) {
    let mut profile_path: Option<String> = None;
    let mut mode_override: Option<Mode> = None;
    let mut input_arg: Option<String> = None;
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
            if arg == "--mode" {
                i += 1;
                if i >= args.len() {
                    die_usage("--mode requires strict or compat");
                }
                if mode_override.is_some() {
                    die_usage("duplicate --mode option");
                }
                mode_override = Some(match profile::parse_mode(&args[i]) {
                    Ok(m) => m,
                    Err(e) => die_usage(&e),
                });
                i += 1;
                continue;
            }
            if let Some(val) = arg.strip_prefix("--mode=") {
                if mode_override.is_some() {
                    die_usage("duplicate --mode option");
                }
                mode_override = Some(match profile::parse_mode(val) {
                    Ok(m) => m,
                    Err(e) => die_usage(&e),
                });
                i += 1;
                continue;
            }
            if arg != "-" && arg.starts_with('-') {
                die_usage(&format!("unknown option '{}'", arg));
            }
        }
        if input_arg.is_some() {
            die_usage("unexpected extra argument");
        }
        input_arg = Some(arg.clone());
        i += 1;
    }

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

    let input: Vec<u8> = match input_arg.as_deref() {
        None | Some("-") => {
            let mut buf = Vec::new();
            if let Err(e) = io::stdin().read_to_end(&mut buf) {
                die_config(&format!("failed to read stdin: {}", e));
            }
            buf
        }
        Some(path) => match fs::read(path) {
            Ok(buf) => buf,
            Err(e) => die_config(&format!("failed to read '{}': {}", path, e)),
        },
    };

    let verdict = check(&input, &prof);
    let mut w = JsonWriter::new();
    let exit_code = match verdict {
        Verdict::Accept { canonical, view } => {
            let b64 = base64::encode(&canonical);
            w.begin_object();
            w.key("safereq");
            w.str(PROFILE_VERSION);
            w.key("mode");
            w.str(prof.mode().name());
            w.key("verdict");
            w.str("accept");
            w.key("canonical_b64");
            w.str(&b64);
            w.key("view");
            w.begin_object();
            w.key("method");
            w.bytes(&view.method);
            w.key("host");
            w.bytes(&view.host);
            w.key("path");
            w.begin_array();
            for seg in &view.path {
                w.bytes(seg);
            }
            w.end_array();
            w.key("query");
            w.begin_array();
            for (name, val) in &view.query {
                w.begin_array();
                w.bytes(name);
                match val {
                    Some(v) => w.bytes(v),
                    None => w.null(),
                }
                w.end_array();
            }
            w.end_array();
            w.key("fields");
            w.begin_array();
            for (name, val) in &view.fields {
                w.begin_array();
                w.bytes(name);
                w.bytes(val);
                w.end_array();
            }
            w.end_array();
            w.key("body_len");
            w.u64(view.body.len() as u64);
            w.end_object();
            w.end_object();
            0
        }
        Verdict::Reject { reason, status, offset } => {
            w.begin_object();
            w.key("safereq");
            w.str(PROFILE_VERSION);
            w.key("mode");
            w.str(prof.mode().name());
            w.key("verdict");
            w.str("reject");
            w.key("reason");
            w.str(reason.code());
            w.key("status");
            w.u64(status as u64);
            w.key("offset");
            w.u64(offset as u64);
            w.end_object();
            1
        }
    };

    let mut line = w.finish();
    line.push('\n');
    let mut out = io::stdout();
    if let Err(e) = out.write_all(line.as_bytes()) {
        die_internal(&format!("failed to write stdout: {}", e));
    }
    if let Err(e) = out.flush() {
        die_internal(&format!("failed to flush stdout: {}", e));
    }
    process::exit(exit_code);
}

fn cmd_corpus(args: &[String]) {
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
            Err(e) => die_config(&e),
        },
        None => Profile::strict(),
    };

    let report = match corpus_runner::run(Path::new(&dir), &base_profile) {
        Ok(r) => r,
        Err(e) => die_config(&e),
    };

    report.print();
    if report.failed() == 0 {
        process::exit(0);
    } else {
        process::exit(1);
    }
}

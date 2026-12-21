//! `mkreq`: turns escaped HTTP request strings into exact bytes and generates corpus `.bin` files.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process;

use safereq_support::{case, escape};

const USAGE: &str = "\
usage:
  mkreq [-o FILE] ESCAPED
  mkreq --case DIR
  mkreq --corpus DIR
";

fn print_usage() {
    let _ = io::stderr().write_all(USAGE.as_bytes());
}

fn die_usage(msg: &str) -> ! {
    eprintln!("mkreq: {}", msg);
    print_usage();
    process::exit(2);
}

fn die_error(msg: &str) -> ! {
    eprintln!("mkreq: {}", msg);
    process::exit(2);
}

struct Generated {
    id: String,
    req_len: Option<usize>,
    canon_len: Option<usize>,
}

fn generate_case(dir: &Path, require_source: bool) -> Result<Generated, String> {
    let case_path = dir.join("case.toml");
    let c = case::load_file(&case_path)
        .map_err(|e| format!("{}: {}", case_path.display(), e))?;

    let req_len = match &c.source {
        Some(src) => {
            let bytes = escape::unescape(src)
                .map_err(|e| format!("{}: bad 'source': {}", case_path.display(), e))?;
            let out_path = dir.join("request.bin");
            fs::write(&out_path, &bytes)
                .map_err(|e| format!("failed to write '{}': {}", out_path.display(), e))?;
            Some(bytes.len())
        }
        None => {
            if require_source {
                return Err(format!("{}: missing 'source' key", case_path.display()));
            }
            None
        }
    };

    let canon_len = match &c.canonical_source {
        Some(src) => {
            let bytes = escape::unescape(src)
                .map_err(|e| format!("{}: bad 'canonical_source': {}", case_path.display(), e))?;
            let out_path = dir.join("canonical.bin");
            fs::write(&out_path, &bytes)
                .map_err(|e| format!("failed to write '{}': {}", out_path.display(), e))?;
            Some(bytes.len())
        }
        None => None,
    };

    Ok(Generated { id: c.id, req_len, canon_len })
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        die_usage("missing arguments");
    }
    if args.len() == 1 && (args[0] == "-h" || args[0] == "--help") {
        print_usage();
        process::exit(0);
    }

    match args[0].as_str() {
        "--case" => {
            if args.len() != 2 {
                die_usage("--case expects exactly one DIR argument");
            }
            if let Err(e) = generate_case(Path::new(&args[1]), true) {
                die_error(&e);
            }
        }
        "--corpus" => {
            if args.len() != 2 {
                die_usage("--corpus expects exactly one DIR argument");
            }
            let dirs = match case::find_case_dirs(Path::new(&args[1])) {
                Ok(d) => d,
                Err(e) => die_error(&e),
            };
            for dir in dirs {
                match generate_case(&dir, false) {
                    Ok(gen_info) => match (gen_info.req_len, gen_info.canon_len) {
                        (Some(r), Some(c)) => {
                            println!("{}: request.bin ({} bytes), canonical.bin ({} bytes)", gen_info.id, r, c);
                        }
                        (Some(r), None) => {
                            println!("{}: request.bin ({} bytes)", gen_info.id, r);
                        }
                        (None, Some(c)) => {
                            println!("{}: canonical.bin ({} bytes)", gen_info.id, c);
                        }
                        (None, None) => {
                            println!("{}: skipped (no source)", gen_info.id);
                        }
                    },
                    Err(e) => die_error(&e),
                }
            }
        }
        "-o" => {
            if args.len() < 3 {
                die_usage("-o requires FILE and ESCAPED arguments");
            }
            let file = &args[1];
            let escaped = if args.len() == 3 {
                &args[2]
            } else if args.len() == 4 && args[2] == "--" {
                &args[3]
            } else {
                die_usage("unexpected extra arguments");
            };
            let bytes = match escape::unescape(escaped) {
                Ok(b) => b,
                Err(e) => die_error(&e),
            };
            if let Err(e) = fs::write(file, &bytes) {
                die_error(&format!("failed to write '{}': {}", file, e));
            }
        }
        "--" => {
            if args.len() != 2 {
                die_usage("expected exactly one ESCAPED argument after '--'");
            }
            write_escaped_stdout(&args[1]);
        }
        other if other.starts_with('-') => {
            die_usage(&format!("unknown option '{}'", other));
        }
        _ => {
            if args.len() != 1 {
                die_usage("unexpected extra arguments");
            }
            write_escaped_stdout(&args[0]);
        }
    }
}

fn write_escaped_stdout(escaped: &str) {
    let bytes = match escape::unescape(escaped) {
        Ok(b) => b,
        Err(e) => die_error(&e),
    };
    let mut out = io::stdout();
    if let Err(e) = out.write_all(&bytes) {
        die_error(&format!("failed to write stdout: {}", e));
    }
    if let Err(e) = out.flush() {
        die_error(&format!("failed to flush stdout: {}", e));
    }
}

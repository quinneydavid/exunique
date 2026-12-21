//! End-to-end loopback test: echo lib + sanitizer lib in-process over the real `//corpus`
//! plus 8 fuzzer-generated mutations per corpus case.

use std::env;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use driver::classify::Class;
use driver::report::OracleSummary;
use driver::{expand_with_mutations, load_corpus_cases, run_all, RunConfig, Target, DEFAULT_SEED};
use echo::{serve_control_until, serve_data_until, CaptureLog};
use safereq_core::Profile;
use sanitizer::{serve_until as serve_sanitizer_until, Config as SanitizerConfig};

const MUTATIONS_PER_CASE: usize = 8;

fn run_mode(corpus_dir: &Path, profile: Profile, label: &str) -> Result<usize, String> {
    let corpus_cases = load_corpus_cases(corpus_dir)?;
    if corpus_cases.is_empty() {
        return Err("no corpus cases loaded".to_string());
    }
    let cases = expand_with_mutations(&corpus_cases, MUTATIONS_PER_CASE, DEFAULT_SEED);
    let corpus_count = corpus_cases.len();
    let mutation_count = cases.len() - corpus_count;
    if mutation_count == 0 {
        return Err("expected generated mutations".to_string());
    }

    let data_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind echo data failed: {}", e))?;
    let ctrl_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind echo control failed: {}", e))?;
    let san_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind sanitizer failed: {}", e))?;

    let data_addr = data_listener.local_addr().unwrap();
    let ctrl_addr = ctrl_listener.local_addr().unwrap();
    let san_addr = san_listener.local_addr().unwrap();

    let log = Arc::new(CaptureLog::new());
    let stop = Arc::new(AtomicBool::new(false));

    let d_log = Arc::clone(&log);
    let d_stop = Arc::clone(&stop);
    let h_data = thread::spawn(move || {
        serve_data_until(data_listener, d_log, Duration::from_millis(500), d_stop);
    });

    let c_log = Arc::clone(&log);
    let c_stop = Arc::clone(&stop);
    let h_ctrl = thread::spawn(move || {
        serve_control_until(ctrl_listener, c_log, c_stop);
    });

    let s_stop = Arc::clone(&stop);
    let san_cfg = SanitizerConfig {
        upstream: vec![data_addr],
        profile: profile.clone(),
        max_connections: 64,
        client_timeout: Duration::from_secs(2),
        upstream_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(30),
    };
    let h_san = thread::spawn(move || {
        serve_sanitizer_until(san_listener, san_cfg, s_stop);
    });

    let run_cfg = RunConfig {
        targets: vec![Target {
            name: "sanitizer".to_string(),
            addr: san_addr.to_string(),
        }],
        echo_control: vec![ctrl_addr],
        profile,
        read_timeout: Duration::from_millis(1500),
        echo_initial_wait: Duration::from_millis(1),
        echo_poll_interval: Duration::from_millis(1),
        echo_max_wait: Duration::from_millis(50),
    };

    let reports_res = run_all(&run_cfg, &cases);

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(san_addr);
    let _ = TcpStream::connect(data_addr);
    let _ = TcpStream::connect(ctrl_addr);
    let _ = h_san.join();
    let _ = h_data.join();
    let _ = h_ctrl.join();

    let reports = reports_res.map_err(|e| format!("run_all failed ({}): {:?}", label, e))?;
    if reports.len() != 1 {
        return Err(format!("expected 1 target report, got {}", reports.len()));
    }
    let results = &reports[0].results;
    if results.len() != cases.len() {
        return Err(format!(
            "result count mismatch: got {}, expected {}",
            results.len(),
            cases.len()
        ));
    }

    let mut accepts = 0usize;
    let mut rejects = 0usize;
    let mut mut_accepts = 0usize;
    let mut mut_rejects = 0usize;
    for r in results {
        match r.class {
            Class::OverAccept | Class::Split | Class::Partial | Class::Divergent => {
                return Err(format!(
                    "[{}] {} unexpected class {} (differs: {:?}, status: {}, captures: {})",
                    label,
                    r.id,
                    r.class.as_str(),
                    r.differs,
                    r.target_status,
                    r.captures
                ));
            }
            Class::OverReject => {
                return Err(format!(
                    "[{}] {} unexpected over-reject (status: {})",
                    label, r.id, r.target_status
                ));
            }
            Class::AgreeAccept => {
                if !r.byte_identical {
                    return Err(format!(
                        "[{}] {} agree-accept was not byte_identical",
                        label, r.id
                    ));
                }
                if r.op.is_some() {
                    mut_accepts += 1;
                } else {
                    accepts += 1;
                }
            }
            Class::AgreeReject => {
                if r.op.is_some() {
                    mut_rejects += 1;
                } else {
                    rejects += 1;
                }
            }
        }
        if matches!(r.oracle, OracleSummary::Accept) {
            if r.class != Class::AgreeAccept || !r.byte_identical {
                return Err(format!(
                    "[{}] {} oracle-accepted case must be agree-accept + byte_identical",
                    label, r.id
                ));
            }
        }
    }

    if accepts == 0 || rejects == 0 {
        return Err(format!(
            "[{}] expected both corpus accepts and rejects, got accepts={} rejects={}",
            label, accepts, rejects
        ));
    }
    if mut_accepts + mut_rejects != mutation_count {
        return Err(format!(
            "[{}] mutation count mismatch: {} + {} != {}",
            label, mut_accepts, mut_rejects, mutation_count
        ));
    }

    println!(
        "PASS sanitizer e2e [{}]: {} cases ({} agree-accept byte_identical, {} agree-reject) + {} mutations ({} agree-accept byte_identical, {} agree-reject)",
        label,
        corpus_count,
        accepts,
        rejects,
        mutation_count,
        mut_accepts,
        mut_rejects
    );
    Ok(results.len())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() != 1 {
        eprintln!("usage: sanitizer_e2e CORPUS_DIR");
        process::exit(2);
    }
    let corpus_dir = Path::new(&args[0]);
    if let Err(e) = run_mode(corpus_dir, Profile::strict(), "strict") {
        eprintln!("FAIL: {}", e);
        process::exit(1);
    }
    if let Err(e) = run_mode(corpus_dir, Profile::compat(), "compat") {
        eprintln!("FAIL: {}", e);
        process::exit(1);
    }
}

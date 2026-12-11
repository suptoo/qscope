mod aps;
mod ifs;
mod json;
mod scaffold;
mod secpol;
mod server;
mod trace;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

const VERSION: &str = "0.2.0";

fn print_help() {
    println!(
        r#"QScope v{ver} — Real-Time QNX 8.0 Host Developer Tool
Analyze QNX 8.0 IFS buildfiles, audit secpol least-privilege policies,
profile tracelogger (.kev / traceprinter .log) kernel traces, simulate QNX 8.0
Adaptive Partitioning (APS), and scaffold hardened QNX SDP 8.0 projects.

USAGE:
  qscope ifs analyze <file.build> [--json | --format sarif] [--fail-on-error]
  qscope secpol audit <file.secpol> [--json | --format sarif] [--emit-hardened] [--fail-on-error]
  qscope trace analyze <file.log|file.kev> [--json]
  qscope aps simulate [--overload] [--json]
  qscope scaffold <resmgr|ipc-pair|realtime-sensor> --name <app> [--out <dir>] [--json]
  qscope serve [--port <8787>] [--static <dir>]
  qscope --version | --help

EXAMPLES:
  qscope ifs analyze examples/samples/legacy-qnx71.build --format sarif
  qscope secpol audit examples/samples/permissive.secpol --emit-hardened
  qscope trace analyze examples/samples/priority-inversion.trace.log
  qscope aps simulate --overload
  qscope scaffold resmgr --name lidar_drv --out ./my-lidar-resmgr
"#,
        ver = VERSION
    );
}

fn read_input(path: &str) -> String {
    match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error reading '{}': {}", path, e);
            process::exit(1);
        }
    }
}

fn has_sarif_flag(args: &[String]) -> bool {
    for w in args.windows(2) {
        if w[0] == "--format" && w[1].eq_ignore_ascii_case("sarif") {
            return true;
        }
    }
    args.iter().any(|a| a == "--sarif")
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_help();
        return;
    }
    if args[0] == "-V" || args[0] == "--version" {
        println!("qscope {}", VERSION);
        return;
    }

    let want_json = args.iter().any(|a| a == "--json");
    let want_sarif = has_sarif_flag(&args);
    let fail_on_error = args.iter().any(|a| a == "--fail-on-error");

    match args[0].as_str() {
        "ifs" => {
            if args.len() < 3 || args[1] != "analyze" {
                eprintln!("Usage: qscope ifs analyze <file.build> [--json | --format sarif] [--fail-on-error]");
                process::exit(2);
            }
            let content = read_input(&args[2]);
            let analysis = ifs::analyze_ifs(&content);
            if want_sarif {
                println!("{}", analysis.to_sarif(&args[2]));
            } else if want_json {
                println!("{}", analysis.to_json());
            } else {
                print!("{}", analysis.format_human());
            }
            if fail_on_error && analysis.has_errors() {
                process::exit(1);
            }
        }
        "secpol" => {
            if args.len() < 3 || args[1] != "audit" {
                eprintln!("Usage: qscope secpol audit <file.secpol> [--json | --format sarif] [--emit-hardened] [--fail-on-error]");
                process::exit(2);
            }
            let content = read_input(&args[2]);
            let audit = secpol::audit_secpol(&content);
            if want_sarif {
                println!("{}", audit.to_sarif(&args[2]));
            } else if want_json {
                println!("{}", audit.to_json());
            } else {
                print!("{}", audit.format_human());
                if args.iter().any(|a| a == "--emit-hardened") {
                    println!("\n--- Recommended Hardened QNX 8.0 Policy ---\n{}", audit.hardened_suggestion);
                }
            }
            if fail_on_error && audit.has_errors() {
                process::exit(1);
            }
        }
        "trace" => {
            if args.len() < 3 || args[1] != "analyze" {
                eprintln!("Usage: qscope trace analyze <file.log|file.kev> [--json]");
                process::exit(2);
            }
            let raw_bytes = match fs::read(&args[2]) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("Error reading '{}': {}", args[2], e);
                    process::exit(1);
                }
            };
            let normalized = trace::decode_kev_bytes(&raw_bytes)
                .unwrap_or_else(|| String::from_utf8_lossy(&raw_bytes).into_owned());
            let analysis = trace::analyze_trace(&normalized);
            if want_json {
                println!("{}", analysis.to_json());
            } else {
                print!("{}", analysis.format_human());
            }
        }
        "aps" => {
            if args.len() < 2 || args[1] != "simulate" {
                eprintln!("Usage: qscope aps simulate [--overload] [--json]");
                process::exit(2);
            }
            let overload = args.iter().any(|a| a == "--overload");
            let sim = aps::simulate_aps(&aps::default_adas_scenario(overload));
            if want_json {
                println!("{}", sim.to_json());
            } else {
                print!("{}", sim.format_human());
            }
        }
        "scaffold" => {
            if args.len() < 2 {
                eprintln!("Usage: qscope scaffold <resmgr|ipc-pair|realtime-sensor> --name <app> [--out <dir>] [--json]");
                process::exit(2);
            }
            let tpl = &args[1];
            let mut name = "qnx_app".to_string();
            let mut out_dir: Option<String> = None;

            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" if i + 1 < args.len() => {
                        name = args[i + 1].clone();
                        i += 2;
                    }
                    "--out" if i + 1 < args.len() => {
                        out_dir = Some(args[i + 1].clone());
                        i += 2;
                    }
                    _ => i += 1,
                }
            }

            if want_json {
                match scaffold::generate_template(tpl, &name) {
                    Ok(files) => println!("{}", scaffold::files_to_json(&files)),
                    Err(e) => {
                        eprintln!("Error: {}", e);
                        process::exit(1);
                    }
                }
            } else {
                let target_dir = out_dir.unwrap_or_else(|| format!("./{}", name));
                match scaffold::write_template_to_disk(tpl, &name, Path::new(&target_dir)) {
                    Ok(created) => {
                        println!("Scaffolded QNX 8.0 '{}' project '{}' in {}:", tpl, name, target_dir);
                        for p in created {
                            println!("  + {}", p);
                        }
                    }
                    Err(e) => {
                        eprintln!("Error: {}", e);
                        process::exit(1);
                    }
                }
            }
        }
        "serve" => {
            let mut port: u16 = 8787;
            let mut static_dir: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--port" if i + 1 < args.len() => {
                        port = args[i + 1].parse().unwrap_or(8787);
                        i += 2;
                    }
                    "--static" if i + 1 < args.len() => {
                        static_dir = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            if let Err(e) = server::run_server(port, static_dir) {
                eprintln!("Server error: {}", e);
                process::exit(1);
            }
        }
        other => {
            eprintln!("Unknown command '{}'. Run 'qscope --help' for usage.", other);
            process::exit(2);
        }
    }
}

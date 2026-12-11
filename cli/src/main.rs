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

const VERSION: &str = "0.1.0";

fn print_help() {
    println!(
        r#"QScope v{ver} — Real-Time QNX 8.0 Host Developer Tool
Analyze QNX 8.0 IFS buildfiles, audit secpol least-privilege policies,
profile traceprinter kernel traces, and scaffold hardened QNX SDP 8.0 projects.

USAGE:
  qscope ifs analyze <file.build> [--json]
  qscope secpol audit <file.secpol> [--json] [--emit-hardened]
  qscope trace analyze <file.log> [--json]
  qscope scaffold <resmgr|ipc-pair|realtime-sensor> --name <app> [--out <dir>] [--json]
  qscope serve [--port <8787>] [--static <dir>]
  qscope --version | --help

EXAMPLES:
  qscope ifs analyze examples/samples/legacy-qnx71.build
  qscope secpol audit examples/samples/permissive.secpol --emit-hardened
  qscope trace analyze examples/samples/priority-inversion.trace.log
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

    match args[0].as_str() {
        "ifs" => {
            if args.len() < 3 || args[1] != "analyze" {
                eprintln!("Usage: qscope ifs analyze <file.build> [--json]");
                process::exit(2);
            }
            let content = read_input(&args[2]);
            let analysis = ifs::analyze_ifs(&content);
            if want_json {
                println!("{}", analysis.to_json());
            } else {
                print!("{}", analysis.format_human());
            }
        }
        "secpol" => {
            if args.len() < 3 || args[1] != "audit" {
                eprintln!("Usage: qscope secpol audit <file.secpol> [--json] [--emit-hardened]");
                process::exit(2);
            }
            let content = read_input(&args[2]);
            let audit = secpol::audit_secpol(&content);
            if want_json {
                println!("{}", audit.to_json());
            } else {
                print!("{}", audit.format_human());
                if args.iter().any(|a| a == "--emit-hardened") {
                    println!("\n--- Recommended Hardened QNX 8.0 Policy ---\n{}", audit.hardened_suggestion);
                }
            }
        }
        "trace" => {
            if args.len() < 3 || args[1] != "analyze" {
                eprintln!("Usage: qscope trace analyze <file.log> [--json]");
                process::exit(2);
            }
            let content = read_input(&args[2]);
            let analysis = trace::analyze_trace(&content);
            if want_json {
                println!("{}", analysis.to_json());
            } else {
                print!("{}", analysis.format_human());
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

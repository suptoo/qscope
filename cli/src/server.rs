use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

use crate::{aps, ifs, scaffold, secpol, trace};

fn content_type(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if path.ends_with(".png") {
        "image/png"
    } else {
        "text/plain; charset=utf-8"
    }
}

fn write_response(stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nConnection: close\r\n\r\n",
        status,
        ctype,
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn handle_client(mut stream: TcpStream, static_dir: Option<&PathBuf>) {
    let mut buf = vec![0u8; 256 * 1024];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req.lines();
    let request_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let path = parts[1];

    if method == "OPTIONS" {
        write_response(&mut stream, "204 No Content", "text/plain", b"");
        return;
    }

    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");

    match (method, path) {
        ("GET", "/api/health") => {
            write_response(
                &mut stream,
                "200 OK",
                "application/json",
                b"{\"status\":\"ok\",\"tool\":\"qscope\",\"version\":\"0.1.0\",\"target\":\"QNX 8.0\"}",
            );
        }
        ("POST", "/api/ifs") => {
            let res = ifs::analyze_ifs(body);
            write_response(&mut stream, "200 OK", "application/json", res.to_json().as_bytes());
        }
        ("POST", "/api/secpol") => {
            let res = secpol::audit_secpol(body);
            write_response(&mut stream, "200 OK", "application/json", res.to_json().as_bytes());
        }
        ("POST", "/api/trace") => {
            let res = trace::analyze_trace(body);
            write_response(&mut stream, "200 OK", "application/json", res.to_json().as_bytes());
        }
        ("GET", "/api/aps/overload") => {
            let sim = aps::simulate_aps(&aps::default_adas_scenario(true));
            write_response(&mut stream, "200 OK", "application/json", sim.to_json().as_bytes());
        }
        ("GET", "/api/aps/normal") => {
            let sim = aps::simulate_aps(&aps::default_adas_scenario(false));
            write_response(&mut stream, "200 OK", "application/json", sim.to_json().as_bytes());
        }
        ("GET", p) if p.starts_with("/api/scaffold/") => {
            let rest = &p["/api/scaffold/".len()..];
            let mut segs = rest.split('/');
            let tpl = segs.next().unwrap_or("resmgr");
            let name = segs.next().unwrap_or("qnx_sensor");
            match scaffold::generate_template(tpl, name) {
                Ok(files) => {
                    let json = scaffold::files_to_json(&files);
                    write_response(&mut stream, "200 OK", "application/json", json.as_bytes());
                }
                Err(e) => {
                    let msg = format!("{{\"error\":\"{}\"}}", e);
                    write_response(&mut stream, "400 Bad Request", "application/json", msg.as_bytes());
                }
            }
        }
        ("GET", p) => {
            if let Some(root) = static_dir {
                let rel = if p == "/" { "index.html" } else { p.trim_start_matches('/') };
                if rel.contains("..") {
                    write_response(&mut stream, "403 Forbidden", "text/plain", b"Forbidden");
                    return;
                }
                let mut target = root.join(rel);
                if target.is_dir() {
                    target = target.join("index.html");
                }
                if let Ok(bytes) = fs::read(&target) {
                    write_response(&mut stream, "200 OK", content_type(&target.to_string_lossy()), &bytes);
                    return;
                }
            }
            let fallback = b"QScope Local API Server running. POST /api/ifs, /api/secpol, /api/trace or GET /api/scaffold/resmgr/my_app";
            write_response(&mut stream, "200 OK", "text/plain", fallback);
        }
        _ => {
            write_response(&mut stream, "404 Not Found", "application/json", b"{\"error\":\"Not found\"}");
        }
    }
}

pub fn run_server(port: u16, static_dir: Option<PathBuf>) -> Result<(), String> {
    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr).map_err(|e| format!("Cannot bind {}: {}", addr, e))?;
    println!("QScope Studio & API listening on http://{}", addr);
    if let Some(ref dir) = static_dir {
        println!("Serving static studio UI from {}", dir.display());
    }
    println!("Endpoints: GET /api/health | POST /api/ifs | POST /api/secpol | POST /api/trace | GET /api/scaffold/<tpl>/<name>");
    for stream in listener.incoming().flatten() {
        handle_client(stream, static_dir.as_ref());
    }
    Ok(())
}

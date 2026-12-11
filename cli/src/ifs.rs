use crate::json::{escape_str, join_json_array};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        }
    }
}

#[derive(Debug, Clone)]
pub struct IfsDiagnostic {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub line: usize,
    pub message: String,
    pub suggestion: String,
    pub category: &'static str,
}

#[derive(Debug, Clone)]
pub struct BootStage {
    pub order: usize,
    pub line: usize,
    pub command: String,
    pub stage_type: String,
    pub runs_as_root: bool,
    pub uses_secpol: bool,
}

#[derive(Debug, Clone)]
pub struct IfsAnalysis {
    pub target_arch: String,
    pub compressed: bool,
    pub has_secpol_file: bool,
    pub has_secpol_push: bool,
    pub has_slogger2: bool,
    pub has_io_sock: bool,
    pub has_legacy_io_pkt: bool,
    pub has_instrumented_kernel: bool,
    pub entry_count: usize,
    pub boot_stages: Vec<BootStage>,
    pub diagnostics: Vec<IfsDiagnostic>,
    pub qnx8_readiness_score: u32,
    pub security_score: u32,
}

impl IfsAnalysis {
    pub fn to_json(&self) -> String {
        let stages: Vec<String> = self
            .boot_stages
            .iter()
            .map(|s| {
                format!(
                    "{{\"order\":{},\"line\":{},\"command\":{},\"stage_type\":{},\"runs_as_root\":{},\"uses_secpol\":{}}}",
                    s.order,
                    s.line,
                    escape_str(&s.command),
                    escape_str(&s.stage_type),
                    s.runs_as_root,
                    s.uses_secpol
                )
            })
            .collect();

        let diags: Vec<String> = self
            .diagnostics
            .iter()
            .map(|d| {
                format!(
                    "{{\"rule_id\":{},\"severity\":{},\"line\":{},\"category\":{},\"message\":{},\"suggestion\":{}}}",
                    escape_str(d.rule_id),
                    escape_str(d.severity.as_str()),
                    d.line,
                    escape_str(d.category),
                    escape_str(&d.message),
                    escape_str(&d.suggestion)
                )
            })
            .collect();

        format!(
            "{{\"target_arch\":{},\"compressed\":{},\"has_secpol_file\":{},\"has_secpol_push\":{},\"has_slogger2\":{},\"has_io_sock\":{},\"has_legacy_io_pkt\":{},\"has_instrumented_kernel\":{},\"entry_count\":{},\"qnx8_readiness_score\":{},\"security_score\":{},\"boot_stages\":{},\"diagnostics\":{}}}",
            escape_str(&self.target_arch),
            self.compressed,
            self.has_secpol_file,
            self.has_secpol_push,
            self.has_slogger2,
            self.has_io_sock,
            self.has_legacy_io_pkt,
            self.has_instrumented_kernel,
            self.entry_count,
            self.qnx8_readiness_score,
            self.security_score,
            join_json_array(&stages),
            join_json_array(&diags)
        )
    }

    pub fn to_sarif(&self, file_uri: &str) -> String {
        let results: Vec<String> = self
            .diagnostics
            .iter()
            .map(|d| {
                let level = match d.severity {
                    Severity::Error => "error",
                    Severity::Warning => "warning",
                    Severity::Info => "note",
                };
                format!(
                    "{{\"ruleId\":{},\"level\":{},\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}},\"region\":{{\"startLine\":{}}}}}}}]}}",
                    escape_str(d.rule_id),
                    escape_str(level),
                    escape_str(&format!("{} Fix: {}", d.message, d.suggestion)),
                    escape_str(file_uri),
                    d.line.max(1)
                )
            })
            .collect();

        format!(
            "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"QScope IFS Analyzer\",\"version\":\"0.1.0\"}}}},\"results\":{}}}]}}",
            join_json_array(&results)
        )
    }

    pub fn has_errors(&self) -> bool {
        self.diagnostics.iter().any(|d| d.severity == Severity::Error)
    }

    pub fn format_human(&self) -> String {
        let mut out = String::new();
        out.push_str("=== QScope QNX 8.0 IFS Buildfile Analysis ===\n");
        out.push_str(&format!("Target Architecture : {}\n", self.target_arch));
        out.push_str(&format!("Image Compression   : {}\n", if self.compressed { "enabled (+compress)" } else { "disabled" }));
        out.push_str(&format!("Instrumented Kernel : {}\n", if self.has_instrumented_kernel { "yes (procnto-smp-instr)" } else { "no" }));
        out.push_str(&format!("Networking Stack    : {}\n", if self.has_io_sock { "QNX 8.0 io-sock" } else if self.has_legacy_io_pkt { "LEGACY io-pkt (deprecated in QNX 8.0)" } else { "none detected" }));
        out.push_str(&format!("Security Policy     : {}\n", if self.has_secpol_push { "active (secpolpush)" } else if self.has_secpol_file { "packaged (not pushed)" } else { "missing" }));
        out.push_str(&format!("QNX 8.0 Readiness   : {}/100\n", self.qnx8_readiness_score));
        out.push_str(&format!("Security Posture    : {}/100\n", self.security_score));
        out.push_str(&format!("Boot Stages Found   : {}\n\n", self.boot_stages.len()));

        if !self.boot_stages.is_empty() {
            out.push_str("Boot Sequence:\n");
            for s in &self.boot_stages {
                let sec = if s.uses_secpol { "[secpol]" } else if s.runs_as_root { "[root]" } else { "[non-root]" };
                out.push_str(&format!("  {}. L{:<3} {:<10} {:<10} {}\n", s.order, s.line, s.stage_type, sec, s.command));
            }
            out.push('\n');
        }

        out.push_str(&format!("Diagnostics ({}):\n", self.diagnostics.len()));
        if self.diagnostics.is_empty() {
            out.push_str("  No issues found! Buildfile follows QNX 8.0 best practices.\n");
        } else {
            for d in &self.diagnostics {
                out.push_str(&format!(
                    "  [{}] {} (line {} | {})\n    -> {}\n    Fix: {}\n",
                    d.severity.as_str().to_uppercase(),
                    d.rule_id,
                    d.line,
                    d.category,
                    d.message,
                    d.suggestion
                ));
            }
        }
        out
    }
}

pub fn analyze_ifs(content: &str) -> IfsAnalysis {
    let mut target_arch = "unknown".to_string();
    let mut compressed = false;
    let mut has_secpol_file = false;
    let mut has_secpol_push = false;
    let mut has_slogger2 = false;
    let mut has_io_sock = false;
    let mut has_legacy_io_pkt = false;
    let mut has_instrumented_kernel = false;
    let mut has_procnto = false;
    let mut has_startup = false;
    let mut has_procnto_secpol_flag = false;
    let mut has_waitfor_slog = false;
    let mut entry_count = 0usize;
    let mut in_script = false;
    let mut boot_stages: Vec<BootStage> = Vec::new();
    let mut diagnostics: Vec<IfsDiagnostic> = Vec::new();
    let mut script_start_line = 1usize;
    let mut current_uid_zero = true;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Detect [virtual=...] header attributes
        if line.starts_with('[') {
            if line.contains("+compress") {
                compressed = true;
            }
            if line.contains("virtual=x86_64") {
                target_arch = "x86_64".to_string();
            } else if line.contains("virtual=aarch64") {
                target_arch = "aarch64le".to_string();
            } else if line.contains("virtual=armle") {
                target_arch = "armle-v7".to_string();
            }
            if line.contains("+script") {
                in_script = true;
                script_start_line = line_no;
            }
            if line.contains("uid=0") {
                current_uid_zero = true;
            } else if line.contains("uid=") {
                current_uid_zero = false;
            }
            if line.contains("perms=0777") || line.contains("perms=777") {
                diagnostics.push(IfsDiagnostic {
                    rule_id: "QNX-SEC-004",
                    severity: Severity::Error,
                    line: line_no,
                    category: "security",
                    message: "World-writable permissions (0777) declared in IFS attribute block.".to_string(),
                    suggestion: "Restrict executable permissions to perms=0755 or perms=0555 and data files to perms=0644.".to_string(),
                });
            }
        }

        // Detect closing brace of startup script
        if in_script && line == "}" {
            in_script = false;
            continue;
        }

        // Check kernel / startup / secpol entries
        if line.contains("startup-") {
            has_startup = true;
        }
        if line.contains("procnto-smp-instr") {
            has_procnto = true;
            has_instrumented_kernel = true;
            if line.contains("-P") || line.contains("secpol") {
                has_procnto_secpol_flag = true;
            }
        } else if line.contains("procnto-") {
            has_procnto = true;
            if line.contains("-P") || line.contains("secpol") {
                has_procnto_secpol_flag = true;
            }
        }

        if line.contains("secpol.bin") || line.contains("/proc/boot/secpol") || line.contains(".secpol") {
            has_secpol_file = true;
        }

        if line.contains("io-pkt") {
            has_legacy_io_pkt = true;
            diagnostics.push(IfsDiagnostic {
                rule_id: "QNX8-MIG-001",
                severity: Severity::Error,
                line: line_no,
                category: "qnx8-migration",
                message: "Deprecated QNX 7.1 networking manager 'io-pkt' detected. QNX 8.0 replaces io-pkt with io-sock.".to_string(),
                suggestion: "Replace io-pkt-* with 'io-sock -m pci -d <driver>' and include libsocket.so / mods-*.so from QNX SDP 8.0.".to_string(),
            });
        }

        if line.contains("io-sock") {
            has_io_sock = true;
        }

        if line.contains("slogger2") {
            has_slogger2 = true;
        }

        if line.contains("random") && line.contains("-t") {
            diagnostics.push(IfsDiagnostic {
                rule_id: "QNX8-MIG-002",
                severity: Severity::Warning,
                line: line_no,
                category: "qnx8-migration",
                message: "Legacy 'random -t' flag detected; verify QNX 8.0 entropy source options.".to_string(),
                suggestion: "In QNX 8.0, use 'random -p' with appropriate secpol type or verify hardware RNG support on your target.".to_string(),
            });
        }

        if line.contains("devc-con-hid") {
            diagnostics.push(IfsDiagnostic {
                rule_id: "QNX8-MIG-003",
                severity: Severity::Info,
                line: line_no,
                category: "qnx8-migration",
                message: "Console driver 'devc-con-hid' found; for headless QEMU targets prefer 'devc-ser8250'.".to_string(),
                suggestion: "Use 'devc-ser8250 -e -b115200' for deterministic serial console output in QEMU x86_64.".to_string(),
            });
        }

        if in_script {
            if line.starts_with('[')
                || line.ends_with('{')
                || line.starts_with("display_msg")
                || line.starts_with("PROCMGR_")
                || line.starts_with("reopen ")
                || line.starts_with("PATH=")
                || line.starts_with("SYSNAME=")
            {
                continue;
            }
            if line.contains("secpolpush") {
                has_secpol_push = true;
            }
            if line.contains("waitfor /dev/slog") {
                has_waitfor_slog = true;
            }

            let uses_secpol = line.contains("-T ") || line.contains("secpolpush");
            let runs_non_root = line.contains("on -u") || line.contains("-U ");
            let runs_as_root = !runs_non_root && !uses_secpol;

            let stage_type = if line.contains("secpolpush") {
                "security"
            } else if line.contains("slogger2") {
                "logging"
            } else if line.contains("io-sock") || line.contains("io-pkt") || line.contains("dhcpcd") {
                "network"
            } else if line.contains("devc-") || line.contains("devb-") || line.contains("pci-server") {
                "driver"
            } else if line.contains("waitfor") {
                "sync"
            } else if line.contains("tracelogger") {
                "profiling"
            } else {
                "service"
            };

            boot_stages.push(BootStage {
                order: boot_stages.len() + 1,
                line: line_no,
                command: line.to_string(),
                stage_type: stage_type.to_string(),
                runs_as_root,
                uses_secpol,
            });

            // Warn on daemons running as root without -T secpol type or -U non-root user
            if (stage_type == "service" || stage_type == "network") && runs_as_root && !line.contains("sh") && !line.contains("ksh") {
                diagnostics.push(IfsDiagnostic {
                    rule_id: "QNX-SEC-002",
                    severity: Severity::Warning,
                    line: line_no,
                    category: "security",
                    message: format!("Service '{}' launches without an explicit secpol type (-T) or non-root user (-U / on -u).", line.split_whitespace().next().unwrap_or(line)),
                    suggestion: "Launch with 'on -T <type_t> -u <uid>:<gid> <binary>' to enforce QNX 8.0 least privilege.".to_string(),
                });
            }
        } else if !line.starts_with('[') && !line.starts_with('}') {
            entry_count += 1;
            if current_uid_zero && (line.contains("app") || line.contains("server") || line.contains("resmgr")) && !line.contains("uid=") {
                // Tracked subtly; we keep diagnostics high-signal
            }
        }
    }

    if !compressed {
        diagnostics.push(IfsDiagnostic {
            rule_id: "QNX-OPT-001",
            severity: Severity::Info,
            line: 1,
            category: "optimization",
            message: "IFS image does not enable '+compress'.".to_string(),
            suggestion: "Add '+compress' to the [virtual=...] header to reduce boot image footprint.".to_string(),
        });
    }

    if !has_procnto {
        diagnostics.push(IfsDiagnostic {
            rule_id: "QNX-BOOT-001",
            severity: Severity::Error,
            line: 1,
            category: "boot",
            message: "No QNX microkernel binary ('procnto-smp' or 'procnto-smp-instr') found in buildfile.".to_string(),
            suggestion: "Include 'PATH=/proc/boot:/bin procnto-smp-instr -v' in the [bootstrap] section.".to_string(),
        });
    }

    if !has_startup {
        diagnostics.push(IfsDiagnostic {
            rule_id: "QNX-BOOT-002",
            severity: Severity::Warning,
            line: 1,
            category: "boot",
            message: "No 'startup-*' bootloader binary detected in buildfile.".to_string(),
            suggestion: "Include the target startup binary (e.g., 'startup-x86 -D8250' for QEMU x86_64 or 'startup-bcm2712' for Raspberry Pi 5).".to_string(),
        });
    }

    if !has_slogger2 {
        diagnostics.push(IfsDiagnostic {
            rule_id: "QNX-OBS-001",
            severity: Severity::Warning,
            line: script_start_line,
            category: "observability",
            message: "System logger 'slogger2' is not started in the IFS startup script.".to_string(),
            suggestion: "Start 'slogger2 &' followed by 'waitfor /dev/slog' early in startup-script so drivers and resource managers can log safely.".to_string(),
        });
    } else if !has_waitfor_slog {
        diagnostics.push(IfsDiagnostic {
            rule_id: "QNX-BOOT-003",
            severity: Severity::Warning,
            line: script_start_line,
            category: "boot",
            message: "'slogger2' is started without a subsequent 'waitfor /dev/slog' synchronization barrier.".to_string(),
            suggestion: "Add 'waitfor /dev/slog' right after 'slogger2 &' to avoid race conditions with early drivers.".to_string(),
        });
    }

    if !has_secpol_file && !has_secpol_push {
        diagnostics.push(IfsDiagnostic {
            rule_id: "QNX-SEC-001",
            severity: Severity::Warning,
            line: script_start_line,
            category: "security",
            message: "No QNX 8.0 security policy (secpol.bin / secpolpush) configured in this IFS.".to_string(),
            suggestion: "Compile a .secpol policy with 'secpolcompile', package /proc/boot/secpol.bin, and run 'secpolpush' early in startup-script.".to_string(),
        });
    } else if has_secpol_file && !has_secpol_push && !has_procnto_secpol_flag {
        diagnostics.push(IfsDiagnostic {
            rule_id: "QNX-SEC-003",
            severity: Severity::Error,
            line: script_start_line,
            category: "security",
            message: "Security policy file is packaged in the IFS, but neither 'secpolpush' nor procnto '-P' is active.".to_string(),
            suggestion: "Call 'secpolpush' in startup-script before launching services so kernel security enforcement is enabled.".to_string(),
        });
    }

    if !has_instrumented_kernel {
        diagnostics.push(IfsDiagnostic {
            rule_id: "QNX-PROF-001",
            severity: Severity::Info,
            line: 1,
            category: "profiling",
            message: "Non-instrumented kernel detected; 'tracelogger' kernel tracing requires 'procnto-smp-instr'.".to_string(),
            suggestion: "Use 'procnto-smp-instr' in development/profiling builds to capture real-time kernel traces for QScope.".to_string(),
        });
    }

    // Compute scores
    let mut readiness: i32 = 100;
    let mut security: i32 = 100;
    for d in &diagnostics {
        let penalty = match d.severity {
            Severity::Error => 22,
            Severity::Warning => 10,
            Severity::Info => 3,
        };
        readiness -= penalty;
        if d.category == "security" {
            security -= penalty + 5;
        }
    }

    IfsAnalysis {
        target_arch,
        compressed,
        has_secpol_file,
        has_secpol_push,
        has_slogger2,
        has_io_sock,
        has_legacy_io_pkt,
        has_instrumented_kernel,
        entry_count,
        boot_stages,
        diagnostics,
        qnx8_readiness_score: readiness.clamp(0, 100) as u32,
        security_score: security.clamp(0, 100) as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_legacy_io_pkt_and_missing_secpol() {
        let legacy = r#"
[virtual=x86_64,bios] boot = {
    startup-x86 -D8250
    procnto-smp -v
}
[+script] startup-script = {
    io-pkt-v6-hc -d e1000
    my_daemon &
}
[perms=0777]
/bin/my_daemon = my_daemon
"#;
        let res = analyze_ifs(legacy);
        assert_eq!(res.target_arch, "x86_64");
        assert!(res.has_legacy_io_pkt);
        assert!(!res.has_io_sock);
        assert!(res.diagnostics.iter().any(|d| d.rule_id == "QNX8-MIG-001"));
        assert!(res.diagnostics.iter().any(|d| d.rule_id == "QNX-SEC-004"));
        assert!(res.qnx8_readiness_score < 60);
    }

    #[test]
    fn passes_hardened_qnx8_buildfile() {
        let modern = r#"
[virtual=x86_64,bios +compress] boot = {
    startup-x86 -D8250
    PATH=/proc/boot:/bin procnto-smp-instr -v
}
[+script] startup-script = {
    secpolpush
    slogger2 &
    waitfor /dev/slog
    on -T io_sock_t -u 100:100 io-sock -m pci
    on -T resmgr_t -u 200:200 /proc/boot/sensor_resmgr &
}
/proc/boot/secpol.bin = secpol.bin
/proc/boot/sensor_resmgr = sensor_resmgr
"#;
        let res = analyze_ifs(modern);
        assert!(res.compressed);
        assert!(res.has_io_sock);
        assert!(res.has_secpol_push);
        assert!(res.has_instrumented_kernel);
        assert!(res.diagnostics.is_empty());
        assert_eq!(res.qnx8_readiness_score, 100);
        assert_eq!(res.security_score, 100);
    }
}

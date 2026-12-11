use crate::json::{escape_str, join_json_array};

#[derive(Debug, Clone)]
pub struct SecpolFinding {
    pub rule_id: &'static str,
    pub severity: &'static str,
    pub line: usize,
    pub subject_type: String,
    pub message: String,
    pub recommendation: String,
}

#[derive(Debug, Clone)]
pub struct SecpolTypeSummary {
    pub name: String,
    pub abilities: Vec<String>,
    pub channels: Vec<String>,
    pub paths: Vec<String>,
    pub risk_level: &'static str,
}

#[derive(Debug, Clone)]
pub struct SecpolAudit {
    pub types: Vec<SecpolTypeSummary>,
    pub findings: Vec<SecpolFinding>,
    pub least_privilege_score: u32,
    pub hardened_suggestion: String,
}

impl SecpolAudit {
    pub fn to_json(&self) -> String {
        let types_json: Vec<String> = self
            .types
            .iter()
            .map(|t| {
                let ab: Vec<String> = t.abilities.iter().map(|s| escape_str(s)).collect();
                let ch: Vec<String> = t.channels.iter().map(|s| escape_str(s)).collect();
                let pa: Vec<String> = t.paths.iter().map(|s| escape_str(s)).collect();
                format!(
                    "{{\"name\":{},\"risk_level\":{},\"abilities\":{},\"channels\":{},\"paths\":{}}}",
                    escape_str(&t.name),
                    escape_str(t.risk_level),
                    join_json_array(&ab),
                    join_json_array(&ch),
                    join_json_array(&pa)
                )
            })
            .collect();

        let findings_json: Vec<String> = self
            .findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"rule_id\":{},\"severity\":{},\"line\":{},\"subject_type\":{},\"message\":{},\"recommendation\":{}}}",
                    escape_str(f.rule_id),
                    escape_str(f.severity),
                    f.line,
                    escape_str(&f.subject_type),
                    escape_str(&f.message),
                    escape_str(&f.recommendation)
                )
            })
            .collect();

        format!(
            "{{\"least_privilege_score\":{},\"types\":{},\"findings\":{},\"hardened_suggestion\":{}}}",
            self.least_privilege_score,
            join_json_array(&types_json),
            join_json_array(&findings_json),
            escape_str(&self.hardened_suggestion)
        )
    }

    pub fn to_sarif(&self, file_uri: &str) -> String {
        let results: Vec<String> = self
            .findings
            .iter()
            .map(|f| {
                let level = match f.severity {
                    "error" => "error",
                    "warning" => "warning",
                    _ => "note",
                };
                format!(
                    "{{\"ruleId\":{},\"level\":{},\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}},\"region\":{{\"startLine\":{}}}}}}}]}}",
                    escape_str(f.rule_id),
                    escape_str(level),
                    escape_str(&format!("[{}] {} Fix: {}", f.subject_type, f.message, f.recommendation)),
                    escape_str(file_uri),
                    f.line.max(1)
                )
            })
            .collect();

        format!(
            "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"QScope SecPol Auditor\",\"version\":\"0.1.0\"}}}},\"results\":{}}}]}}",
            join_json_array(&results)
        )
    }

    pub fn has_errors(&self) -> bool {
        self.findings.iter().any(|f| f.severity == "error")
    }

    pub fn format_human(&self) -> String {
        let mut out = String::new();
        out.push_str("=== QScope QNX 8.0 Security Policy (secpol) Audit ===\n");
        out.push_str(&format!("Least-Privilege Score : {}/100\n", self.least_privilege_score));
        out.push_str(&format!("Security Types Found  : {}\n\n", self.types.len()));

        for t in &self.types {
            out.push_str(&format!(
                "  Type: {:<22} [risk: {}] | abilities: {} | channels: {} | paths: {}\n",
                t.name,
                t.risk_level,
                t.abilities.len(),
                t.channels.len(),
                t.paths.len()
            ));
        }

        out.push_str(&format!("\nFindings ({}):\n", self.findings.len()));
        if self.findings.is_empty() {
            out.push_str("  No overly broad permissions found. Policy meets QNX 8.0 least-privilege guidelines.\n");
        } else {
            for f in &self.findings {
                out.push_str(&format!(
                    "  [{}] {} (line {} | {})\n    -> {}\n    Fix: {}\n",
                    f.severity.to_uppercase(),
                    f.rule_id,
                    f.line,
                    f.subject_type,
                    f.message,
                    f.recommendation
                ));
            }
        }
        out
    }
}

fn find_or_insert_type<'a>(types: &'a mut Vec<SecpolTypeSummary>, name: &str) -> &'a mut SecpolTypeSummary {
    if let Some(pos) = types.iter().position(|t| t.name == name) {
        return &mut types[pos];
    }
    types.push(SecpolTypeSummary {
        name: name.to_string(),
        abilities: Vec::new(),
        channels: Vec::new(),
        paths: Vec::new(),
        risk_level: "low",
    });
    types.last_mut().unwrap()
}

pub fn audit_secpol(content: &str) -> SecpolAudit {
    let mut types: Vec<SecpolTypeSummary> = Vec::new();
    let mut findings: Vec<SecpolFinding> = Vec::new();
    let mut has_drop_ability = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        let clean = line.trim_end_matches(';').trim();
        let tokens: Vec<&str> = clean.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        match tokens[0] {
            "type" if tokens.len() >= 2 => {
                find_or_insert_type(&mut types, tokens[1]);
            }
            "allow" if tokens.len() >= 3 => {
                let subj = tokens[1].to_string();
                let target = tokens[2..].join(" ");
                let entry = find_or_insert_type(&mut types, &subj);

                if target.contains("ability") || target.contains("PROCMGR_AID_") {
                    entry.abilities.push(target.clone());
                } else if target.contains("channel") || target.contains("attach") {
                    entry.channels.push(target.clone());
                } else {
                    entry.paths.push(target.clone());
                }

                // High-risk checks
                if target.contains('*') || target.contains("self:all") || target.contains("PROCMGR_AID_ALL") {
                    entry.risk_level = "high";
                    findings.push(SecpolFinding {
                        rule_id: "SECPOL-001",
                        severity: "error",
                        line: line_no,
                        subject_type: subj.clone(),
                        message: format!("Wildcard or unrestricted allow rule '{}' grants excessive privileges.", target),
                        recommendation: "Replace wildcard rules with explicit QNX abilities (e.g., ability nonroot, pathspace) and named channel types.".to_string(),
                    });
                }

                if target.contains("PROCMGR_AID_ROOT") || target.contains("ability root") {
                    entry.risk_level = "high";
                    findings.push(SecpolFinding {
                        rule_id: "SECPOL-002",
                        severity: "error",
                        line: line_no,
                        subject_type: subj.clone(),
                        message: "Grants root-equivalent ability to a non-system type.".to_string(),
                        recommendation: "Scope to specific capabilities (e.g., PROCMGR_AID_PATHSPACE, PROCMGR_AID_PRIORITY) and drop root via secpol_transition_type().".to_string(),
                    });
                }

                if target.contains("PROCMGR_AID_SPAWN_SETUID") || target.contains("setuid") {
                    if entry.risk_level != "high" {
                        entry.risk_level = "medium";
                    }
                    findings.push(SecpolFinding {
                        rule_id: "SECPOL-003",
                        severity: "warning",
                        line: line_no,
                        subject_type: subj.clone(),
                        message: "Permits setuid/privilege elevation across process spawn boundaries.".to_string(),
                        recommendation: "Restrict spawn_setuid to specific UID ranges (e.g., setuid:100-200) or dedicated launcher types.".to_string(),
                    });
                }

                if target.contains("PROCMGR_AID_MEM_PHYS") || target.contains("mem_phys") {
                    if entry.risk_level == "low" {
                        entry.risk_level = "medium";
                    }
                    findings.push(SecpolFinding {
                        rule_id: "SECPOL-004",
                        severity: "warning",
                        line: line_no,
                        subject_type: subj.clone(),
                        message: "Grants direct physical memory mapping (MEM_PHYS); should be limited to hardware drivers only.".to_string(),
                        recommendation: "Isolate DMA/MMIO access into a minimal driver type and communicate via typed QNX message passing.".to_string(),
                    });
                }

                if target.contains("PROCMGR_AID_PATHSPACE") && !target.contains('/') {
                    findings.push(SecpolFinding {
                        rule_id: "SECPOL-005",
                        severity: "warning",
                        line: line_no,
                        subject_type: subj.clone(),
                        message: "Unscoped pathspace ability allows attaching to arbitrary paths in the QNX pathname space.".to_string(),
                        recommendation: "Use 'allow_attach <type> /dev/<your_device>' to bind the resource manager strictly to its own path.".to_string(),
                    });
                }
            }
            "allow_attach" if tokens.len() >= 3 => {
                let subj = tokens[1].to_string();
                let path = tokens[2].to_string();
                let entry = find_or_insert_type(&mut types, &subj);
                entry.paths.push(format!("attach:{}", path));

                if path == "/" || path == "/dev" || path == "/dev/" {
                    entry.risk_level = "high";
                    findings.push(SecpolFinding {
                        rule_id: "SECPOL-006",
                        severity: "error",
                        line: line_no,
                        subject_type: subj,
                        message: format!("Overly broad allow_attach on '{}'; can hijack system device paths.", path),
                        recommendation: "Restrict allow_attach to a specific leaf path such as '/dev/qscope_sensor'.".to_string(),
                    });
                }
            }
            "ability" if tokens.len() >= 2 => {
                if clean.contains("nonroot") || clean.contains("drop") {
                    has_drop_ability = true;
                }
            }
            _ => {
                if clean.contains("nonroot") || clean.contains("secpol_transition_type") {
                    has_drop_ability = true;
                }
            }
        }
    }

    if types.is_empty() {
        findings.push(SecpolFinding {
            rule_id: "SECPOL-000",
            severity: "warning",
            line: 1,
            subject_type: "global".to_string(),
            message: "No QNX security types ('type <name>;') declared in policy file.".to_string(),
            recommendation: "Define dedicated types for each daemon/resource manager (e.g., 'type sensor_resmgr_t;').".to_string(),
        });
    } else if !has_drop_ability && !findings.is_empty() {
        findings.push(SecpolFinding {
            rule_id: "SECPOL-007",
            severity: "info",
            line: 1,
            subject_type: "global".to_string(),
            message: "No explicit non-root privilege drop ('nonroot') observed in policy declarations.".to_string(),
            recommendation: "Pair secpol types with 'on -T <type> -u <uid>:<gid>' or call secpol_transition_type() after initialization.".to_string(),
        });
    }

    let mut score: i32 = 100;
    for f in &findings {
        score -= match f.severity {
            "error" => 24,
            "warning" => 12,
            _ => 4,
        };
    }

    // Generate a hardened QNX 8.0 secpol recommendation
    let mut hardened = String::from("# Auto-hardened QNX 8.0 Security Policy generated by QScope\n");
    if types.is_empty() {
        hardened.push_str("type app_resmgr_t;\nallow_attach app_resmgr_t /dev/app_sensor;\nallow app_resmgr_t self:ability {\n    nonroot\n    priority:1-63\n};\n");
    } else {
        for t in &types {
            hardened.push_str(&format!("type {};\n", t.name));
        }
        hardened.push('\n');
        for t in &types {
            hardened.push_str(&format!("# Least-privilege rules for {}\n", t.name));
            let has_specific_path = t.paths.iter().any(|p| p.starts_with("attach:/dev/") && p != "attach:/dev" && p != "attach:/dev/");
            if has_specific_path {
                for p in &t.paths {
                    if let Some(clean_p) = p.strip_prefix("attach:") {
                        hardened.push_str(&format!("allow_attach {} {};\n", t.name, clean_p));
                    }
                }
            } else {
                hardened.push_str(&format!("allow_attach {} /dev/{};\n", t.name, t.name.trim_end_matches("_t")));
            }
            hardened.push_str(&format!("allow {} self:ability {{\n    nonroot\n    priority:1-63\n}};\n\n", t.name));
        }
    }

    SecpolAudit {
        types,
        findings,
        least_privilege_score: score.clamp(0, 100) as u32,
        hardened_suggestion: hardened,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_wildcard_and_root_abilities() {
        let bad = r#"
type telemetry_t;
allow telemetry_t self:ability PROCMGR_AID_ROOT;
allow telemetry_t *;
allow_attach telemetry_t /dev;
"#;
        let audit = audit_secpol(bad);
        assert!(audit.least_privilege_score < 40);
        assert!(audit.findings.iter().any(|f| f.rule_id == "SECPOL-001"));
        assert!(audit.findings.iter().any(|f| f.rule_id == "SECPOL-002"));
        assert!(audit.findings.iter().any(|f| f.rule_id == "SECPOL-006"));
    }

    #[test]
    fn passes_least_privilege_policy() {
        let good = r#"
type sensor_resmgr_t;
allow_attach sensor_resmgr_t /dev/sensor0;
allow sensor_resmgr_t self:ability nonroot;
"#;
        let audit = audit_secpol(good);
        assert_eq!(audit.least_privilege_score, 100);
        assert!(audit.findings.is_empty());
    }
}

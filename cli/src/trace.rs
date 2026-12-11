use std::collections::HashMap;
use crate::json::{escape_str, join_json_array};

#[derive(Debug, Clone)]
pub struct TraceEvent {
    pub timestamp_us: f64,
    pub cpu: u32,
    pub class: String,
    pub event: String,
    pub pid: u32,
    pub tid: u32,
    pub priority: u32,
    pub process_name: String,
    pub target_pid: Option<u32>,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ThreadStats {
    pub key: String,
    pub pid: u32,
    pub tid: u32,
    pub process_name: String,
    pub priority: u32,
    pub running_us: f64,
    pub ready_wait_max_us: f64,
    pub ready_wait_avg_us: f64,
    pub ipc_calls: usize,
    pub ipc_max_us: f64,
    pub cpu_pct: f64,
}

#[derive(Debug, Clone)]
pub struct IpcEdge {
    pub from_process: String,
    pub to_process: String,
    pub calls: usize,
    pub avg_rtt_us: f64,
    pub max_rtt_us: f64,
}

#[derive(Debug, Clone)]
pub struct PriorityInversionAlert {
    pub timestamp_us: f64,
    pub high_prio_thread: String,
    pub high_prio: u32,
    pub blocker_thread: String,
    pub blocker_prio: u32,
    pub duration_us: f64,
    pub explanation: String,
}

#[derive(Debug, Clone)]
pub struct TraceAnalysis {
    pub total_events: usize,
    pub duration_us: f64,
    pub cpu_count: u32,
    pub threads: Vec<ThreadStats>,
    pub ipc_edges: Vec<IpcEdge>,
    pub priority_inversions: Vec<PriorityInversionAlert>,
    pub events_preview: Vec<TraceEvent>,
    pub health_score: u32,
}

impl TraceAnalysis {
    pub fn to_json(&self) -> String {
        let threads_json: Vec<String> = self
            .threads
            .iter()
            .map(|t| {
                format!(
                    "{{\"key\":{},\"pid\":{},\"tid\":{},\"process_name\":{},\"priority\":{},\"running_us\":{:.2},\"ready_wait_max_us\":{:.2},\"ready_wait_avg_us\":{:.2},\"ipc_calls\":{},\"ipc_max_us\":{:.2},\"cpu_pct\":{:.2}}}",
                    escape_str(&t.key),
                    t.pid,
                    t.tid,
                    escape_str(&t.process_name),
                    t.priority,
                    t.running_us,
                    t.ready_wait_max_us,
                    t.ready_wait_avg_us,
                    t.ipc_calls,
                    t.ipc_max_us,
                    t.cpu_pct
                )
            })
            .collect();

        let ipc_json: Vec<String> = self
            .ipc_edges
            .iter()
            .map(|e| {
                format!(
                    "{{\"from_process\":{},\"to_process\":{},\"calls\":{},\"avg_rtt_us\":{:.2},\"max_rtt_us\":{:.2}}}",
                    escape_str(&e.from_process),
                    escape_str(&e.to_process),
                    e.calls,
                    e.avg_rtt_us,
                    e.max_rtt_us
                )
            })
            .collect();

        let inv_json: Vec<String> = self
            .priority_inversions
            .iter()
            .map(|i| {
                format!(
                    "{{\"timestamp_us\":{:.2},\"high_prio_thread\":{},\"high_prio\":{},\"blocker_thread\":{},\"blocker_prio\":{},\"duration_us\":{:.2},\"explanation\":{}}}",
                    i.timestamp_us,
                    escape_str(&i.high_prio_thread),
                    i.high_prio,
                    escape_str(&i.blocker_thread),
                    i.blocker_prio,
                    i.duration_us,
                    escape_str(&i.explanation)
                )
            })
            .collect();

        let ev_json: Vec<String> = self
            .events_preview
            .iter()
            .take(120)
            .map(|e| {
                format!(
                    "{{\"timestamp_us\":{:.2},\"cpu\":{},\"class\":{},\"event\":{},\"pid\":{},\"tid\":{},\"priority\":{},\"process_name\":{},\"detail\":{}}}",
                    e.timestamp_us,
                    e.cpu,
                    escape_str(&e.class),
                    escape_str(&e.event),
                    e.pid,
                    e.tid,
                    e.priority,
                    escape_str(&e.process_name),
                    escape_str(&e.detail)
                )
            })
            .collect();

        format!(
            "{{\"total_events\":{},\"duration_us\":{:.2},\"cpu_count\":{},\"health_score\":{},\"threads\":{},\"ipc_edges\":{},\"priority_inversions\":{},\"events_preview\":{}}}",
            self.total_events,
            self.duration_us,
            self.cpu_count,
            self.health_score,
            join_json_array(&threads_json),
            join_json_array(&ipc_json),
            join_json_array(&inv_json),
            join_json_array(&ev_json)
        )
    }

    pub fn format_human(&self) -> String {
        let mut out = String::new();
        out.push_str("=== QScope QNX 8.0 Kernel Trace (traceprinter) Analysis ===\n");
        out.push_str(&format!("Total Events Parsed  : {}\n", self.total_events));
        out.push_str(&format!("Trace Window         : {:.2} us ({:.3} ms)\n", self.duration_us, self.duration_us / 1000.0));
        out.push_str(&format!("Active CPUs          : {}\n", self.cpu_count));
        out.push_str(&format!("Real-Time Health     : {}/100\n\n", self.health_score));

        out.push_str("Thread Scheduling & Latency Summary:\n");
        out.push_str(&format!(
            "  {:<24} {:>4} {:>10} {:>12} {:>10} {:>8}\n",
            "Process (pid:tid)", "Prio", "Run (us)", "MaxWait(us)", "IPC Calls", "CPU %"
        ));
        for t in &self.threads {
            out.push_str(&format!(
                "  {:<24} {:>4} {:>10.1} {:>12.1} {:>10} {:>7.1}%\n",
                format!("{} ({}:{})", t.process_name, t.pid, t.tid),
                t.priority,
                t.running_us,
                t.ready_wait_max_us,
                t.ipc_calls,
                t.cpu_pct
            ));
        }

        if !self.ipc_edges.is_empty() {
            out.push_str("\nNative QNX IPC (MsgSend -> MsgReply) Flows:\n");
            for e in &self.ipc_edges {
                out.push_str(&format!(
                    "  {} -> {} | calls: {} | avg RTT: {:.1} us | max RTT: {:.1} us\n",
                    e.from_process, e.to_process, e.calls, e.avg_rtt_us, e.max_rtt_us
                ));
            }
        }

        out.push_str(&format!("\nPriority Inversion Alerts ({}):\n", self.priority_inversions.len()));
        if self.priority_inversions.is_empty() {
            out.push_str("  None detected. Scheduling and priority inheritance look healthy.\n");
        } else {
            for inv in &self.priority_inversions {
                out.push_str(&format!(
                    "  [ALERT @ {:.1} us] {} (prio {}) blocked by {} (prio {}) for {:.1} us\n    -> {}\n",
                    inv.timestamp_us,
                    inv.high_prio_thread,
                    inv.high_prio,
                    inv.blocker_thread,
                    inv.blocker_prio,
                    inv.duration_us,
                    inv.explanation
                ));
            }
        }
        out
    }
}

fn parse_kv_u32(line: &str, key: &str) -> Option<u32> {
    let needle = format!("{}=", key);
    if let Some(pos) = line.find(&needle) {
        let rest = &line[pos + needle.len()..];
        let token = rest
            .split(|c: char| c.is_whitespace() || c == ',' || c == ')' || c == ']')
            .next()
            .unwrap_or("");
        if let Some(hex) = token.strip_prefix("0x") {
            return u32::from_str_radix(hex, 16).ok();
        }
        return token.parse::<u32>().ok();
    }
    None
}

fn parse_kv_str(line: &str, key: &str) -> Option<String> {
    let needle = format!("{}=", key);
    if let Some(pos) = line.find(&needle) {
        let rest = &line[pos + needle.len()..];
        let token = rest
            .split(|c: char| c.is_whitespace() || c == ',' || c == ')' || c == ']')
            .next()
            .unwrap_or("");
        if !token.is_empty() {
            return Some(token.trim_matches('"').to_string());
        }
    }
    None
}

fn parse_timestamp_us(token: &str) -> Option<f64> {
    let clean = token.trim().trim_end_matches(':');
    if let Some(v) = clean.strip_suffix("us") {
        return v.parse::<f64>().ok();
    }
    if let Some(v) = clean.strip_suffix("ms") {
        return v.parse::<f64>().ok().map(|x| x * 1000.0);
    }
    if let Some(v) = clean.strip_suffix("ns") {
        return v.parse::<f64>().ok().map(|x| x / 1000.0);
    }
    if let Some(hex) = clean.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).ok().map(|cycles| cycles as f64 / 1000.0);
    }
    clean.parse::<f64>().ok()
}

/// Decodes a QNX 8.0 binary `.kev` file (TRACE_HEADER_BEGIN ... TRACE_HEADER_END + 16-byte traceevent_t records)
/// into normalized traceprinter lines so the same real-time analyzer processes both `.kev` and `.log` inputs!
pub fn decode_kev_bytes(bytes: &[u8]) -> Option<String> {
    let marker_begin = b"TRACE_HEADER_BEGIN";
    let marker_end = b"TRACE_HEADER_END";
    let has_begin = bytes.windows(marker_begin.len()).any(|w| w == marker_begin);
    if !has_begin {
        return None;
    }
    let end_pos = bytes
        .windows(marker_end.len())
        .position(|w| w == marker_end)
        .map(|p| p + marker_end.len())?;

    let header_str = String::from_utf8_lossy(&bytes[..end_pos]);
    let mut cycles_per_sec: f64 = 1_000_000_000.0;
    let mut out = String::from("# Decoded from QNX 8.0 binary .kev kernel trace\n");
    for line in header_str.lines() {
        if let Some(rest) = line.strip_prefix("TRACE_CYCLES_PER_SEC::") {
            if let Ok(v) = rest.trim().parse::<f64>() {
                if v > 0.0 {
                    cycles_per_sec = v;
                }
            }
        }
    }

    // Advance past null/newline padding after TRACE_HEADER_END to 16-byte traceevent_t stream
    let mut offset = end_pos;
    while offset < bytes.len() && (bytes[offset] == b'\n' || bytes[offset] == b'\r' || bytes[offset] == 0) {
        offset += 1;
    }

    // Standard QNX traceevent_t (16 bytes little-endian):
    // [0..4]: header (bits 0..9 event_id, bits 10..15 class, bits 24..29 cpu)
    // [4..8]: timestamp (cycles)
    // [8..12]: data[0] (pid)
    // [12..16]: data[1] (tid | (prio << 16))
    while offset + 16 <= bytes.len() {
        let hdr = u32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?);
        let ts_cycles = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().ok()?);
        let d0 = u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().ok()?);
        let d1 = u32::from_le_bytes(bytes[offset + 12..offset + 16].try_into().ok()?);
        offset += 16;

        let event_id = hdr & 0x3FF;
        let class_id = (hdr >> 10) & 0x3F;
        let cpu = (hdr >> 24) & 0x3F;
        let ts_us = (ts_cycles as f64 / cycles_per_sec) * 1_000_000.0;
        let pid = d0;
        let tid = d1 & 0xFFFF;
        let prio = (d1 >> 16) & 0xFF;

        let (class_name, ev_name) = match (class_id, event_id) {
            (4, 1) => ("THREAD", "THRUNNING"),
            (4, 2) => ("THREAD", "THREADY"),
            (4, 3) => ("THREAD", "THMUTEX"),
            (5, 1) => ("COMM", "MSG_SENDV"),
            (5, 2) => ("COMM", "MSG_REPLYV"),
            _ => ("SYSTEM", "EVENT"),
        };

        out.push_str(&format!(
            "t:{:.1}us CPU:{:02} {} {} pid={} tid={} prio={}\n",
            ts_us,
            cpu,
            class_name,
            ev_name,
            pid,
            tid.max(1),
            prio.max(10)
        ));
    }
    Some(out)
}

pub fn analyze_trace(content: &str) -> TraceAnalysis {
    let mut events: Vec<TraceEvent> = Vec::new();
    let mut pid_names: HashMap<u32, String> = HashMap::new();
    let mut max_cpu = 0u32;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("--") || line.starts_with("TRACE_") {
            continue;
        }

        // Support standard QNX traceprinter line format:
        // t:00001240us CPU:00 THREAD   THRUNNING  pid=4098 tid=1 prio=50 name=sensor_resmgr
        // OR: 1240.0us CPU0 COMM MSG_SENDV pid=4102 tid=1 prio=40 target_pid=4098
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }

        let ts_token = parts[0].strip_prefix("t:").unwrap_or(parts[0]);
        let timestamp_us = match parse_timestamp_us(ts_token) {
            Some(v) => v,
            None => continue,
        };

        let cpu = parts[1]
            .strip_prefix("CPU:")
            .or_else(|| parts[1].strip_prefix("CPU"))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        if cpu > max_cpu {
            max_cpu = cpu;
        }

        let class = parts[2].to_uppercase();
        let event = parts[3].to_uppercase();
        let pid = parse_kv_u32(line, "pid").unwrap_or(0);
        let tid = parse_kv_u32(line, "tid").unwrap_or(1);
        let priority = parse_kv_u32(line, "prio").unwrap_or(10);
        let target_pid = parse_kv_u32(line, "target_pid").or_else(|| parse_kv_u32(line, "spid"));

        if let Some(name) = parse_kv_str(line, "name") {
            if pid > 0 {
                pid_names.insert(pid, name);
            }
        }
        let process_name = parse_kv_str(line, "name")
            .or_else(|| pid_names.get(&pid).cloned())
            .unwrap_or_else(|| format!("pid_{}", pid));

        let detail = parts[4..].join(" ");
        events.push(TraceEvent {
            timestamp_us,
            cpu,
            class,
            event,
            pid,
            tid,
            priority,
            process_name,
            target_pid,
            detail,
        });
    }

    // Second pass to normalize process names
    for ev in &mut events {
        if ev.process_name.starts_with("pid_") {
            if let Some(name) = pid_names.get(&ev.pid) {
                ev.process_name = name.clone();
            }
        }
    }

    let min_ts = events.first().map(|e| e.timestamp_us).unwrap_or(0.0);
    let max_ts = events.last().map(|e| e.timestamp_us).unwrap_or(0.0);
    let duration_us = (max_ts - min_ts).max(1.0);

    // Track per-thread state & metrics
    struct RunningState {
        pid: u32,
        tid: u32,
        name: String,
        prio: u32,
        last_running_start: Option<f64>,
        last_ready_start: Option<f64>,
        last_ipc_start: Option<(f64, u32)>,
        running_us: f64,
        wait_samples: Vec<f64>,
        ipc_calls: usize,
        ipc_max_us: f64,
    }

    let mut thread_map: HashMap<String, RunningState> = HashMap::new();
    let mut cpu_active_thread: HashMap<u32, (String, u32, f64)> = HashMap::new();
    let mut ipc_agg: HashMap<(String, String), (usize, f64, f64)> = HashMap::new();
    let mut priority_inversions: Vec<PriorityInversionAlert> = Vec::new();
    let mut blocked_high_prio: HashMap<String, (u32, f64, Option<u32>)> = HashMap::new();

    for ev in &events {
        let key = format!("{}:{}", ev.pid, ev.tid);
        {
            let entry = thread_map.entry(key.clone()).or_insert_with(|| RunningState {
                pid: ev.pid,
                tid: ev.tid,
                name: ev.process_name.clone(),
                prio: ev.priority,
                last_running_start: None,
                last_ready_start: None,
                last_ipc_start: None,
                running_us: 0.0,
                wait_samples: Vec::new(),
                ipc_calls: 0,
                ipc_max_us: 0.0,
            });
            entry.prio = ev.priority;
            if !ev.process_name.starts_with("pid_") {
                entry.name = ev.process_name.clone();
            }
        }

        match ev.event.as_str() {
            "THREADY" | "READY" => {
                if let Some(entry) = thread_map.get_mut(&key) {
                    if let Some(start) = entry.last_running_start.take() {
                        entry.running_us += (ev.timestamp_us - start).max(0.0);
                    }
                    entry.last_ready_start = Some(ev.timestamp_us);
                }
            }
            "THRUNNING" | "RUNNING" => {
                // Close previous thread running on this CPU
                if let Some((prev_key, prev_prio, _)) = cpu_active_thread.get(&ev.cpu).cloned() {
                    if prev_key != key {
                        if let Some(prev) = thread_map.get_mut(&prev_key) {
                            if let Some(s) = prev.last_running_start.take() {
                                prev.running_us += (ev.timestamp_us - s).max(0.0);
                            }
                        }
                    }
                    // Detect priority inversion: a lower-priority thread runs while a higher-priority thread is blocked on mutex/reply
                    for (bkey, (bprio, bstart, _)) in &blocked_high_prio {
                        if *bprio > ev.priority && ev.priority > 0 && *bkey != key {
                            let dur = (ev.timestamp_us - *bstart).max(0.0);
                            if dur >= 50.0 {
                                let high_name = thread_map
                                    .get(bkey)
                                    .map(|t| format!("{} ({})", t.name, bkey))
                                    .unwrap_or_else(|| bkey.clone());
                                let blocker_name = format!("{} ({})", ev.process_name, key);
                                if !priority_inversions.iter().any(|p| p.high_prio_thread == high_name && p.blocker_thread == blocker_name) {
                                    priority_inversions.push(PriorityInversionAlert {
                                        timestamp_us: ev.timestamp_us,
                                        high_prio_thread: high_name,
                                        high_prio: *bprio,
                                        blocker_thread: blocker_name,
                                        blocker_prio: ev.priority,
                                        duration_us: dur,
                                        explanation: format!(
                                            "High-priority thread (prio {}) remained blocked while lower-priority thread (prio {}) executed on CPU {} (prev prio {}). Enable QNX priority inheritance (PTHREAD_PRIO_INHERIT / _NTO_CHF_FIXED_PRIORITY=0).",
                                            bprio, ev.priority, ev.cpu, prev_prio
                                        ),
                                    });
                                }
                            }
                        }
                    }
                }

                blocked_high_prio.remove(&key);
                if let Some(entry) = thread_map.get_mut(&key) {
                    if let Some(r_start) = entry.last_ready_start.take() {
                        entry.wait_samples.push((ev.timestamp_us - r_start).max(0.0));
                    }
                    entry.last_running_start = Some(ev.timestamp_us);
                }
                cpu_active_thread.insert(ev.cpu, (key.clone(), ev.priority, ev.timestamp_us));
            }
            "THMUTEX" | "THSEND" | "THREPLY" | "THCONDVAR" => {
                if let Some(entry) = thread_map.get_mut(&key) {
                    if let Some(start) = entry.last_running_start.take() {
                        entry.running_us += (ev.timestamp_us - start).max(0.0);
                    }
                }
                if ev.priority >= 25 {
                    blocked_high_prio.insert(key.clone(), (ev.priority, ev.timestamp_us, ev.target_pid));
                }
            }
            "MSG_SENDV" | "MSG_SEND" | "SEND_MESSAGE" => {
                let tpid = ev.target_pid.unwrap_or(0);
                if let Some(entry) = thread_map.get_mut(&key) {
                    entry.last_ipc_start = Some((ev.timestamp_us, tpid));
                    entry.ipc_calls += 1;
                }
            }
            "MSG_REPLYV" | "MSG_REPLY" | "REPLY_MESSAGE" => {
                let pending = thread_map.get_mut(&key).and_then(|e| {
                    e.last_ipc_start.take().map(|(s, t)| (s, t, e.name.clone()))
                });
                if let Some((start_ts, tpid, from_name)) = pending {
                    let rtt = (ev.timestamp_us - start_ts).max(0.0);
                    if let Some(entry) = thread_map.get_mut(&key) {
                        if rtt > entry.ipc_max_us {
                            entry.ipc_max_us = rtt;
                        }
                    }
                    let to_name = pid_names
                        .get(&tpid)
                        .cloned()
                        .unwrap_or_else(|| format!("pid_{}", tpid));
                    let agg = ipc_agg.entry((from_name, to_name)).or_insert((0, 0.0, 0.0));
                    agg.0 += 1;
                    agg.1 += rtt;
                    if rtt > agg.2 {
                        agg.2 = rtt;
                    }
                } else if let Some(client_pid) = ev.target_pid {
                    let client_key = format!("{}:1", client_pid);
                    if let Some(client) = thread_map.get_mut(&client_key) {
                        if let Some((start_ts, _)) = client.last_ipc_start.take() {
                            let rtt = (ev.timestamp_us - start_ts).max(0.0);
                            if rtt > client.ipc_max_us {
                                client.ipc_max_us = rtt;
                            }
                            let from_name = client.name.clone();
                            let to_name = ev.process_name.clone();
                            let agg = ipc_agg.entry((from_name, to_name)).or_insert((0, 0.0, 0.0));
                            agg.0 += 1;
                            agg.1 += rtt;
                            if rtt > agg.2 {
                                agg.2 = rtt;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // Flush any threads still running at end of trace
    for st in thread_map.values_mut() {
        if let Some(start) = st.last_running_start.take() {
            st.running_us += (max_ts - start).max(0.0);
        }
    }

    let mut threads: Vec<ThreadStats> = thread_map
        .into_iter()
        .map(|(key, st)| {
            let max_wait = st.wait_samples.iter().copied().fold(0.0_f64, f64::max);
            let avg_wait = if st.wait_samples.is_empty() {
                0.0
            } else {
                st.wait_samples.iter().sum::<f64>() / st.wait_samples.len() as f64
            };
            let cpu_pct = ((st.running_us / duration_us) * 100.0).min(100.0);
            ThreadStats {
                key,
                pid: st.pid,
                tid: st.tid,
                process_name: st.name,
                priority: st.prio,
                running_us: st.running_us,
                ready_wait_max_us: max_wait,
                ready_wait_avg_us: avg_wait,
                ipc_calls: st.ipc_calls,
                ipc_max_us: st.ipc_max_us,
                cpu_pct,
            }
        })
        .collect();

    threads.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.pid.cmp(&b.pid)));

    let mut ipc_edges: Vec<IpcEdge> = ipc_agg
        .into_iter()
        .map(|((from_process, to_process), (calls, total, max_rtt))| IpcEdge {
            from_process,
            to_process,
            calls,
            avg_rtt_us: if calls > 0 { total / calls as f64 } else { 0.0 },
            max_rtt_us: max_rtt,
        })
        .collect();
    ipc_edges.sort_by(|a, b| b.calls.cmp(&a.calls));

    let mut health: i32 = 100;
    health -= (priority_inversions.len() as i32) * 25;
    for t in &threads {
        if t.ready_wait_max_us > 500.0 && t.priority >= 30 {
            health -= 10;
        }
    }

    TraceAnalysis {
        total_events: events.len(),
        duration_us,
        cpu_count: max_cpu + 1,
        threads,
        ipc_edges,
        priority_inversions,
        events_preview: events,
        health_score: health.clamp(0, 100) as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipc_and_detects_priority_inversion() {
        let trace = r#"
t:0us CPU:00 THREAD THRUNNING pid=100 tid=1 prio=50 name=safety_ctrl
t:50us CPU:00 COMM MSG_SENDV pid=100 tid=1 prio=50 target_pid=200 name=safety_ctrl
t:60us CPU:00 THREAD THMUTEX pid=100 tid=1 prio=50 name=safety_ctrl
t:180us CPU:00 THREAD THRUNNING pid=300 tid=1 prio=12 name=telemetry_bg
t:320us CPU:00 COMM MSG_REPLYV pid=200 tid=1 prio=30 target_pid=100 name=sensor_resmgr
t:340us CPU:00 THREAD THREADY pid=100 tid=1 prio=50 name=safety_ctrl
t:380us CPU:00 THREAD THRUNNING pid=100 tid=1 prio=50 name=safety_ctrl
"#;
        let res = analyze_trace(trace);
        assert_eq!(res.total_events, 7);
        assert_eq!(res.ipc_edges.len(), 1);
        assert_eq!(res.ipc_edges[0].from_process, "safety_ctrl");
        assert_eq!(res.ipc_edges[0].to_process, "sensor_resmgr");
        assert!(!res.priority_inversions.is_empty());
        assert!(res.health_score < 80);
    }

    #[test]
    fn decodes_binary_qnx_kev_header_and_events() {
        let mut kev = b"TRACE_HEADER_BEGIN\nTRACE_SYSNAME::QNX\nTRACE_CYCLES_PER_SEC::1000000\nTRACE_HEADER_END\n".to_vec();
        // Record 1: CPU 0, class 4 (THREAD), event 1 (THRUNNING), t=100us, pid=4098, tid=1, prio=55
        let hdr1: u32 = (0 << 24) | (4 << 10) | 1;
        kev.extend_from_slice(&hdr1.to_le_bytes());
        kev.extend_from_slice(&100u32.to_le_bytes());
        kev.extend_from_slice(&4098u32.to_le_bytes());
        kev.extend_from_slice(&((55u32 << 16) | 1u32).to_le_bytes());
        // Record 2: CPU 0, class 4 (THREAD), event 2 (THREADY), t=250us, pid=4098, tid=1, prio=55
        let hdr2: u32 = (0 << 24) | (4 << 10) | 2;
        kev.extend_from_slice(&hdr2.to_le_bytes());
        kev.extend_from_slice(&250u32.to_le_bytes());
        kev.extend_from_slice(&4098u32.to_le_bytes());
        kev.extend_from_slice(&((55u32 << 16) | 1u32).to_le_bytes());

        let decoded = decode_kev_bytes(&kev).expect("should decode binary .kev");
        assert!(decoded.contains("THRUNNING"));
        let analysis = analyze_trace(&decoded);
        assert_eq!(analysis.total_events, 2);
        assert_eq!(analysis.threads[0].pid, 4098);
        assert_eq!(analysis.threads[0].priority, 55);
    }
}

import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FileCode2,
  Gauge,
  Layers,
  Shield,
  ShieldCheck,
  Sparkles,
  Terminal,
  Upload,
  Wrench,
} from 'lucide-react';
import {
  ApsPartitionInput,
  PRESETS,
  analyzeIfsLocal,
  analyzeTraceLocal,
  auditSecpolLocal,
  scaffoldLocal,
  simulateApsLocal,
  TraceAnalysis,
} from './engine';

type Tab = 'trace' | 'ifs' | 'secpol' | 'aps' | 'scaffold';

const THREAD_COLORS = ['#22d3ee', '#818cf8', '#10b981', '#f59e0b', '#f472b6', '#38bdf8'];

function scoreClass(score: number): string {
  if (score >= 85) return 'score-good';
  if (score >= 55) return 'score-warn';
  return 'score-bad';
}

function TraceTimelineSvg({ analysis }: { analysis: TraceAnalysis }) {
  const width = 820;
  const rowH = 38;
  const leftPad = 145;
  const rightPad = 24;
  const topPad = 26;
  const plotW = width - leftPad - rightPad;

  const cpus = Array.from({ length: Math.max(1, analysis.cpu_count) }, (_, i) => i);
  const height = topPad + cpus.length * rowH + 34;

  const minTs = analysis.events_preview[0]?.timestamp_us ?? 0;
  const dur = Math.max(1, analysis.duration_us);
  const xFor = (ts: number) => leftPad + ((ts - minTs) / dur) * plotW;

  const uniqueNames = Array.from(new Set(analysis.threads.map((t) => t.process_name)));
  const colorFor = (name: string) => THREAD_COLORS[uniqueNames.indexOf(name) % THREAD_COLORS.length];

  return (
    <div style={{ overflowX: 'auto' }}>
      <svg viewBox={`0 0 ${width} ${height}`} style={{ width: '100%', minWidth: 640, display: 'block' }}>
        <rect x={0} y={0} width={width} height={height} fill="#04070d" rx={10} />

        {/* Time gridlines */}
        {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
          const x = leftPad + frac * plotW;
          const label = `${Math.round(minTs + frac * dur)} µs`;
          return (
            <g key={frac}>
              <line x1={x} y1={topPad - 6} x2={x} y2={height - 22} stroke="#1e293b" strokeDasharray="3 3" />
              <text x={x} y={16} fill="#64748b" fontSize={10} fontFamily="JetBrains Mono" textAnchor="middle">
                {label}
              </text>
            </g>
          );
        })}

        {/* CPU Lanes */}
        {cpus.map((cpu) => {
          const y = topPad + cpu * rowH;
          return (
            <g key={cpu}>
              <rect x={leftPad} y={y + 4} width={plotW} height={rowH - 8} fill="#0b1120" rx={6} />
              <text x={14} y={y + rowH / 2 + 4} fill="#94a3b8" fontSize={12} fontFamily="JetBrains Mono" fontWeight={600}>
                CPU 0{cpu} (SMP)
              </text>
            </g>
          );
        })}

        {/* Execution Spans */}
        {analysis.spans.map((sp, i) => {
          const x1 = xFor(sp.start_us);
          const x2 = xFor(sp.end_us);
          const w = Math.max(4, x2 - x1);
          const y = topPad + sp.cpu * rowH + 6;
          const fill = colorFor(sp.process_name);
          return (
            <g key={i}>
              <rect x={x1} y={y} width={w} height={rowH - 12} rx={5} fill={fill} fillOpacity={0.82}>
                <title>{`${sp.process_name} (prio ${sp.priority}) | ${sp.start_us}–${sp.end_us} µs (${Math.round(sp.end_us - sp.start_us)} µs)`}</title>
              </rect>
              {w > 54 && (
                <text
                  x={x1 + 6}
                  y={y + 16}
                  fill="#030712"
                  fontSize={10}
                  fontWeight={700}
                  fontFamily="JetBrains Mono"
                >
                  {sp.process_name.slice(0, Math.floor(w / 7))}
                </text>
              )}
            </g>
          );
        })}

        {/* Priority Inversion Hazard Markers */}
        {analysis.priority_inversions.map((inv, idx) => {
          const x = xFor(inv.timestamp_us);
          return (
            <g key={idx}>
              <line x1={x} y1={topPad} x2={x} y2={height - 22} stroke="#f43f5e" strokeWidth={2} />
              <circle cx={x} cy={topPad} r={4.5} fill="#f43f5e" />
            </g>
          );
        })}

        {/* Legend */}
        <g transform={`translate(${leftPad}, ${height - 10})`}>
          {uniqueNames.map((name, idx) => (
            <g key={name} transform={`translate(${idx * 135}, 0)`}>
              <rect x={0} y={-9} width={10} height={10} rx={2} fill={colorFor(name)} />
              <text x={15} y={0} fill="#94a3b8" fontSize={10.5} fontFamily="JetBrains Mono">
                {name}
              </text>
            </g>
          ))}
        </g>
      </svg>
    </div>
  );
}

function IpcGraphSvg({ analysis }: { analysis: TraceAnalysis }) {
  if (analysis.ipc_edges.length === 0) {
    return (
      <div style={{ color: '#94a3b8', fontSize: 13, fontFamily: 'JetBrains Mono' }}>
        No MsgSend → MsgReply IPC edges detected in this trace.
      </div>
    );
  }
  const nodes = Array.from(
    new Set(analysis.ipc_edges.flatMap((e) => [e.from_process, e.to_process])),
  );
  const w = 680;
  const h = Math.max(130, 56 + analysis.ipc_edges.length * 52);

  return (
    <svg viewBox={`0 0 ${w} ${h}`} style={{ width: '100%', display: 'block' }}>
      <defs>
        <marker id="arrow-cyan" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#22d3ee" />
        </marker>
      </defs>
      <rect x={0} y={0} width={w} height={h} fill="#04070d" rx={10} />
      {analysis.ipc_edges.map((edge, i) => {
        const y = 44 + i * 52;
        const slow = edge.max_rtt_us > 250;
        return (
          <g key={i}>
            <rect x={20} y={y - 16} width={150} height={32} rx={8} fill="#121a2b" stroke="#22d3ee" />
            <text x={95} y={y + 4} fill="#e2e8f0" fontSize={12} fontFamily="JetBrains Mono" textAnchor="middle">
              {edge.from_process}
            </text>

            <line
              x1={174}
              y1={y}
              x2={486}
              y2={y}
              stroke={slow ? '#f59e0b' : '#22d3ee'}
              strokeWidth={2}
              markerEnd="url(#arrow-cyan)"
            />
            <rect x={242} y={y - 13} width={186} height={24} rx={12} fill="#0d1320" stroke={slow ? '#f59e0b' : '#334155'} />
            <text x={335} y={y + 3} fill={slow ? '#fcd34d' : '#67e8f9'} fontSize={10.5} fontFamily="JetBrains Mono" textAnchor="middle">
              {`${edge.calls}x MsgSend | avg ${edge.avg_rtt_us.toFixed(0)}µs`}
            </text>

            <rect x={494} y={y - 16} width={166} height={32} rx={8} fill="#121a2b" stroke="#818cf8" />
            <text x={577} y={y + 4} fill="#e2e8f0" fontSize={12} fontFamily="JetBrains Mono" textAnchor="middle">
              {edge.to_process}
            </text>
          </g>
        );
      })}
      <text x={20} y={h - 10} fill="#64748b" fontSize={10} fontFamily="JetBrains Mono">
        {`Discovered ${nodes.length} QNX processes participating in synchronous MsgSend/MsgReply IPC`}
      </text>
    </svg>
  );
}

export default function App() {
  const [tab, setTab] = useState<Tab>('trace');
  const [backendLive, setBackendLive] = useState(false);

  const [traceInput, setTraceInput] = useState(PRESETS.inversionTrace);
  const [ifsInput, setIfsInput] = useState(PRESETS.legacyIfs);
  const [secpolInput, setSecpolInput] = useState(PRESETS.permissiveSecpol);

  const [scaffoldTpl, setScaffoldTpl] = useState('resmgr');
  const [scaffoldName, setScaffoldName] = useState('lidar_sensor');
  const [selectedFileIdx, setSelectedFileIdx] = useState(0);
  const [copiedMsg, setCopiedMsg] = useState('');
  const [apsParts, setApsParts] = useState<ApsPartitionInput[]>([
    { name: 'safety_brake', budget_pct: 40, critical_ms: 15, demand_pct: 36, is_safety_critical: true },
    { name: 'lidar_perception', budget_pct: 35, critical_ms: 10, demand_pct: 32, is_safety_critical: true },
    { name: 'ota_infotainment', budget_pct: 25, critical_ms: 0, demand_pct: 140, is_safety_critical: false },
  ]);

  useEffect(() => {
    fetch('http://127.0.0.1:8787/api/health')
      .then((r) => (r.ok ? setBackendLive(true) : setBackendLive(false)))
      .catch(() => setBackendLive(false));
  }, []);

  const traceAnalysis = useMemo(() => analyzeTraceLocal(traceInput), [traceInput]);
  const ifsAnalysis = useMemo(() => analyzeIfsLocal(ifsInput), [ifsInput]);
  const secpolAudit = useMemo(() => auditSecpolLocal(secpolInput), [secpolInput]);
  const apsSim = useMemo(() => simulateApsLocal(apsParts), [apsParts]);
  const scaffoldFiles = useMemo(() => scaffoldLocal(scaffoldTpl, scaffoldName), [scaffoldTpl, scaffoldName]);

  const activeFile = scaffoldFiles[selectedFileIdx] ?? scaffoldFiles[0];

  const copyText = (text: string, label: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedMsg(label);
    setTimeout(() => setCopiedMsg(''), 1800);
  };

  const downloadText = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleFileUpload = (setter: (val: string) => void) => (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    file.text().then((txt) => setter(txt));
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">QS</div>
          <div>
            <h1>
              QScope Studio <span className="badge-qnx">QNX 8.0 Host Tool</span>
            </h1>
            <p>Real-Time Kernel Trace Profiler, IFS Migration Linter &amp; SecPol Least-Privilege Auditor</p>
          </div>
        </div>
        <div className="topbar-actions">
          <span className="pill-status">
            <span className="dot" />
            {backendLive ? 'Rust CLI Daemon Connected (:8787)' : 'Standalone Browser Engine (QNX 8.0)'}
          </span>
          <a className="btn btn-primary" href="./codelab/index.html">
            <BookOpen size={15} />
            QNX 8.0 Codelab
          </a>
          <a className="btn" href="https://github.com/suptoo/qscope" target="_blank" rel="noreferrer">
            <Terminal size={15} />
            GitHub &amp; CLI
          </a>
        </div>
      </header>

      <nav className="nav-tabs">
        <button className={`tab-btn ${tab === 'trace' ? 'active' : ''}`} onClick={() => setTab('trace')}>
          <Activity size={16} />
          Kernel Trace Profiler
        </button>
        <button className={`tab-btn ${tab === 'ifs' ? 'active' : ''}`} onClick={() => setTab('ifs')}>
          <Layers size={16} />
          IFS Buildfile Analyzer
        </button>
        <button className={`tab-btn ${tab === 'secpol' ? 'active' : ''}`} onClick={() => setTab('secpol')}>
          <Shield size={16} />
          SecPol Auditor
        </button>
        <button className={`tab-btn ${tab === 'aps' ? 'active' : ''}`} onClick={() => setTab('aps')}>
          <Gauge size={16} />
          APS Scheduler Sim
        </button>
        <button className={`tab-btn ${tab === 'scaffold' ? 'active' : ''}`} onClick={() => setTab('scaffold')}>
          <Wrench size={16} />
          QNX 8.0 Scaffolder
        </button>
      </nav>

      {/* TAB 1: KERNEL TRACE PROFILER */}
      {tab === 'trace' && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label">Real-Time Health</div>
              <div className={`kpi-value ${scoreClass(traceAnalysis.health_score)}`}>
                {traceAnalysis.health_score}/100
              </div>
              <div className="kpi-sub">Deterministic scheduling score</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Priority Inversions</div>
              <div className={`kpi-value ${traceAnalysis.priority_inversions.length ? 'score-bad' : 'score-good'}`}>
                {traceAnalysis.priority_inversions.length}
              </div>
              <div className="kpi-sub">High-prio threads blocked by lower prio</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Trace Window</div>
              <div className="kpi-value">{(traceAnalysis.duration_us / 1000).toFixed(2)} ms</div>
              <div className="kpi-sub">{traceAnalysis.total_events} kernel events across {traceAnalysis.cpu_count} CPUs</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Native IPC Flows</div>
              <div className="kpi-value">{traceAnalysis.ipc_edges.length}</div>
              <div className="kpi-sub">MsgSend → MsgReply pairs tracked</div>
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <div className="panel-title">
                <Cpu size={15} color="#22d3ee" /> Multi-CPU Kernel Execution Swimlane (QNX 8.0 tracelogger)
              </div>
              <div className="preset-row">
                <button
                  className={`chip ${traceInput === PRESETS.inversionTrace ? 'active' : ''}`}
                  onClick={() => setTraceInput(PRESETS.inversionTrace)}
                >
                  Load Priority Inversion Trace
                </button>
                <button
                  className={`chip ${traceInput === PRESETS.healthyTrace ? 'active' : ''}`}
                  onClick={() => setTraceInput(PRESETS.healthyTrace)}
                >
                  Load Healthy RTOS Trace
                </button>
                <label className="chip" style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                  <Upload size={12} /> Upload .log
                  <input type="file" accept=".log,.txt" hidden onChange={handleFileUpload(setTraceInput)} />
                </label>
              </div>
            </div>
            <div className="panel-body">
              <TraceTimelineSvg analysis={traceAnalysis} />
            </div>
          </div>

          <div className="split-grid">
            <div className="panel">
              <div className="panel-header">
                <div className="panel-title">
                  <FileCode2 size={15} color="#818cf8" /> traceprinter Log Input
                </div>
                <span style={{ fontSize: 11, color: '#94a3b8', fontFamily: 'JetBrains Mono' }}>
                  tracelogger → traceprinter
                </span>
              </div>
              <textarea
                className="code-editor"
                value={traceInput}
                onChange={(e) => setTraceInput(e.target.value)}
                spellCheck={false}
              />
            </div>

            <div>
              {traceAnalysis.priority_inversions.length > 0 && (
                <div className="panel">
                  <div className="panel-header">
                    <div className="panel-title">
                      <AlertTriangle size={15} color="#f43f5e" /> Priority Inversion Alerts
                    </div>
                  </div>
                  <div className="panel-body diag-list">
                    {traceAnalysis.priority_inversions.map((inv, idx) => (
                      <div className="diag-item error" key={idx}>
                        <div className="diag-head">
                          <span className="sev-pill error">INVERSION</span>
                          <span>@ {inv.timestamp_us.toFixed(0)} µs</span>
                          <span>blocked {inv.duration_us.toFixed(0)} µs</span>
                        </div>
                        <div className="diag-msg">
                          <strong>{inv.high_prio_thread}</strong> (prio {inv.high_prio}) preempted/blocked while{' '}
                          <strong>{inv.blocker_thread}</strong> (prio {inv.blocker_prio}) executed.
                        </div>
                        <div className="diag-fix">{inv.explanation}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="panel">
                <div className="panel-header">
                  <div className="panel-title">
                    <Activity size={15} color="#22d3ee" /> Native QNX IPC Message-Passing Graph
                  </div>
                </div>
                <div className="panel-body">
                  <IpcGraphSvg analysis={traceAnalysis} />
                </div>
              </div>

              <div className="panel">
                <div className="panel-header">
                  <div className="panel-title">Thread Scheduling &amp; Latency Table</div>
                </div>
                <div className="panel-body" style={{ overflowX: 'auto' }}>
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Process (pid:tid)</th>
                        <th>Prio</th>
                        <th>Run (µs)</th>
                        <th>Max Wait (µs)</th>
                        <th>IPC Calls</th>
                        <th>CPU %</th>
                      </tr>
                    </thead>
                    <tbody>
                      {traceAnalysis.threads.map((t) => (
                        <tr key={t.key}>
                          <td>{t.process_name} ({t.key})</td>
                          <td>{t.priority}</td>
                          <td>{t.running_us.toFixed(1)}</td>
                          <td>{t.ready_wait_max_us.toFixed(1)}</td>
                          <td>{t.ipc_calls}</td>
                          <td>{t.cpu_pct.toFixed(1)}%</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        </>
      )}

      {/* TAB 2: IFS BUILDFILE ANALYZER */}
      {tab === 'ifs' && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label">QNX 8.0 Readiness</div>
              <div className={`kpi-value ${scoreClass(ifsAnalysis.qnx8_readiness_score)}`}>
                {ifsAnalysis.qnx8_readiness_score}/100
              </div>
              <div className="kpi-sub">Target arch: {ifsAnalysis.target_arch}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Security Posture</div>
              <div className={`kpi-value ${scoreClass(ifsAnalysis.security_score)}`}>
                {ifsAnalysis.security_score}/100
              </div>
              <div className="kpi-sub">{ifsAnalysis.has_secpol_push ? 'secpolpush enforced' : 'secpolpush missing'}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Network Manager</div>
              <div className={`kpi-value ${ifsAnalysis.has_io_sock ? 'score-good' : 'score-bad'}`} style={{ fontSize: 20 }}>
                {ifsAnalysis.has_io_sock ? 'QNX 8.0 io-sock' : ifsAnalysis.has_legacy_io_pkt ? 'Legacy io-pkt' : 'None'}
              </div>
              <div className="kpi-sub">QNX 8.0 replaces io-pkt with io-sock</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Kernel Tracing</div>
              <div className={`kpi-value ${ifsAnalysis.has_instrumented_kernel ? 'score-good' : 'score-warn'}`} style={{ fontSize: 20 }}>
                {ifsAnalysis.has_instrumented_kernel ? 'procnto-smp-instr' : 'Uninstrumented'}
              </div>
              <div className="kpi-sub">{ifsAnalysis.compressed ? '+compress enabled' : 'Uncompressed IFS'}</div>
            </div>
          </div>

          <div className="split-grid">
            <div className="panel">
              <div className="panel-header">
                <div className="panel-title">
                  <FileCode2 size={15} color="#22d3ee" /> mkifs Buildfile (.build)
                </div>
                <div className="preset-row">
                  <button
                    className={`chip ${ifsInput === PRESETS.legacyIfs ? 'active' : ''}`}
                    onClick={() => setIfsInput(PRESETS.legacyIfs)}
                  >
                    Legacy QNX 7.1
                  </button>
                  <button
                    className={`chip ${ifsInput === PRESETS.hardenedIfs ? 'active' : ''}`}
                    onClick={() => setIfsInput(PRESETS.hardenedIfs)}
                  >
                    Hardened QNX 8.0
                  </button>
                  <label className="chip" style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                    <Upload size={12} /> Upload .build
                    <input type="file" accept=".build,.txt" hidden onChange={handleFileUpload(setIfsInput)} />
                  </label>
                </div>
              </div>
              <textarea
                className="code-editor"
                style={{ minHeight: 460 }}
                value={ifsInput}
                onChange={(e) => setIfsInput(e.target.value)}
                spellCheck={false}
              />
            </div>

            <div>
              <div className="panel">
                <div className="panel-header">
                  <div className="panel-title">
                    Diagnostics ({ifsAnalysis.diagnostics.length})
                  </div>
                </div>
                <div className="panel-body diag-list">
                  {ifsAnalysis.diagnostics.length === 0 ? (
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#10b981', fontSize: 13 }}>
                      <CheckCircle2 size={16} /> Clean buildfile! Ready for QNX 8.0 mkifs.
                    </div>
                  ) : (
                    ifsAnalysis.diagnostics.map((d, i) => (
                      <div className={`diag-item ${d.severity}`} key={i}>
                        <div className="diag-head">
                          <span className={`sev-pill ${d.severity}`}>{d.severity}</span>
                          <span>{d.rule_id}</span>
                          <span>Line {d.line}</span>
                          <span style={{ color: '#94a3b8' }}>({d.category})</span>
                        </div>
                        <div className="diag-msg">{d.message}</div>
                        <div className="diag-fix">Fix: {d.suggestion}</div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              <div className="panel">
                <div className="panel-header">
                  <div className="panel-title">Startup Boot Sequence ({ifsAnalysis.boot_stages.length} stages)</div>
                </div>
                <div className="panel-body boot-flow">
                  {ifsAnalysis.boot_stages.map((s) => (
                    <div className="boot-node" key={s.order}>
                      <span>
                        <strong style={{ color: '#22d3ee' }}>#{s.order}</strong> {s.command}
                      </span>
                      <span
                        className={`sev-pill ${
                          s.uses_secpol ? 'info' : s.runs_as_root ? 'warning' : 'info'
                        }`}
                      >
                        {s.uses_secpol ? 'secpol' : s.runs_as_root ? 'root' : 'non-root'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </>
      )}

      {/* TAB 3: SECPOL AUDITOR */}
      {tab === 'secpol' && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label">Least-Privilege Score</div>
              <div className={`kpi-value ${scoreClass(secpolAudit.least_privilege_score)}`}>
                {secpolAudit.least_privilege_score}/100
              </div>
              <div className="kpi-sub">QNX 8.0 secpol compliance</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Security Types</div>
              <div className="kpi-value">{secpolAudit.types.length}</div>
              <div className="kpi-sub">Isolated process domains</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Policy Findings</div>
              <div className={`kpi-value ${secpolAudit.findings.length ? 'score-bad' : 'score-good'}`}>
                {secpolAudit.findings.length}
              </div>
              <div className="kpi-sub">Over-privileged rules detected</div>
            </div>
          </div>

          <div className="split-grid">
            <div className="panel">
              <div className="panel-header">
                <div className="panel-title">
                  <Shield size={15} color="#22d3ee" /> QNX 8.0 Policy File (.secpol)
                </div>
                <div className="preset-row">
                  <button
                    className={`chip ${secpolInput === PRESETS.permissiveSecpol ? 'active' : ''}`}
                    onClick={() => setSecpolInput(PRESETS.permissiveSecpol)}
                  >
                    Permissive
                  </button>
                  <button
                    className={`chip ${secpolInput === PRESETS.hardenedSecpol ? 'active' : ''}`}
                    onClick={() => setSecpolInput(PRESETS.hardenedSecpol)}
                  >
                    Hardened
                  </button>
                  <button
                    className="btn btn-primary"
                    style={{ padding: '5px 10px', fontSize: 12 }}
                    onClick={() => setSecpolInput(secpolAudit.hardened_suggestion)}
                  >
                    <Sparkles size={13} /> Auto-Harden Policy
                  </button>
                  <button
                    className="chip"
                    style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}
                    onClick={() => downloadText('hardened-qnx8.secpol', secpolAudit.hardened_suggestion)}
                  >
                    <Download size={12} /> Export .secpol
                  </button>
                </div>
              </div>
              <textarea
                className="code-editor"
                style={{ minHeight: 400 }}
                value={secpolInput}
                onChange={(e) => setSecpolInput(e.target.value)}
                spellCheck={false}
              />
            </div>

            <div>
              <div className="panel">
                <div className="panel-header">
                  <div className="panel-title">Capability Matrix by Security Type</div>
                </div>
                <div className="panel-body">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Type</th>
                        <th>Risk</th>
                        <th>Abilities</th>
                        <th>Paths / Attach</th>
                      </tr>
                    </thead>
                    <tbody>
                      {secpolAudit.types.map((t) => (
                        <tr key={t.name}>
                          <td>{t.name}</td>
                          <td>
                            <span
                              className={`sev-pill ${
                                t.risk_level === 'high' ? 'error' : t.risk_level === 'medium' ? 'warning' : 'info'
                              }`}
                            >
                              {t.risk_level}
                            </span>
                          </td>
                          <td>{t.abilities.length}</td>
                          <td>{t.paths.join(', ') || '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="panel">
                <div className="panel-header">
                  <div className="panel-title">
                    <ShieldCheck size={15} color="#10b981" /> Audit Findings ({secpolAudit.findings.length})
                  </div>
                </div>
                <div className="panel-body diag-list">
                  {secpolAudit.findings.length === 0 ? (
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#10b981', fontSize: 13 }}>
                      <CheckCircle2 size={16} /> Policy adheres to QNX 8.0 least-privilege guidelines.
                    </div>
                  ) : (
                    secpolAudit.findings.map((f, idx) => (
                      <div className={`diag-item ${f.severity}`} key={idx}>
                        <div className="diag-head">
                          <span className={`sev-pill ${f.severity}`}>{f.severity}</span>
                          <span>{f.rule_id}</span>
                          <span>Line {f.line}</span>
                          <span style={{ color: '#94a3b8' }}>{f.subject_type}</span>
                        </div>
                        <div className="diag-msg">{f.message}</div>
                        <div className="diag-fix">Fix: {f.recommendation}</div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>
        </>
      )}

      {/* TAB 4: QNX 8.0 APS SCHEDULER SIMULATOR */}
      {tab === 'aps' && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label">Total CPU Demand</div>
              <div className={`kpi-value ${apsSim.overload ? 'score-warn' : 'score-good'}`}>
                {apsSim.total_demand_pct.toFixed(0)}%
              </div>
              <div className="kpi-sub">{apsSim.overload ? 'Overload — APS Guarantees Active' : 'Normal — Free-Time Sharing Active'}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">QNX 8.0 APS Safety</div>
              <div className="kpi-value score-good">
                {apsSim.partitions.filter((p) => p.aps_deadline_met).length}/{apsSim.partitions.length}
              </div>
              <div className="kpi-sub">Partitions meeting real-time budget</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Non-RTOS Fair Share</div>
              <div className={`kpi-value ${apsSim.partitions.some((p) => !p.fair_deadline_met) ? 'score-bad' : 'score-good'}`}>
                {apsSim.partitions.filter((p) => p.fair_deadline_met).length}/{apsSim.partitions.length}
              </div>
              <div className="kpi-sub">Without QNX Adaptive Partitioning</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Configured Budget Sum</div>
              <div className={`kpi-value ${apsSim.valid_config ? 'score-good' : 'score-bad'}`}>
                {apsSim.total_budget_pct.toFixed(0)}%
              </div>
              <div className="kpi-sub">Must equal 100% across APS partitions</div>
            </div>
          </div>

          <div className="split-grid">
            <div className="panel">
              <div className="panel-header">
                <div className="panel-title">
                  <Gauge size={15} color="#22d3ee" /> QNX 8.0 Adaptive Partitioning Controls
                </div>
                <div className="preset-row">
                  <button
                    className={`chip ${apsParts[2].demand_pct > 100 ? 'active' : ''}`}
                    onClick={() =>
                      setApsParts([
                        { name: 'safety_brake', budget_pct: 40, critical_ms: 15, demand_pct: 36, is_safety_critical: true },
                        { name: 'lidar_perception', budget_pct: 35, critical_ms: 10, demand_pct: 32, is_safety_critical: true },
                        { name: 'ota_infotainment', budget_pct: 25, critical_ms: 0, demand_pct: 140, is_safety_critical: false },
                      ])
                    }
                  >
                    Inject Runaway OTA Flood (140%)
                  </button>
                  <button
                    className={`chip ${apsParts[2].demand_pct <= 40 ? 'active' : ''}`}
                    onClick={() =>
                      setApsParts([
                        { name: 'safety_brake', budget_pct: 40, critical_ms: 15, demand_pct: 36, is_safety_critical: true },
                        { name: 'lidar_perception', budget_pct: 35, critical_ms: 10, demand_pct: 32, is_safety_critical: true },
                        { name: 'ota_infotainment', budget_pct: 25, critical_ms: 0, demand_pct: 20, is_safety_critical: false },
                      ])
                    }
                  >
                    Normal Load
                  </button>
                </div>
              </div>
              <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                {apsParts.map((part, idx) => {
                  const res = apsSim.partitions[idx];
                  return (
                    <div key={part.name} style={{ padding: 14, borderRadius: 10, background: '#121a2b', border: '1px solid #1e293b' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                        <strong style={{ fontFamily: 'JetBrains Mono', fontSize: 13 }}>
                          {part.name} {part.is_safety_critical ? '(Safety-Critical)' : '(Best-Effort)'}
                        </strong>
                        <span className={`sev-pill ${res.status === 'PROTECTED' || res.status === 'HEALTHY' ? 'info' : res.status === 'THROTTLED' ? 'warning' : 'error'}`}>
                          {res.status}
                        </span>
                      </div>
                      <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', fontSize: 12, fontFamily: 'JetBrains Mono', color: '#94a3b8', marginBottom: 10 }}>
                        <span>APS Budget: <strong style={{ color: '#22d3ee' }}>{part.budget_pct}%</strong></span>
                        <span>CPU Demand: <strong style={{ color: '#e2e8f0' }}>{part.demand_pct}%</strong></span>
                        <input
                          type="range"
                          min={0}
                          max={160}
                          value={part.demand_pct}
                          onChange={(e) => {
                            const val = Number(e.target.value);
                            setApsParts((prev) => prev.map((x, i) => (i === idx ? { ...x, demand_pct: val } : x)));
                          }}
                          style={{ flex: 1, minWidth: 120 }}
                        />
                      </div>
                      <div style={{ display: 'grid', gridTemplateColumns: '110px 1fr 56px', alignItems: 'center', gap: 8, marginBottom: 6, fontSize: 11.5, fontFamily: 'JetBrains Mono' }}>
                        <span style={{ color: '#10b981' }}>QNX 8.0 APS</span>
                        <div style={{ height: 10, background: '#04070d', borderRadius: 5, overflow: 'hidden' }}>
                          <div style={{ width: `${Math.min(100, res.granted_aps_pct)}%`, height: '100%', background: '#10b981' }} />
                        </div>
                        <span>{res.granted_aps_pct.toFixed(1)}%</span>
                      </div>
                      <div style={{ display: 'grid', gridTemplateColumns: '110px 1fr 56px', alignItems: 'center', gap: 8, fontSize: 11.5, fontFamily: 'JetBrains Mono' }}>
                        <span style={{ color: res.fair_deadline_met ? '#94a3b8' : '#f43f5e' }}>Non-RTOS OS</span>
                        <div style={{ height: 10, background: '#04070d', borderRadius: 5, overflow: 'hidden' }}>
                          <div style={{ width: `${Math.min(100, res.granted_fair_pct)}%`, height: '100%', background: res.fair_deadline_met ? '#64748b' : '#f43f5e' }} />
                        </div>
                        <span>{res.granted_fair_pct.toFixed(1)}%</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="panel">
              <div className="panel-header">
                <div className="panel-title">
                  <FileCode2 size={15} color="#818cf8" /> Generated QNX 8.0 APS C Code (&lt;sys/sched_aps.h&gt;)
                </div>
                <button
                  className="btn"
                  style={{ padding: '5px 10px', fontSize: 12 }}
                  onClick={() => copyText(apsSim.c_snippet, 'APS C code copied!')}
                >
                  <Copy size={13} /> {copiedMsg || 'Copy C Code'}
                </button>
              </div>
              <div className="panel-body">
                <pre className="code-preview">{apsSim.c_snippet}</pre>
              </div>
            </div>
          </div>
        </>
      )}

      {/* TAB 5: QNX 8.0 PROJECT SCAFFOLDER */}
      {tab === 'scaffold' && (
        <div className="panel">
          <div className="panel-header">
            <div className="panel-title">
              <Wrench size={15} color="#22d3ee" /> QNX SDP 8.0 Project Scaffolder
            </div>
            <div className="preset-row" style={{ alignItems: 'center' }}>
              <button
                className={`chip ${scaffoldTpl === 'resmgr' ? 'active' : ''}`}
                onClick={() => { setScaffoldTpl('resmgr'); setSelectedFileIdx(0); }}
              >
                Resource Manager (resmgr)
              </button>
              <button
                className={`chip ${scaffoldTpl === 'ipc-pair' ? 'active' : ''}`}
                onClick={() => { setScaffoldTpl('ipc-pair'); setSelectedFileIdx(0); }}
              >
                Native IPC Pair
              </button>
              <button
                className={`chip ${scaffoldTpl === 'realtime-sensor' ? 'active' : ''}`}
                onClick={() => { setScaffoldTpl('realtime-sensor'); setSelectedFileIdx(0); }}
              >
                100Hz Periodic Sensor
              </button>
              <input
                className="input-text"
                value={scaffoldName}
                onChange={(e) => setScaffoldName(e.target.value)}
                placeholder="app_name"
                aria-label="Project name"
              />
            </div>
          </div>
          <div className="panel-body">
            <div style={{ marginBottom: 14, display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
              <code style={{ fontFamily: 'JetBrains Mono', fontSize: 12.5, color: '#67e8f9' }}>
                $ qscope scaffold {scaffoldTpl} --name {scaffoldName || 'lidar_sensor'} --out ./{scaffoldName || 'lidar_sensor'}
              </code>
              <button
                className="btn"
                onClick={() =>
                  copyText(
                    `qscope scaffold ${scaffoldTpl} --name ${scaffoldName || 'lidar_sensor'} --out ./${scaffoldName || 'lidar_sensor'}`,
                    'CLI command copied!',
                  )
                }
              >
                <Copy size={14} /> {copiedMsg || 'Copy CLI Command'}
              </button>
            </div>

            <div className="scaffold-layout">
              <div>
                {scaffoldFiles.map((f, idx) => (
                  <button
                    key={f.path}
                    className={`file-item ${selectedFileIdx === idx ? 'active' : ''}`}
                    onClick={() => setSelectedFileIdx(idx)}
                  >
                    {f.path}
                  </button>
                ))}
              </div>
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <span style={{ fontFamily: 'JetBrains Mono', fontSize: 12, color: '#94a3b8' }}>
                    {activeFile?.path}
                  </span>
                  <button
                    className="btn"
                    style={{ padding: '5px 10px', fontSize: 12 }}
                    onClick={() => copyText(activeFile?.content ?? '', 'File copied!')}
                  >
                    <Copy size={13} /> Copy File
                  </button>
                </div>
                <pre className="code-preview">{activeFile?.content}</pre>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

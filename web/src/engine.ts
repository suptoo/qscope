export interface IfsDiagnostic {
  rule_id: string;
  severity: 'error' | 'warning' | 'info';
  line: number;
  category: string;
  message: string;
  suggestion: string;
}

export interface BootStage {
  order: number;
  line: number;
  command: string;
  stage_type: string;
  runs_as_root: boolean;
  uses_secpol: boolean;
}

export interface IfsAnalysis {
  target_arch: string;
  compressed: boolean;
  has_secpol_file: boolean;
  has_secpol_push: boolean;
  has_slogger2: boolean;
  has_io_sock: boolean;
  has_legacy_io_pkt: boolean;
  has_instrumented_kernel: boolean;
  entry_count: number;
  qnx8_readiness_score: number;
  security_score: number;
  boot_stages: BootStage[];
  diagnostics: IfsDiagnostic[];
}

export interface SecpolTypeSummary {
  name: string;
  risk_level: 'low' | 'medium' | 'high';
  abilities: string[];
  channels: string[];
  paths: string[];
}

export interface SecpolFinding {
  rule_id: string;
  severity: 'error' | 'warning' | 'info';
  line: number;
  subject_type: string;
  message: string;
  recommendation: string;
}

export interface SecpolAudit {
  least_privilege_score: number;
  types: SecpolTypeSummary[];
  findings: SecpolFinding[];
  hardened_suggestion: string;
}

export interface TraceEvent {
  timestamp_us: number;
  cpu: number;
  class: string;
  event: string;
  pid: number;
  tid: number;
  priority: number;
  process_name: string;
  target_pid?: number;
  detail: string;
}

export interface ThreadStats {
  key: string;
  pid: number;
  tid: number;
  process_name: string;
  priority: number;
  running_us: number;
  ready_wait_max_us: number;
  ready_wait_avg_us: number;
  ipc_calls: number;
  ipc_max_us: number;
  cpu_pct: number;
}

export interface IpcEdge {
  from_process: string;
  to_process: string;
  calls: number;
  avg_rtt_us: number;
  max_rtt_us: number;
}

export interface PriorityInversionAlert {
  timestamp_us: number;
  high_prio_thread: string;
  high_prio: number;
  blocker_thread: string;
  blocker_prio: number;
  duration_us: number;
  explanation: string;
}

export interface SwimlaneSpan {
  cpu: number;
  process_name: string;
  key: string;
  priority: number;
  start_us: number;
  end_us: number;
  state: 'running' | 'blocked';
}

export interface TraceAnalysis {
  total_events: number;
  duration_us: number;
  cpu_count: number;
  health_score: number;
  threads: ThreadStats[];
  ipc_edges: IpcEdge[];
  priority_inversions: PriorityInversionAlert[];
  events_preview: TraceEvent[];
  spans: SwimlaneSpan[];
}

export interface GeneratedFile {
  path: string;
  content: string;
}

export interface ApsPartitionInput {
  name: string;
  budget_pct: number;
  critical_ms: number;
  demand_pct: number;
  is_safety_critical: boolean;
}

export interface ApsPartitionResult {
  name: string;
  budget_pct: number;
  demand_pct: number;
  granted_aps_pct: number;
  granted_fair_pct: number;
  critical_ms: number;
  aps_deadline_met: boolean;
  fair_deadline_met: boolean;
  status: 'PROTECTED' | 'THROTTLED' | 'HEALTHY' | 'STARVED';
}

export interface ApsSimulation {
  total_budget_pct: number;
  total_demand_pct: number;
  overload: boolean;
  valid_config: boolean;
  partitions: ApsPartitionResult[];
  c_snippet: string;
}

export function simulateApsLocal(inputs: ApsPartitionInput[]): ApsSimulation {
  const total_budget_pct = inputs.reduce((s, p) => s + p.budget_pct, 0);
  const total_demand_pct = inputs.reduce((s, p) => s + p.demand_pct, 0);
  const overload = total_demand_pct > 100;
  const valid_config = Math.abs(total_budget_pct - 100) <= 0.5;

  const granted = inputs.map((p) => Math.min(p.demand_pct, p.budget_pct));
  const used = granted.reduce((a, b) => a + b, 0);
  const spare = Math.max(0, 100 - used);
  const unmet = inputs.map((p, i) => Math.max(0, p.demand_pct - granted[i]));
  const totalUnmet = unmet.reduce((a, b) => a + b, 0);

  if (spare > 0 && totalUnmet > 0) {
    unmet.forEach((u, i) => {
      granted[i] += Math.min(u, spare * (u / totalUnmet));
    });
  }

  const partitions: ApsPartitionResult[] = inputs.map((p, i) => {
    const gAps = granted[i];
    const gFair = total_demand_pct > 100 ? (p.demand_pct / total_demand_pct) * 100 : p.demand_pct;
    const req = Math.min(p.demand_pct, p.budget_pct);
    const apsMet = gAps + 0.01 >= req;
    const fairMet = gFair + 0.01 >= req;
    const status: ApsPartitionResult['status'] = !apsMet
      ? 'STARVED'
      : overload && p.is_safety_critical && !fairMet
      ? 'PROTECTED'
      : p.demand_pct > p.budget_pct && overload
      ? 'THROTTLED'
      : 'HEALTHY';
    return {
      name: p.name,
      budget_pct: p.budget_pct,
      demand_pct: p.demand_pct,
      granted_aps_pct: gAps,
      granted_fair_pct: gFair,
      critical_ms: p.critical_ms,
      aps_deadline_met: apsMet,
      fair_deadline_met: fairMet,
      status,
    };
  });

  const cLines = [
    '/* QNX 8.0 Adaptive Partitioning (APS) Setup — <sys/sched_aps.h> */',
    '#include <sys/sched_aps.h>',
    '#include <sys/neutrino.h>',
    '',
    'void configure_qnx8_aps(void) {',
    '    sched_aps_create_parms p;',
  ];
  for (const inp of inputs) {
    cLines.push(
      '    APS_INIT_DATA(&p);',
      `    p.name = "${inp.name}";`,
      `    p.budget_percent = ${Math.round(inp.budget_pct)};`,
      `    p.critical_budget_ms = ${Math.round(inp.critical_ms)};`,
      '    SchedCtl(SCHED_APS_CREATE_PARTITION, &p, sizeof(p));',
      '',
    );
  }
  cLines.push('}');

  return {
    total_budget_pct,
    total_demand_pct,
    overload,
    valid_config,
    partitions,
    c_snippet: cLines.join('\n'),
  };
}

export const PRESETS = {
  legacyIfs: `# Legacy QNX 7.1 x86_64 Buildfile (Needs Migration to QNX 8.0 + Security Hardening)
[virtual=x86_64,bios] boot = {
    startup-x86 -D8250
    PATH=/proc/boot:/bin procnto-smp -v
}

[+script] startup-script = {
    display_msg "Starting Legacy QNX 7.1 Image..."
    devc-con-hid -n4 &
    random -t &
    io-pkt-v6-hc -d e1000 &
    lidar_resmgr &
    adas_telemetry &
    [+session] ksh &
}

[perms=0777]
/proc/boot/lidar_resmgr = build/lidar_resmgr
/proc/boot/adas_telemetry = build/adas_telemetry
libc.so
io-pkt-v6-hc
devc-con-hid
random
ksh`,

  hardenedIfs: `# Hardened QNX 8.0 x86_64 QEMU Buildfile (io-sock + secpolpush + procnto-smp-instr)
[virtual=x86_64,bios +compress] boot = {
    startup-x86 -D8250
    PATH=/proc/boot:/bin LD_LIBRARY_PATH=/proc/boot:/lib procnto-smp-instr -v
}

[+script] startup-script = {
    display_msg "Booting Hardened QNX 8.0 Autonomous Telemetry Image..."
    secpolpush
    slogger2 &
    waitfor /dev/slog
    devc-ser8250 -e -b115200 &
    waitfor /dev/ser1
    on -T io_sock_t -u 100:100 io-sock -m pci &
    on -T lidar_sensor_t -u 200:200 /proc/boot/lidar_sensor &
    waitfor /dev/lidar_sensor
    on -T adas_ctrl_t -u 210:210 /proc/boot/adas_ctrl &
    reopen /dev/ser1
    [+session] ksh &
}

[type=link] /bin/sh=/proc/boot/ksh
[perms=0555]
/proc/boot/secpol.bin = build/secpol.bin
/proc/boot/lidar_sensor = build/lidar_sensor
/proc/boot/adas_ctrl = build/adas_ctrl
libc.so
libsecpol.so
libslog2.so
libsocket.so
slogger2
secpolpush
devc-ser8250
io-sock
tracelogger
ksh
pidin`,

  permissiveSecpol: `# Overly Permissive QNX Security Policy (Audit Demo)
type lidar_sensor_t;
type ota_agent_t;
type adas_ctrl_t;

allow lidar_sensor_t self:ability PROCMGR_AID_ROOT;
allow lidar_sensor_t self:ability PROCMGR_AID_MEM_PHYS;
allow_attach lidar_sensor_t /dev;

allow ota_agent_t *;
allow ota_agent_t self:ability PROCMGR_AID_SPAWN_SETUID;

allow adas_ctrl_t self:ability PROCMGR_AID_PATHSPACE;`,

  hardenedSecpol: `# Hardened Least-Privilege QNX 8.0 Security Policy
type lidar_sensor_t;
type adas_ctrl_t;
type io_sock_t;

allow_attach lidar_sensor_t /dev/lidar_sensor;
allow lidar_sensor_t self:ability nonroot;

allow_attach adas_ctrl_t /dev/adas_ctrl;
allow adas_ctrl_t self:ability nonroot;

allow io_sock_t self:ability nonroot;`,

  inversionTrace: `# QNX 8.0 traceprinter Kernel Trace Capture (Priority Inversion & IPC Contention)
# Captured via: tracelogger -s 2 -f /tmp/qnx8.kev && traceprinter -f /tmp/qnx8.kev
t:00000000us CPU:00 THREAD THRUNNING pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000045us CPU:00 COMM   MSG_SENDV pid=4098 tid=1 prio=55 target_pid=4104 name=brake_ctrl
t:00000055us CPU:00 THREAD THMUTEX   pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000070us CPU:00 THREAD THRUNNING pid=4104 tid=1 prio=30 name=lidar_sensor
t:00000110us CPU:01 THREAD THRUNNING pid=4120 tid=1 prio=14 name=ota_logger
t:00000140us CPU:00 THREAD THREADY   pid=4104 tid=1 prio=30 name=lidar_sensor
t:00000145us CPU:00 THREAD THRUNNING pid=4120 tid=2 prio=14 name=ota_logger
t:00000390us CPU:00 THREAD THRUNNING pid=4104 tid=1 prio=30 name=lidar_sensor
t:00000460us CPU:00 COMM   MSG_REPLYV pid=4104 tid=1 prio=30 target_pid=4098 name=lidar_sensor
t:00000475us CPU:00 THREAD THREADY   pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000510us CPU:00 THREAD THRUNNING pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000580us CPU:00 COMM   MSG_SENDV pid=4098 tid=1 prio=55 target_pid=4108 name=brake_ctrl
t:00000600us CPU:01 THREAD THRUNNING pid=4108 tid=1 prio=48 name=can_bus_drv
t:00000690us CPU:01 COMM   MSG_REPLYV pid=4108 tid=1 prio=48 target_pid=4098 name=can_bus_drv
t:00000705us CPU:00 THREAD THREADY   pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000720us CPU:00 THREAD THRUNNING pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000840us CPU:00 THREAD THREADY   pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000860us CPU:01 THREAD THRUNNING pid=4120 tid=1 prio=14 name=ota_logger
t:00001050us CPU:00 THREAD THRUNNING pid=4098 tid=1 prio=55 name=brake_ctrl
t:00001120us CPU:00 COMM   MSG_SENDV pid=4098 tid=1 prio=55 target_pid=4104 name=brake_ctrl
t:00001160us CPU:00 THREAD THRUNNING pid=4104 tid=1 prio=30 name=lidar_sensor
t:00001290us CPU:00 COMM   MSG_REPLYV pid=4104 tid=1 prio=30 target_pid=4098 name=lidar_sensor
t:00001310us CPU:00 THREAD THREADY   pid=4098 tid=1 prio=55 name=brake_ctrl
t:00001330us CPU:00 THREAD THRUNNING pid=4098 tid=1 prio=55 name=brake_ctrl
t:00001500us CPU:00 THREAD THREADY   pid=4098 tid=1 prio=55 name=brake_ctrl`,

  healthyTrace: `# QNX 8.0 traceprinter Kernel Trace Capture (Healthy RTOS with Priority Inheritance)
t:00000000us CPU:00 THREAD THRUNNING pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000040us CPU:00 COMM   MSG_SENDV pid=4098 tid=1 prio=55 target_pid=4104 name=brake_ctrl
t:00000050us CPU:00 THREAD THRUNNING pid=4104 tid=1 prio=55 name=lidar_sensor
t:00000115us CPU:00 COMM   MSG_REPLYV pid=4104 tid=1 prio=55 target_pid=4098 name=lidar_sensor
t:00000125us CPU:00 THREAD THREADY   pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000135us CPU:00 THREAD THRUNNING pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000210us CPU:00 COMM   MSG_SENDV pid=4098 tid=1 prio=55 target_pid=4108 name=brake_ctrl
t:00000220us CPU:01 THREAD THRUNNING pid=4108 tid=1 prio=55 name=can_bus_drv
t:00000280us CPU:01 COMM   MSG_REPLYV pid=4108 tid=1 prio=55 target_pid=4098 name=can_bus_drv
t:00000290us CPU:00 THREAD THREADY   pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000300us CPU:00 THREAD THRUNNING pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000420us CPU:00 THREAD THREADY   pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000430us CPU:01 THREAD THRUNNING pid=4120 tid=1 prio=14 name=ota_logger
t:00000700us CPU:00 THREAD THRUNNING pid=4098 tid=1 prio=55 name=brake_ctrl
t:00000800us CPU:00 THREAD THREADY   pid=4098 tid=1 prio=55 name=brake_ctrl`,
};

export function analyzeIfsLocal(content: string): IfsAnalysis {
  let target_arch = 'unknown';
  let compressed = false;
  let has_secpol_file = false;
  let has_secpol_push = false;
  let has_slogger2 = false;
  let has_io_sock = false;
  let has_legacy_io_pkt = false;
  let has_instrumented_kernel = false;
  let has_procnto = false;
  let has_startup = false;
  let has_procnto_secpol_flag = false;
  let has_waitfor_slog = false;
  let entry_count = 0;
  let in_script = false;
  let script_start_line = 1;
  const boot_stages: BootStage[] = [];
  const diagnostics: IfsDiagnostic[] = [];

  content.split(/\r?\n/).forEach((rawLine, idx) => {
    const line_no = idx + 1;
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) return;

    if (line.startsWith('[')) {
      if (line.includes('+compress')) compressed = true;
      if (line.includes('virtual=x86_64')) target_arch = 'x86_64';
      else if (line.includes('virtual=aarch64')) target_arch = 'aarch64le';
      else if (line.includes('virtual=armle')) target_arch = 'armle-v7';
      if (line.includes('+script')) {
        in_script = true;
        script_start_line = line_no;
      }
      if (line.includes('perms=0777') || line.includes('perms=777')) {
        diagnostics.push({
          rule_id: 'QNX-SEC-004',
          severity: 'error',
          line: line_no,
          category: 'security',
          message: 'World-writable permissions (0777) declared in IFS attribute block.',
          suggestion: 'Restrict executable permissions to perms=0755 or perms=0555 and data files to perms=0644.',
        });
      }
    }

    if (in_script && line === '}') {
      in_script = false;
      return;
    }

    if (line.includes('startup-')) has_startup = true;
    if (line.includes('procnto-smp-instr')) {
      has_procnto = true;
      has_instrumented_kernel = true;
      if (line.includes('-P') || line.includes('secpol')) has_procnto_secpol_flag = true;
    } else if (line.includes('procnto-')) {
      has_procnto = true;
      if (line.includes('-P') || line.includes('secpol')) has_procnto_secpol_flag = true;
    }

    if (line.includes('secpol.bin') || line.includes('/proc/boot/secpol') || line.includes('.secpol')) {
      has_secpol_file = true;
    }
    if (line.includes('io-pkt')) {
      has_legacy_io_pkt = true;
      diagnostics.push({
        rule_id: 'QNX8-MIG-001',
        severity: 'error',
        line: line_no,
        category: 'qnx8-migration',
        message: "Deprecated QNX 7.1 networking manager 'io-pkt' detected. QNX 8.0 replaces io-pkt with io-sock.",
        suggestion: "Replace io-pkt-* with 'io-sock -m pci -d <driver>' and include libsocket.so / mods-*.so from QNX SDP 8.0.",
      });
    }
    if (line.includes('io-sock')) has_io_sock = true;
    if (line.includes('slogger2')) has_slogger2 = true;
    if (line.includes('random') && line.includes('-t')) {
      diagnostics.push({
        rule_id: 'QNX8-MIG-002',
        severity: 'warning',
        line: line_no,
        category: 'qnx8-migration',
        message: "Legacy 'random -t' flag detected; verify QNX 8.0 entropy source options.",
        suggestion: "Use 'random -p' with appropriate secpol type or verify hardware RNG support on your target.",
      });
    }
    if (line.includes('devc-con-hid')) {
      diagnostics.push({
        rule_id: 'QNX8-MIG-003',
        severity: 'info',
        line: line_no,
        category: 'qnx8-migration',
        message: "Console driver 'devc-con-hid' found; for headless QEMU targets prefer 'devc-ser8250'.",
        suggestion: "Use 'devc-ser8250 -e -b115200' for deterministic serial console output in QEMU x86_64.",
      });
    }

    if (in_script) {
      if (
        line.startsWith('[') ||
        line.endsWith('{') ||
        line.startsWith('display_msg') ||
        line.startsWith('PROCMGR_') ||
        line.startsWith('reopen ') ||
        line.startsWith('PATH=') ||
        line.startsWith('SYSNAME=')
      ) {
        return;
      }
      if (line.includes('secpolpush')) has_secpol_push = true;
      if (line.includes('waitfor /dev/slog')) has_waitfor_slog = true;
      const uses_secpol = line.includes('-T ') || line.includes('secpolpush');
      const runs_non_root = line.includes('on -u') || line.includes('-U ');
      const runs_as_root = !runs_non_root && !uses_secpol;
      const stage_type = line.includes('secpolpush')
        ? 'security'
        : line.includes('slogger2')
        ? 'logging'
        : line.includes('io-sock') || line.includes('io-pkt') || line.includes('dhcpcd')
        ? 'network'
        : line.includes('devc-') || line.includes('devb-') || line.includes('pci-server')
        ? 'driver'
        : line.includes('waitfor')
        ? 'sync'
        : line.includes('tracelogger')
        ? 'profiling'
        : 'service';

      boot_stages.push({
        order: boot_stages.length + 1,
        line: line_no,
        command: line,
        stage_type,
        runs_as_root,
        uses_secpol,
      });

      if ((stage_type === 'service' || stage_type === 'network') && runs_as_root && !line.includes('sh') && !line.includes('ksh')) {
        const bin = line.split(/\s+/)[0] || line;
        diagnostics.push({
          rule_id: 'QNX-SEC-002',
          severity: 'warning',
          line: line_no,
          category: 'security',
          message: `Service '${bin}' launches without an explicit secpol type (-T) or non-root user (-U / on -u).`,
          suggestion: "Launch with 'on -T <type_t> -u <uid>:<gid> <binary>' to enforce QNX 8.0 least privilege.",
        });
      }
    } else if (!line.startsWith('[') && !line.startsWith('}')) {
      entry_count += 1;
    }
  });

  if (!compressed) {
    diagnostics.push({
      rule_id: 'QNX-OPT-001',
      severity: 'info',
      line: 1,
      category: 'optimization',
      message: "IFS image does not enable '+compress'.",
      suggestion: "Add '+compress' to the [virtual=...] header to reduce boot image footprint.",
    });
  }
  if (!has_procnto) {
    diagnostics.push({
      rule_id: 'QNX-BOOT-001',
      severity: 'error',
      line: 1,
      category: 'boot',
      message: "No QNX microkernel binary ('procnto-smp' or 'procnto-smp-instr') found.",
      suggestion: "Include 'PATH=/proc/boot:/bin procnto-smp-instr -v' in the bootstrap block.",
    });
  }
  if (!has_startup) {
    diagnostics.push({
      rule_id: 'QNX-BOOT-002',
      severity: 'warning',
      line: 1,
      category: 'boot',
      message: "No 'startup-*' bootloader binary detected.",
      suggestion: "Include 'startup-x86 -D8250' (QEMU x86_64) or 'startup-bcm2712' (Raspberry Pi 5).",
    });
  }
  if (!has_slogger2) {
    diagnostics.push({
      rule_id: 'QNX-OBS-001',
      severity: 'warning',
      line: script_start_line,
      category: 'observability',
      message: "System logger 'slogger2' is not started in startup-script.",
      suggestion: "Start 'slogger2 &' followed by 'waitfor /dev/slog' early in startup-script.",
    });
  } else if (!has_waitfor_slog) {
    diagnostics.push({
      rule_id: 'QNX-BOOT-003',
      severity: 'warning',
      line: script_start_line,
      category: 'boot',
      message: "'slogger2' started without 'waitfor /dev/slog' barrier.",
      suggestion: "Add 'waitfor /dev/slog' immediately after 'slogger2 &'.",
    });
  }
  if (!has_secpol_file && !has_secpol_push) {
    diagnostics.push({
      rule_id: 'QNX-SEC-001',
      severity: 'warning',
      line: script_start_line,
      category: 'security',
      message: 'No QNX 8.0 security policy (secpol.bin / secpolpush) configured.',
      suggestion: "Compile with 'secpolcompile', package /proc/boot/secpol.bin, and invoke 'secpolpush'.",
    });
  } else if (has_secpol_file && !has_secpol_push && !has_procnto_secpol_flag) {
    diagnostics.push({
      rule_id: 'QNX-SEC-003',
      severity: 'error',
      line: script_start_line,
      category: 'security',
      message: 'Security policy is packaged but neither secpolpush nor procnto -P is active.',
      suggestion: "Invoke 'secpolpush' early in startup-script.",
    });
  }
  if (!has_instrumented_kernel) {
    diagnostics.push({
      rule_id: 'QNX-PROF-001',
      severity: 'info',
      line: 1,
      category: 'profiling',
      message: "Non-instrumented kernel detected; 'tracelogger' requires 'procnto-smp-instr'.",
      suggestion: "Switch to 'procnto-smp-instr' for kernel trace profiling.",
    });
  }

  let readiness = 100;
  let security = 100;
  for (const d of diagnostics) {
    const p = d.severity === 'error' ? 22 : d.severity === 'warning' ? 10 : 3;
    readiness -= p;
    if (d.category === 'security') security -= p + 5;
  }

  return {
    target_arch,
    compressed,
    has_secpol_file,
    has_secpol_push,
    has_slogger2,
    has_io_sock,
    has_legacy_io_pkt,
    has_instrumented_kernel,
    entry_count,
    qnx8_readiness_score: Math.max(0, Math.min(100, readiness)),
    security_score: Math.max(0, Math.min(100, security)),
    boot_stages,
    diagnostics,
  };
}

export function auditSecpolLocal(content: string): SecpolAudit {
  const types: SecpolTypeSummary[] = [];
  const findings: SecpolFinding[] = [];
  let hasDrop = false;

  const getOrAdd = (name: string): SecpolTypeSummary => {
    let t = types.find((x) => x.name === name);
    if (!t) {
      t = { name, risk_level: 'low', abilities: [], channels: [], paths: [] };
      types.push(t);
    }
    return t;
  };

  content.split(/\r?\n/).forEach((rawLine, idx) => {
    const line_no = idx + 1;
    const clean = (rawLine.split('#')[0] || '').trim().replace(/;$/, '').trim();
    if (!clean) return;
    const tokens = clean.split(/\s+/);
    if (tokens[0] === 'type' && tokens[1]) {
      getOrAdd(tokens[1]);
    } else if (tokens[0] === 'allow' && tokens.length >= 3) {
      const subj = tokens[1];
      const target = tokens.slice(2).join(' ');
      const entry = getOrAdd(subj);
      if (target.includes('ability') || target.includes('PROCMGR_AID_')) entry.abilities.push(target);
      else if (target.includes('channel') || target.includes('attach')) entry.channels.push(target);
      else entry.paths.push(target);

      if (target.includes('nonroot')) hasDrop = true;

      if (target.includes('*') || target.includes('self:all') || target.includes('PROCMGR_AID_ALL')) {
        entry.risk_level = 'high';
        findings.push({
          rule_id: 'SECPOL-001',
          severity: 'error',
          line: line_no,
          subject_type: subj,
          message: `Wildcard or unrestricted allow rule '${target}' grants excessive privileges.`,
          recommendation: 'Replace wildcards with explicit QNX abilities (nonroot, priority) and named channel types.',
        });
      }
      if (target.includes('PROCMGR_AID_ROOT') || target.includes('ability root')) {
        entry.risk_level = 'high';
        findings.push({
          rule_id: 'SECPOL-002',
          severity: 'error',
          line: line_no,
          subject_type: subj,
          message: 'Grants root-equivalent ability to a non-system type.',
          recommendation: 'Scope to specific capabilities and drop root via secpol_transition_type().',
        });
      }
      if (target.includes('PROCMGR_AID_SPAWN_SETUID') || target.includes('setuid')) {
        if (entry.risk_level !== 'high') entry.risk_level = 'medium';
        findings.push({
          rule_id: 'SECPOL-003',
          severity: 'warning',
          line: line_no,
          subject_type: subj,
          message: 'Permits setuid/privilege elevation across process spawn boundaries.',
          recommendation: 'Restrict spawn_setuid to specific UID ranges or dedicated launcher types.',
        });
      }
      if (target.includes('PROCMGR_AID_MEM_PHYS') || target.includes('mem_phys')) {
        if (entry.risk_level === 'low') entry.risk_level = 'medium';
        findings.push({
          rule_id: 'SECPOL-004',
          severity: 'warning',
          line: line_no,
          subject_type: subj,
          message: 'Grants direct physical memory mapping (MEM_PHYS); restrict to hardware drivers.',
          recommendation: 'Isolate DMA/MMIO in a minimal driver type communicating via QNX message passing.',
        });
      }
      if (target.includes('PROCMGR_AID_PATHSPACE') && !target.includes('/')) {
        findings.push({
          rule_id: 'SECPOL-005',
          severity: 'warning',
          line: line_no,
          subject_type: subj,
          message: 'Unscoped pathspace ability allows attaching to arbitrary QNX paths.',
          recommendation: "Use 'allow_attach <type> /dev/<your_device>' to bind strictly to one path.",
        });
      }
    } else if (tokens[0] === 'allow_attach' && tokens.length >= 3) {
      const subj = tokens[1];
      const path = tokens[2];
      const entry = getOrAdd(subj);
      entry.paths.push(`attach:${path}`);
      if (path === '/' || path === '/dev' || path === '/dev/') {
        entry.risk_level = 'high';
        findings.push({
          rule_id: 'SECPOL-006',
          severity: 'error',
          line: line_no,
          subject_type: subj,
          message: `Overly broad allow_attach on '${path}'; can hijack system device paths.`,
          recommendation: "Restrict allow_attach to a leaf path such as '/dev/lidar_sensor'.",
        });
      }
    } else if (clean.includes('nonroot')) {
      hasDrop = true;
    }
  });

  if (types.length > 0 && !hasDrop && findings.length > 0) {
    findings.push({
      rule_id: 'SECPOL-007',
      severity: 'info',
      line: 1,
      subject_type: 'global',
      message: "No explicit non-root privilege drop ('nonroot') observed.",
      recommendation: "Pair secpol types with 'on -T <type> -u <uid>:<gid>' or secpol_transition_type().",
    });
  }

  let score = 100;
  for (const f of findings) {
    score -= f.severity === 'error' ? 24 : f.severity === 'warning' ? 12 : 4;
  }

  const hardenedLines = ['# Auto-hardened QNX 8.0 Security Policy generated by QScope'];
  for (const t of types) hardenedLines.push(`type ${t.name};`);
  hardenedLines.push('');
  for (const t of types) {
    const dev = t.name.replace(/_t$/, '');
    hardenedLines.push(`allow_attach ${t.name} /dev/${dev};`);
    hardenedLines.push(`allow ${t.name} self:ability nonroot;`);
    hardenedLines.push('');
  }

  return {
    least_privilege_score: Math.max(0, Math.min(100, score)),
    types,
    findings,
    hardened_suggestion: hardenedLines.join('\n').trim(),
  };
}

function parseKvNum(line: string, key: string): number | undefined {
  const m = line.match(new RegExp(`${key}=(0x[0-9a-fA-F]+|\\d+)`));
  if (!m) return undefined;
  return m[1].startsWith('0x') ? parseInt(m[1], 16) : parseInt(m[1], 10);
}

function parseKvStr(line: string, key: string): string | undefined {
  const m = line.match(new RegExp(`${key}=([^\\s,\\)\\]]+)`));
  return m ? m[1].replace(/^"|"$/g, '') : undefined;
}

function parseTsUs(tok: string): number | undefined {
  const clean = tok.replace(/^t:/, '').replace(/:$/, '');
  if (clean.endsWith('us')) return parseFloat(clean.slice(0, -2));
  if (clean.endsWith('ms')) return parseFloat(clean.slice(0, -2)) * 1000;
  if (clean.endsWith('ns')) return parseFloat(clean.slice(0, -2)) / 1000;
  const n = parseFloat(clean);
  return Number.isFinite(n) ? n : undefined;
}

export function analyzeTraceLocal(content: string): TraceAnalysis {
  const events: TraceEvent[] = [];
  const pidNames = new Map<number, string>();
  let maxCpu = 0;

  for (const raw of content.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith('--')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 4) continue;
    const ts = parseTsUs(parts[0]);
    if (ts === undefined) continue;
    const cpuMatch = parts[1].match(/(\d+)/);
    const cpu = cpuMatch ? parseInt(cpuMatch[1], 10) : 0;
    if (cpu > maxCpu) maxCpu = cpu;
    const pid = parseKvNum(line, 'pid') ?? 0;
    const tid = parseKvNum(line, 'tid') ?? 1;
    const priority = parseKvNum(line, 'prio') ?? 10;
    const target_pid = parseKvNum(line, 'target_pid') ?? parseKvNum(line, 'spid');
    const name = parseKvStr(line, 'name');
    if (name && pid > 0) pidNames.set(pid, name);
    events.push({
      timestamp_us: ts,
      cpu,
      class: parts[2].toUpperCase(),
      event: parts[3].toUpperCase(),
      pid,
      tid,
      priority,
      process_name: name ?? pidNames.get(pid) ?? `pid_${pid}`,
      target_pid,
      detail: parts.slice(4).join(' '),
    });
  }

  for (const ev of events) {
    if (ev.process_name.startsWith('pid_') && pidNames.has(ev.pid)) {
      ev.process_name = pidNames.get(ev.pid)!;
    }
  }

  const minTs = events[0]?.timestamp_us ?? 0;
  const maxTs = events[events.length - 1]?.timestamp_us ?? 0;
  const duration_us = Math.max(1, maxTs - minTs);

  interface State {
    pid: number;
    tid: number;
    name: string;
    prio: number;
    lastRun?: { ts: number; cpu: number };
    lastReady?: number;
    lastIpc?: { ts: number; targetPid: number };
    running_us: number;
    waits: number[];
    ipc_calls: number;
    ipc_max_us: number;
  }

  const map = new Map<string, State>();
  const cpuActive = new Map<number, { key: string; prio: number }>();
  const blockedHigh = new Map<string, { prio: number; ts: number }>();
  const ipcAgg = new Map<string, { from: string; to: string; calls: number; total: number; max: number }>();
  const priority_inversions: PriorityInversionAlert[] = [];
  const spans: SwimlaneSpan[] = [];

  for (const ev of events) {
    const key = `${ev.pid}:${ev.tid}`;
    let st = map.get(key);
    if (!st) {
      st = {
        pid: ev.pid,
        tid: ev.tid,
        name: ev.process_name,
        prio: ev.priority,
        running_us: 0,
        waits: [],
        ipc_calls: 0,
        ipc_max_us: 0,
      };
      map.set(key, st);
    }
    st.prio = ev.priority;
    if (!ev.process_name.startsWith('pid_')) st.name = ev.process_name;

    if (ev.event === 'THREADY' || ev.event === 'READY') {
      if (st.lastRun) {
        st.running_us += Math.max(0, ev.timestamp_us - st.lastRun.ts);
        spans.push({
          cpu: st.lastRun.cpu,
          process_name: st.name,
          key,
          priority: st.prio,
          start_us: st.lastRun.ts,
          end_us: ev.timestamp_us,
          state: 'running',
        });
        st.lastRun = undefined;
      }
      st.lastReady = ev.timestamp_us;
    } else if (ev.event === 'THRUNNING' || ev.event === 'RUNNING') {
      const prev = cpuActive.get(ev.cpu);
      if (prev && prev.key !== key) {
        const prevSt = map.get(prev.key);
        if (prevSt?.lastRun) {
          prevSt.running_us += Math.max(0, ev.timestamp_us - prevSt.lastRun.ts);
          spans.push({
            cpu: prevSt.lastRun.cpu,
            process_name: prevSt.name,
            key: prev.key,
            priority: prevSt.prio,
            start_us: prevSt.lastRun.ts,
            end_us: ev.timestamp_us,
            state: 'running',
          });
          prevSt.lastRun = undefined;
        }
      }
      for (const [bkey, binfo] of blockedHigh.entries()) {
        if (binfo.prio > ev.priority && ev.priority > 0 && bkey !== key) {
          const dur = Math.max(0, ev.timestamp_us - binfo.ts);
          if (dur >= 50) {
            const bSt = map.get(bkey);
            const highName = bSt ? `${bSt.name} (${bkey})` : bkey;
            const blockerName = `${ev.process_name} (${key})`;
            if (!priority_inversions.some((p) => p.high_prio_thread === highName && p.blocker_thread === blockerName)) {
              priority_inversions.push({
                timestamp_us: ev.timestamp_us,
                high_prio_thread: highName,
                high_prio: binfo.prio,
                blocker_thread: blockerName,
                blocker_prio: ev.priority,
                duration_us: dur,
                explanation: `High-priority thread (prio ${binfo.prio}) stayed blocked while lower-priority thread (prio ${ev.priority}) ran on CPU ${ev.cpu}. Enable PTHREAD_PRIO_INHERIT or avoid _NTO_CHF_FIXED_PRIORITY.`,
              });
            }
          }
        }
      }
      blockedHigh.delete(key);
      if (st.lastReady !== undefined) {
        st.waits.push(Math.max(0, ev.timestamp_us - st.lastReady));
        st.lastReady = undefined;
      }
      st.lastRun = { ts: ev.timestamp_us, cpu: ev.cpu };
      cpuActive.set(ev.cpu, { key, prio: ev.priority });
    } else if (['THMUTEX', 'THSEND', 'THREPLY', 'THCONDVAR'].includes(ev.event)) {
      if (st.lastRun) {
        st.running_us += Math.max(0, ev.timestamp_us - st.lastRun.ts);
        spans.push({
          cpu: st.lastRun.cpu,
          process_name: st.name,
          key,
          priority: st.prio,
          start_us: st.lastRun.ts,
          end_us: ev.timestamp_us,
          state: 'running',
        });
        st.lastRun = undefined;
      }
      if (ev.priority >= 25) blockedHigh.set(key, { prio: ev.priority, ts: ev.timestamp_us });
    } else if (['MSG_SENDV', 'MSG_SEND', 'SEND_MESSAGE'].includes(ev.event)) {
      st.lastIpc = { ts: ev.timestamp_us, targetPid: ev.target_pid ?? 0 };
      st.ipc_calls += 1;
    } else if (['MSG_REPLYV', 'MSG_REPLY', 'REPLY_MESSAGE'].includes(ev.event)) {
      if (ev.target_pid) {
        const client = map.get(`${ev.target_pid}:1`);
        if (client?.lastIpc) {
          const rtt = Math.max(0, ev.timestamp_us - client.lastIpc.ts);
          client.ipc_max_us = Math.max(client.ipc_max_us, rtt);
          const edgeKey = `${client.name}->${ev.process_name}`;
          const cur = ipcAgg.get(edgeKey) ?? { from: client.name, to: ev.process_name, calls: 0, total: 0, max: 0 };
          cur.calls += 1;
          cur.total += rtt;
          cur.max = Math.max(cur.max, rtt);
          ipcAgg.set(edgeKey, cur);
          client.lastIpc = undefined;
        }
      }
    }
  }

  for (const [key, st] of map.entries()) {
    if (st.lastRun) {
      st.running_us += Math.max(0, maxTs - st.lastRun.ts);
      spans.push({
        cpu: st.lastRun.cpu,
        process_name: st.name,
        key,
        priority: st.prio,
        start_us: st.lastRun.ts,
        end_us: maxTs,
        state: 'running',
      });
    }
  }

  const threads: ThreadStats[] = Array.from(map.entries())
    .map(([key, st]) => ({
      key,
      pid: st.pid,
      tid: st.tid,
      process_name: st.name,
      priority: st.prio,
      running_us: st.running_us,
      ready_wait_max_us: st.waits.length ? Math.max(...st.waits) : 0,
      ready_wait_avg_us: st.waits.length ? st.waits.reduce((a, b) => a + b, 0) / st.waits.length : 0,
      ipc_calls: st.ipc_calls,
      ipc_max_us: st.ipc_max_us,
      cpu_pct: Math.min(100, (st.running_us / duration_us) * 100),
    }))
    .sort((a, b) => b.priority - a.priority || a.pid - b.pid);

  const ipc_edges: IpcEdge[] = Array.from(ipcAgg.values()).map((e) => ({
    from_process: e.from,
    to_process: e.to,
    calls: e.calls,
    avg_rtt_us: e.total / e.calls,
    max_rtt_us: e.max,
  }));

  let health = 100 - priority_inversions.length * 25;
  for (const t of threads) {
    if (t.ready_wait_max_us > 500 && t.priority >= 30) health -= 10;
  }

  return {
    total_events: events.length,
    duration_us,
    cpu_count: maxCpu + 1,
    health_score: Math.max(0, Math.min(100, health)),
    threads,
    ipc_edges,
    priority_inversions,
    events_preview: events.slice(0, 120),
    spans,
  };
}

export function scaffoldLocal(template: string, rawName: string): GeneratedFile[] {
  const bin = rawName.replace(/[^a-zA-Z0-9_-]/g, '_') || 'lidar_sensor';
  if (template === 'ipc-pair') {
    return [
      {
        path: 'src/server.c',
        content: `/* ${bin} — QNX 8.0 Synchronous IPC Server */\n#include <stdio.h>\n#include <stdlib.h>\n#include <sys/neutrino.h>\n#include <sys/dispatch.h>\n\ntypedef struct { int seq; double value; } telemetry_msg_t;\n\nint main(void) {\n    name_attach_t *attach = name_attach(NULL, "${bin}_ipc", 0);\n    if (!attach) { perror("name_attach"); return EXIT_FAILURE; }\n    telemetry_msg_t msg;\n    while (1) {\n        int rcvid = MsgReceive(attach->chid, &msg, sizeof(msg), NULL);\n        if (rcvid <= 0) continue;\n        double ack = msg.value * 2.0;\n        MsgReply(rcvid, EOK, &ack, sizeof(ack));\n    }\n}\n`,
      },
      {
        path: 'src/client.c',
        content: `/* ${bin} — QNX 8.0 Synchronous IPC Client */\n#include <stdio.h>\n#include <stdlib.h>\n#include <sys/neutrino.h>\n#include <sys/dispatch.h>\n\ntypedef struct { int seq; double value; } telemetry_msg_t;\n\nint main(void) {\n    int coid = name_open("${bin}_ipc", 0);\n    if (coid == -1) { perror("name_open"); return EXIT_FAILURE; }\n    for (int i = 1; i <= 5; ++i) {\n        telemetry_msg_t req = { .seq = i, .value = 21.5 + i };\n        double resp = 0.0;\n        MsgSend(coid, &req, sizeof(req), &resp, sizeof(resp));\n        printf("seq=%d reply=%.2f\\n", i, resp);\n    }\n    name_close(coid);\n    return EXIT_SUCCESS;\n}\n`,
      },
      {
        path: 'Makefile',
        content: `ARCH ?= x86_64\nCC := qcc -Vgcc_nto$(ARCH)\nCFLAGS := -O2 -Wall -Wextra\n\nall: build/${bin}_server build/${bin}_client\n\nbuild/${bin}_server: src/server.c\n\t@mkdir -p build && $(CC) $(CFLAGS) $< -o $@\n\nbuild/${bin}_client: src/client.c\n\t@mkdir -p build && $(CC) $(CFLAGS) $< -o $@\n`,
      },
    ];
  }
  if (template === 'realtime-sensor') {
    return [
      {
        path: 'src/sensor_loop.c',
        content: `/* ${bin} — QNX 8.0 100Hz Deterministic Periodic Sensor Loop (SCHED_FIFO + SIGEV_PULSE) */\n#include <stdio.h>\n#include <time.h>\n#include <sched.h>\n#include <sys/neutrino.h>\n#include <sys/siginfo.h>\n\n#define SENSOR_PULSE (_PULSE_CODE_MINAVAIL + 1)\n\nint main(void) {\n    struct sched_param sp = { .sched_priority = 45 };\n    sched_setscheduler(0, SCHED_FIFO, &sp);\n    int chid = ChannelCreate(_NTO_CHF_PRIVATE);\n    int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);\n    struct sigevent ev;\n    SIGEV_PULSE_INIT(&ev, coid, 45, SENSOR_PULSE, 0);\n    timer_t tid;\n    timer_create(CLOCK_MONOTONIC, &ev, &tid);\n    struct itimerspec its = { {0, 10000000}, {0, 10000000} };\n    timer_settime(tid, 0, &its, NULL);\n    struct _pulse p;\n    for (int i = 0; i < 100; ++i) {\n        MsgReceivePulse(chid, &p, sizeof(p), NULL);\n        printf("[${bin}] 100Hz tick=%d\\n", i);\n    }\n    return 0;\n}\n`,
      },
      {
        path: 'Makefile',
        content: `ARCH ?= x86_64\nCC := qcc -Vgcc_nto$(ARCH)\nCFLAGS := -O2 -Wall -Wextra\n\nall: build/${bin}\n\nbuild/${bin}: src/sensor_loop.c\n\t@mkdir -p build && $(CC) $(CFLAGS) $< -o $@\n`,
      },
    ];
  }
  return [
    {
      path: 'src/main.c',
      content: `/* ${bin} — Hardened QNX 8.0 Resource Manager (secpol + slog2) */\n#include <errno.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <sys/dispatch.h>\n#include <sys/iofunc.h>\n#include <sys/neutrino.h>\n#include <secpol/secpol.h>\n\nstatic iofunc_attr_t g_attr;\nstatic char g_payload[] = "{\\"status\\":\\"ok\\",\\"device\\":\\"/dev/${bin}\\",\\"qnx\\":\\"8.0\\"}\\n";\n\nstatic int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {\n    int st = iofunc_read_verify(ctp, msg, ocb, NULL);\n    if (st != EOK) return st;\n    size_t len = strlen(g_payload);\n    if (ocb->offset >= (off_t)len) { _IO_SET_READ_NBYTES(ctp, 0); return EOK; }\n    size_t n = len - (size_t)ocb->offset;\n    if (msg->i.nbytes < n) n = msg->i.nbytes;\n    MsgReply(ctp->rcvid, (int)n, g_payload + ocb->offset, n);\n    ocb->offset += (off_t)n;\n    return _RESMGR_NOREPLY;\n}\n\nint main(void) {\n    dispatch_t *dpp = dispatch_create_channel(-1, DISPATCH_FLAG_NOLOCK);\n    resmgr_attr_t rattr = { .nparts_max = 1, .msg_max_size = 2048 };\n    resmgr_connect_funcs_t cf; resmgr_io_funcs_t iof;\n    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cf, _RESMGR_IO_NFUNCS, &iof);\n    iof.read = io_read;\n    iofunc_attr_init(&g_attr, S_IFCHR | 0444, NULL, NULL);\n    resmgr_attach(dpp, &rattr, "/dev/${bin}", _FTYPE_ANY, 0, &cf, &iof, &g_attr);\n    secpol_transition_type(NULL, "${bin}_t", 0);\n    dispatch_context_t *ctp = dispatch_context_alloc(dpp);\n    while ((ctp = dispatch_block(ctp)) != NULL) dispatch_handler(ctp);\n    return EXIT_SUCCESS;\n}\n`,
    },
    {
      path: `${bin}.secpol`,
      content: `# QNX 8.0 Least-Privilege Security Policy\ntype ${bin}_t;\nallow_attach ${bin}_t /dev/${bin};\nallow ${bin}_t self:ability {\n    nonroot\n    priority:1-63\n};\n`,
    },
    {
      path: 'qnx8-qemu-x86_64.build',
      content: `[virtual=x86_64,bios +compress] boot = {\n    startup-x86 -D8250\n    PATH=/proc/boot:/bin procnto-smp-instr -v\n}\n[+script] startup-script = {\n    secpolpush\n    slogger2 &\n    waitfor /dev/slog\n    devc-ser8250 -e -b115200 &\n    on -T io_sock_t -u 100:100 io-sock -m pci &\n    on -T ${bin}_t -u 200:200 /proc/boot/${bin} &\n    waitfor /dev/${bin}\n    [+session] ksh &\n}\n/proc/boot/secpol.bin = build/secpol.bin\n/proc/boot/${bin} = build/${bin}\n`,
    },
    {
      path: 'Makefile',
      content: `ARCH ?= x86_64\nCC := qcc -Vgcc_nto$(ARCH)\nCFLAGS := -O2 -Wall -Wextra -D_QNX_SOURCE\nLDFLAGS := -lsecpol -lslog2\n\nall: build/${bin}\n\nbuild/${bin}: src/main.c\n\t@mkdir -p build && $(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)\n\nifs: build/${bin}\n\tsecpolcompile -o build/secpol.bin ${bin}.secpol\n\tmkifs -v qnx8-qemu-$(ARCH).build build/qnx8-ifs.bin\n`,
    },
  ];
}

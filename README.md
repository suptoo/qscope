# QScope — Real-Time QNX 8.0 Trace, IFS Buildfile & SecPol Studio

[![CI & GitHub Pages](https://github.com/suptoo/qscope/actions/workflows/ci.yml/badge.svg)](https://github.com/suptoo/qscope/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](LICENSE)

**QScope** is a cross-platform host developer tool (Windows, macOS, Linux) + interactive visual workbench built for **QNX 8.0 (QNX Everywhere)**. It helps embedded and RTOS engineers analyze `mkifs` image buildfiles, migrate legacy QNX 7.1 `io-pkt` configs to QNX 8.0 `io-sock`, audit `secpol` least-privilege security policies, profile `tracelogger`/`traceprinter` kernel traces for priority inversions & IPC bottlenecks, and scaffold hardened QNX SDP 8.0 C projects in seconds.

- **Live QScope Studio (Web Workbench):** https://suptoo.github.io/qscope/
- **Interactive QNX 8.0 Codelab (8-Step Tutorial):** https://suptoo.github.io/qscope/codelab/

---

## Why QScope?

Building deterministic, safety-critical software on **QNX 8.0** involves four interconnected host-side workflows that are traditionally fragmented across CLI tools and manual inspection:

1. **Kernel Trace Profiling (`tracelogger` / `traceprinter`):** Catching subtle **priority inversions**, scheduling latency spikes (`THREADY → THRUNNING`), and synchronous `MsgSend → MsgReply` IPC bottlenecks across SMP cores.
2. **IFS Buildfile Linting & QNX 7.1 → 8.0 Migration (`mkifs`):** Detecting deprecated QNX 7.1 `io-pkt` usage (replaced by `io-sock` in QNX 8.0), missing `slogger2` / `waitfor /dev/slog` barriers, missing `secpolpush`, world-writable `[perms=0777]` blocks, and uninstrumented kernels.
3. **Security Policy Least-Privilege Auditing (`secpol`):** Auditing `.secpol` files for wildcard rules (`allow *`), `PROCMGR_AID_ROOT`, unscoped `PROCMGR_AID_PATHSPACE`, overly broad `allow_attach /dev`, and auto-generating hardened least-privilege replacements.
4. **Hardened QNX SDP 8.0 Project Scaffolding (`qcc`, `secpolcompile`, `mkifs`, QEMU):** Generating ready-to-compile QNX 8.0 C Resource Managers (`resmgr_attach` + `secpol_transition_type()`), Native IPC Client/Server pairs (`ChannelCreate` / `MsgSend` / `MsgReceive` / `MsgReply`), and 100 Hz deterministic periodic loops (`SCHED_FIFO` + `SIGEV_PULSE`).

---

## Architecture & Evidence of QNX 8.0 Use

| Component | File Path | QNX 8.0 Technology Targeted |
|---|---|---|
| **IFS Buildfile Analyzer + SARIF** | [`cli/src/ifs.rs`](cli/src/ifs.rs) | `mkifs` `.build` syntax, `procnto-smp-instr`, `io-sock` vs `io-pkt`, `secpolpush`, `slogger2`, `devc-ser8250`, `+compress`, SARIF 2.1.0 CI output |
| **SecPol Auditor + SARIF** | [`cli/src/secpol.rs`](cli/src/secpol.rs) | QNX 8.0 `secpol` `type`, `allow`, `allow_attach`, `PROCMGR_AID_*`, `nonroot` least-privilege hardening, SARIF 2.1.0 |
| **Kernel Trace Profiler (`.kev` + `.log`)** | [`cli/src/trace.rs`](cli/src/trace.rs) | Binary QNX `.kev` (`TRACE_HEADER_BEGIN` + 16-byte `traceevent_t`) & `traceprinter` (`THRUNNING`, `THREADY`, `THMUTEX`, `MSG_SENDV`, `MSG_REPLYV`), priority inversion detection |
| **Adaptive Partitioning (APS) Simulator** | [`cli/src/aps.rs`](cli/src/aps.rs) | QNX 8.0 `<sys/sched_aps.h>` (`sched_aps_create_parms`, `SCHED_APS_CREATE_PARTITION`) overload guarantee simulation & C code generation |
| **QNX 8.0 Scaffolder** | [`cli/src/scaffold.rs`](cli/src/scaffold.rs) | `qcc -Vgcc_ntox86_64`, `<sys/iofunc.h>`, `<sys/dispatch.h>`, `<sys/neutrino.h>`, `<secpol/secpol.h>`, `mkifs`, QEMU |
| **Local API & Studio Server** | [`cli/src/server.rs`](cli/src/server.rs) | Zero-dependency Rust HTTP server (`qscope serve`) serving Web Studio + JSON REST API |
| **QNX 8.0 Reference C Examples** | [`examples/qnx8-resmgr-demo/`](examples/qnx8-resmgr-demo/) | Full QNX 8.0 Resource Manager C code, `Makefile`, `lidar_sensor.secpol`, `qnx8-qemu-x86_64.build`, `run-qemu.sh` |
| **Interactive Web Studio** | [`web/src/App.tsx`](web/src/App.tsx) | Multi-CPU SVG Swimlane Gantt chart, Native IPC graph, live `.build` & `.secpol` editors, APS Simulator, Scaffolder UI |
| **QNX 8.0 Interactive Codelab** | [`web/public/codelab/index.html`](web/public/codelab/index.html) | 8-step hands-on QNX 8.0 tutorial with copyable commands and verification quizzes |

---

## Build & Run Instructions

### Environment & Toolchain
- **QNX Version Targeted:** QNX SDP 8.0 (QNX Everywhere)
- **Supported Targets:** QEMU `x86_64` (default), Raspberry Pi 5 (`aarch64le`), or any QNX 8.0 target
- **Host Toolchains:**
  - Rust `1.75+` (`cargo`) — zero external crates required for the `qscope` CLI!
  - Node.js `18+` (`npm`) — for building the React/Vite Web Studio
  - QNX SDP 8.0 (`qcc`, `secpolcompile`, `mkifs`) + `qemu-system-x86_64` — for compiling & booting the generated C target projects

### 1. Build & Test the Native Rust CLI (`qscope`)
```bash
cd cli
cargo test
cargo build --release
```

### 2. Run QScope on Included QNX 8.0 Samples
```bash
# Analyze a legacy QNX 7.1 buildfile vs. a hardened QNX 8.0 buildfile
./cli/target/release/qscope ifs analyze examples/samples/legacy-qnx71.build
./cli/target/release/qscope ifs analyze examples/samples/hardened-qnx8.build

# Audit a permissive .secpol file and emit an auto-hardened QNX 8.0 replacement
./cli/target/release/qscope secpol audit examples/samples/permissive.secpol --emit-hardened

# Profile a QNX 8.0 traceprinter capture to catch priority inversions & IPC latency
./cli/target/release/qscope trace analyze examples/samples/priority-inversion.trace.log

# Scaffold a brand-new QNX 8.0 Resource Manager project
./cli/target/release/qscope scaffold resmgr --name my_sensor --out ./my_sensor
```

### 3. Build & Launch QScope Studio Locally
```bash
cd web
npm install
npm run build
cd ..
./cli/target/release/qscope serve --port 8787 --static web/dist
# Open http://127.0.0.1:8787 (Studio) and http://127.0.0.1:8787/codelab/ (Codelab)
```

### 4. Compile & Boot the Reference QNX 8.0 Resource Manager in QEMU (with QNX SDP 8.0)
```bash
source ~/qnx800/qnxsdp-env.sh
cd examples/qnx8-resmgr-demo
make ifs
chmod +x run-qemu.sh
./run-qemu.sh
# Inside QEMU QNX 8.0 shell:
#   cat /dev/lidar_sensor
#   tracelogger -s 2 -f /tmp/qnx8.kev && traceprinter -f /tmp/qnx8.kev > /tmp/qnx8.trace.log
```

---

## License

Released under the [MIT License](LICENSE).

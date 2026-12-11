#!/usr/bin/env bash
set -euo pipefail
qemu-system-x86_64 \
  -m 1024M \
  -smp 2 \
  -nographic \
  -serial mon:stdio \
  -kernel build/qnx8-ifs.bin

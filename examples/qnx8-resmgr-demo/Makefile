# QNX SDP 8.0 Makefile (run after sourcing qnxsdp-env.sh)
ARCH ?= x86_64
CC := qcc -Vgcc_nto$(ARCH)
CFLAGS := -O2 -Wall -Wextra -D_QNX_SOURCE
LDFLAGS := -lsecpol -lslog2
TARGET := build/lidar_sensor

all: $(TARGET)

$(TARGET): src/main.c
	@mkdir -p build
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

secpol: build/secpol.bin

build/secpol.bin: lidar_sensor.secpol
	@mkdir -p build
	secpolcompile -o $@ $<

ifs: $(TARGET) build/secpol.bin
	mkifs -v qnx8-qemu-$(ARCH).build build/qnx8-ifs.bin

clean:
	rm -rf build

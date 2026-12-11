ARCH ?= x86_64
CC := qcc -Vgcc_nto$(ARCH)
CFLAGS := -O2 -Wall -Wextra

all: build/adas_bus_server build/adas_bus_client

build/adas_bus_server: src/server.c
	@mkdir -p build
	$(CC) $(CFLAGS) $< -o $@

build/adas_bus_client: src/client.c
	@mkdir -p build
	$(CC) $(CFLAGS) $< -o $@

clean:
	rm -rf build

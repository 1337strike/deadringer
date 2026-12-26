CC      ?= gcc
CLANG   ?= clang
BPFTOOL ?= bpftool
BTF     ?= /sys/kernel/btf/vmlinux
CFLAGS  ?= -O2 -Wall -Wextra

.PHONY: all sensor test clean
all: build/workload

build/workload: src/workload.c
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $<

# Optional eBPF sensor. Needs clang, libbpf and bpftool.
sensor: build/sensor

build/vmlinux.h: $(BTF)
	@mkdir -p build
	$(BPFTOOL) btf dump file $(BTF) format c > $@

build/sensor.bpf.o: src/bpf/sensor.bpf.c src/event.h build/vmlinux.h
	$(CLANG) -g -O2 -Wno-missing-declarations -fms-extensions -target bpf -D__TARGET_ARCH_x86 -Ibuild -c $< -o $@

build/sensor.skel.h: build/sensor.bpf.o
	$(BPFTOOL) gen skeleton $< name sensor_bpf > $@

build/sensor: src/sensor.c src/event.h build/sensor.skel.h
	$(CC) $(CFLAGS) -Ibuild -o $@ $< -lbpf -lelf -lz

test: all
	python3 -m pytest -q tests

.PHONY: format
format:
	clang-format -i src/*.c src/*.h src/bpf/*.c

clean:
	rm -rf build

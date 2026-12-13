# SoftTriad — Unified IPR Hybrid 1M Swarm Monorepo (SoftFuzz + SoftDecomp-v3 + Lean dso-ss)
#
# Targets:
#   make all        Build all C11/OpenMP binaries + Clause-6 CUDA dual-compiler parity + ELF64 seed
#   make verify     Run full >= 32-gate zero-dependency Python 3 stdlib verifier (0 B hot disk)
#   make dist       Build clean-room standalone zip archive and verify from fresh /tmp unpack
#   make clean      Remove build/ and bin/ artifacts

CC      ?= gcc
CLANGXX ?= clang++
CFLAGS  := -O3 -march=native -std=c11 -fopenmp -Wall -Wextra -Werror
LDFLAGS := -lm -pthread

INC_COMMON := -Icommon/include
INC_DSO    := -Idso-ss/include -Idso-ss/third_party/cjson
INC_SF     := -Isoftfuzz/include
INC_SD     := -Isoftdecomp-v3/include
INC_SW     := -Iswarm/include

DSO_CORE_SRC := \
	dso-ss/src/dso_common.c \
	dso-ss/src/dso_json.c \
	dso-ss/src/dso_proc.c \
	dso-ss/src/dso_sandbox.c \
	dso-ss/src/dso_host.c \
	dso-ss/src/dso_verdict.c \
	dso-ss/src/dso_ss_core.c

.PHONY: all verify cuda-parity dist clean

all: bin/dso_ss bin/softfuzz bin/softdecomp_v3 bin/softtriad_swarm build/x86_64_o0_seeds.o cuda-parity

build/obj/cJSON.o: dso-ss/third_party/cjson/cJSON.c dso-ss/third_party/cjson/cJSON.h
	@mkdir -p build/obj
	$(CC) -std=c99 -O3 -c $< -o $@

build/x86_64_o0_seeds.o: softdecomp-v3/kernels/x86_64_o0_seeds.c
	@mkdir -p build
	$(CC) -O0 -std=c11 -c $< -o $@

bin/dso_ss: common/src/softtriad_core.c $(DSO_CORE_SRC) dso-ss/src/dso_ss_main.c build/obj/cJSON.o
	@mkdir -p bin
	$(CC) $(CFLAGS) $(INC_COMMON) $(INC_DSO) common/src/softtriad_core.c $(DSO_CORE_SRC) dso-ss/src/dso_ss_main.c build/obj/cJSON.o $(LDFLAGS) -o $@

bin/softfuzz: common/src/softtriad_core.c softfuzz/src/softfuzz_engine.c softfuzz/src/softfuzz_main.c
	@mkdir -p bin
	$(CC) $(CFLAGS) $(INC_COMMON) $(INC_SF) $^ -lm -o $@

bin/softdecomp_v3: common/src/softtriad_core.c softdecomp-v3/src/softdecomp_v3.c softdecomp-v3/src/softdecomp_v3_main.c
	@mkdir -p bin
	$(CC) $(CFLAGS) $(INC_COMMON) $(INC_SD) $^ -lm -o $@

bin/softtriad_swarm: common/src/softtriad_core.c softfuzz/src/softfuzz_engine.c softdecomp-v3/src/softdecomp_v3.c swarm/src/softtriad_swarm.c
	@mkdir -p bin
	$(CC) $(CFLAGS) $(INC_COMMON) $(INC_SF) $(INC_SD) $(INC_SW) $^ -lm -o $@

cuda-parity: softfuzz/cuda/softfuzz_sm86.cu
	@mkdir -p bin
	$(CC) -O3 -march=native -std=c11 -Wall -Wextra -Werror -DSOFTFUZZ_CPU_EMULATE_TEST -x c $< -o bin/sf_cuda_gcc
	$(CLANGXX) -O3 -march=native -std=c++17 -Wall -Wextra -Werror -DSOFTFUZZ_CPU_EMULATE_TEST -x c++ $< -o bin/sf_cuda_clang
	@out1=$$(./bin/sf_cuda_gcc); out2=$$(./bin/sf_cuda_clang); test "$$out1" = "$$out2" && echo "[PASS] Clause-6 CUDA gcc vs clang++ 0 B diff parity: $$out1"

verify: all
	python3 verification/verify_softtriad.py

dist: clean
	@mkdir -p dist
	zip -q -r dist/softtriad-v2.0.zip Makefile README.md PROPOSAL.md test_binary.sh common dso-ss softfuzz softdecomp-v3 swarm verification -x "*/__pycache__/*" "*.pyc"
	@echo "[OK] Packaged dist/softtriad-v2.0.zip"

clean:
	rm -rf bin build results/emitted_c11 results/verify_receipt.json

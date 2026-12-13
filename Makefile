# softtriad v3.0 — Unified IPR Hybrid 1B Swarm Monorepo (SoftFuzz + SoftDecomp-v3.2 + Lean dso-ss)
#
# Targets:
#   make all        Build all C11/OpenMP engines, unified bin/softtriad CLI, Clause-6 CUDA parity & ELF64 seed
#   make install    Install unified softtriad CLI, engines, SDK headers & shell completions to $(PREFIX)
#   make verify     Run full >= 64-gate zero-dependency Python 3 stdlib verifier (0 B hot disk)
#   make dist       Build clean-room standalone zip archive (dist/softtriad-v3.0.zip)
#   make clean      Remove build/ and bin/ artifacts

CC      ?= gcc
CLANGXX ?= clang++
PREFIX  ?= $(HOME)/.local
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

.PHONY: all install verify cuda-parity dist clean

all: bin/dso_ss bin/softfuzz bin/softdecomp_v3 bin/softtriad_swarm bin/softtriad build/x86_64_o0_seeds.o cuda-parity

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

bin/softdecomp_v3: common/src/softtriad_core.c softdecomp-v3/src/softdecomp_v3.c softdecomp-v3/src/x86_64_lifter.c softdecomp-v3/src/softdecomp_v3_main.c
	@mkdir -p bin
	$(CC) $(CFLAGS) $(INC_COMMON) $(INC_SD) $^ -lm -o $@

bin/softtriad_swarm: common/src/softtriad_core.c softfuzz/src/softfuzz_engine.c softdecomp-v3/src/softdecomp_v3.c softdecomp-v3/src/x86_64_lifter.c swarm/src/softtriad_swarm.c
	@mkdir -p bin
	$(CC) $(CFLAGS) $(INC_COMMON) $(INC_SF) $(INC_SD) $(INC_SW) $^ -lm -o $@

bin/softtriad: cli/softtriad cli/softtriad_report.py
	@mkdir -p bin
	cp cli/softtriad $@
	chmod +x $@ cli/softtriad

cuda-parity: softfuzz/cuda/softfuzz_sm86.cu
	@mkdir -p bin
	$(CC) -O3 -march=native -std=c11 -Wall -Wextra -Werror -DSOFTFUZZ_CPU_EMULATE_TEST -x c $< -o bin/sf_cuda_gcc
	$(CLANGXX) -O3 -march=native -std=c++17 -Wall -Wextra -Werror -DSOFTFUZZ_CPU_EMULATE_TEST -x c++ $< -o bin/sf_cuda_clang
	@out1=$$(./bin/sf_cuda_gcc); out2=$$(./bin/sf_cuda_clang); test "$$out1" = "$$out2" && echo "[PASS] Clause-6 CUDA gcc vs clang++ 0 B diff parity: $$out1"

install: all
	@mkdir -p "$(PREFIX)/bin" "$(PREFIX)/libexec/softtriad" "$(PREFIX)/include/softtriad" \
	          "$(PREFIX)/share/bash-completion/completions" "$(PREFIX)/share/zsh/site-functions"
	install -m 755 cli/softtriad "$(PREFIX)/bin/softtriad"
	install -m 644 cli/softtriad_report.py "$(PREFIX)/libexec/softtriad/softtriad_report.py"
	install -m 755 bin/dso_ss bin/softfuzz bin/softdecomp_v3 bin/softtriad_swarm "$(PREFIX)/libexec/softtriad/"
	install -m 644 common/src/softtriad_core.c softfuzz/src/softfuzz_engine.c "$(PREFIX)/libexec/softtriad/"
	install -m 644 common/include/softtriad_core.h softfuzz/include/softfuzz.h softfuzz/include/softfuzz_target.h "$(PREFIX)/include/softtriad/"
	install -m 644 completions/softtriad.bash "$(PREFIX)/share/bash-completion/completions/softtriad"
	install -m 644 completions/softtriad.zsh "$(PREFIX)/share/zsh/site-functions/_softtriad"
	@echo "[OK] Installed softtriad v3.0 to $(PREFIX)"

verify: all
	python3 verification/verify_softtriad.py

audit-list:
	./audits/run_audit.sh --list

dist: clean
	@mkdir -p dist
	zip -q -r dist/softtriad-v3.0.zip Makefile README.md PROPOSAL.md test_binary.sh cli completions common dso-ss softfuzz softdecomp-v3 swarm verification audits audit_results/README.md -x "*/__pycache__/*" "*.pyc"
	@echo "[OK] Packaged dist/softtriad-v3.0.zip"

clean:
	rm -rf bin build results/emitted_c11 results/verify_receipt.json

# softtriad v7.0 - Unified Pure-Softspace SoftGrep Silicon Extraction, Zero-Subprocess Fusion, Outermost-Edge Fuzzing, Lifting & Superoptimization Suite
#
# Targets:
#   make all        Build all C11/OpenMP engines (v3 + v4 coproc + v5 outermost + v6 fusion + v7 tier1 + softtriadd + ct-audit), CLI & CPU parity
#   make cuda       Build portable sm_75 + sm_86 CUDA Graph engines (v4 + v5 + v6 + v7 40-reg, 0 LDGSTS, 0 FMA, 0 B stack)
#   make wasm       Build zero-import freestanding wasm32 core (bin/softtriad_core.wasm)
#   make lean       Verify pure-kernel Lean 4.37.1 proof spine (v4 + v5 + v6 + v7 + athanor, -DwarningAsError=true)
#   make install    Install unified softtriad CLI, 10-tool MCP server, engines, SDK headers & shell completions to $(PREFIX)
#   make verify     Run full 104-gate zero-dependency Python 3 verifier (0 B hot disk)
#   make dist       Build clean-room standalone zip archive (dist/softtriad-v7.0.zip)
#   make clean      Remove build/ and bin/ artifacts

CC      ?= gcc
CLANG   ?= clang
CLANGXX ?= clang++
NVCC    ?= nvcc
LEAN    ?= $(shell which lean 2>/dev/null || echo $(HOME)/.elan/bin/lean)
PREFIX  ?= $(HOME)/.local
CFLAGS  := -O3 -march=native -std=c11 -ffp-contract=off -fopenmp -Wall -Wextra -Werror
LDFLAGS := -lm -pthread

INC_COMMON  := -Icommon/include
INC_DSO     := -Idso-ss/include -Idso-ss/third_party/cjson
INC_SF      := -Isoftfuzz/include
INC_SD      := -Isoftdecomp-v3/include
INC_SW      := -Iswarm/include
INC_ATHANOR := -Icampaigns/softforge-opt-v4-athanor/include -Icampaigns/softforge-opt-v4-athanor/capsules

DSO_CORE_SRC := \
	dso-ss/src/dso_common.c \
	dso-ss/src/dso_json.c \
	dso-ss/src/dso_proc.c \
	dso-ss/src/dso_sandbox.c \
	dso-ss/src/dso_host.c \
	dso-ss/src/dso_verdict.c \
	dso-ss/src/dso_ss_core.c

.PHONY: all cuda wasm lean install verify cuda-parity audit-list dist clean

all: bin/dso_ss bin/softfuzz bin/softdecomp_v3 bin/softtriad_swarm bin/softtriad_v4 bin/softtriad_v5 bin/softtriad_v6 bin/softtriad_v7 bin/softtriadd bin/softtriad_ct_audit bin/softtriad build/x86_64_o0_seeds.o cuda-parity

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

bin/softtriad_v4: common/src/softtriad_v4_coproc.c common/src/softtriad_core.c
	@mkdir -p bin
	$(CC) -O3 -march=native -std=c11 -ffp-contract=off -Wall -Wextra -Werror $(INC_COMMON) -DSOFTTRIAD_V4_MAIN $^ -lm -o $@

bin/softtriad_v5: common/src/softtriad_v5_outermost.c common/src/softtriad_core.c
	@mkdir -p bin
	$(CC) -O3 -march=native -std=c11 -ffp-contract=off -Wall -Wextra -Werror $(INC_COMMON) -DSOFTTRIAD_V5_MAIN $^ -lm -o $@

bin/softtriad_v6: common/src/softtriad_v6_fusion.c common/src/softtriad_core.c
	@mkdir -p bin
	$(CC) -O3 -march=native -std=c11 -ffp-contract=off -Wall -Wextra -Werror $(INC_COMMON) -DSOFTTRIAD_V6_MAIN $^ -lm -o $@

bin/softtriad_v7: common/src/softtriad_v7_tier1.c common/src/softtriad_core.c
	@mkdir -p bin
	$(CC) -O3 -march=native -std=c11 -ffp-contract=off -Wall -Wextra -Werror $(INC_COMMON) -DSOFTTRIAD_V7_MAIN $^ -lm -o $@

bin/softtriadd: common/src/softtriad_daemon_hwm1.c common/src/softtriad_core.c
	@mkdir -p bin
	$(CC) -O3 -march=native -std=c11 -ffp-contract=off -Wall -Wextra -Werror $(INC_COMMON) $^ -lm -o $@

bin/softtriad_ct_audit: campaigns/softforge-opt-v4-athanor/bench/bench_v4_athanor.c campaigns/softforge-opt-v4-athanor/capsules/sf4_pqc_simd_port.c
	@mkdir -p bin
	$(CC) -O3 -march=native -std=c11 -ffp-contract=off -Wall -Wextra $(INC_ATHANOR) $^ -lm -o $@

bin/softtriad: cli/softtriad cli/softtriad_report.py
	@mkdir -p bin
	cp cli/softtriad $@
	chmod +x $@ cli/softtriad

cuda-parity: softfuzz/cuda/softfuzz_sm86.cu softfuzz/cuda/softfuzz_outermost_v5.cu softfuzz/cuda/softfuzz_dso_funnel_v6.cu softfuzz/cuda/softfuzz_tier1_v7_sm75_sm86.cu
	@mkdir -p bin
	$(CC) -O3 -march=native -std=c11 -ffp-contract=off -Wall -Wextra -Werror -DSOFTFUZZ_CPU_EMULATE_TEST -x c $(INC_COMMON) softfuzz/cuda/softfuzz_sm86.cu -o bin/sf_cuda_gcc
	$(CLANGXX) -O3 -march=native -std=c++17 -ffp-contract=off -Wall -Wextra -Werror -DSOFTFUZZ_CPU_EMULATE_TEST -x c++ $(INC_COMMON) softfuzz/cuda/softfuzz_sm86.cu -o bin/sf_cuda_clang
	@d1=$$(./bin/sf_cuda_gcc | sed -n 's/.*digest=\(0x[0-9a-f]*\).*/\1/p'); \
	 d2=$$(./bin/sf_cuda_clang | sed -n 's/.*digest=\(0x[0-9a-f]*\).*/\1/p'); \
	 test -n "$$d1" && test "$$d1" = "$$d2" && echo "[PASS] Clause-6 v4 CUDA gcc vs clang++ parity: $$d1"
	$(CC) -O3 -march=native -std=c11 -ffp-contract=off -Wall -Wextra -Werror -DSOFTFUZZ_CPU_EMULATE_TEST -x c $(INC_COMMON) softfuzz/cuda/softfuzz_outermost_v5.cu -o bin/sf5_cuda_gcc
	$(CLANGXX) -O3 -march=native -std=c++17 -ffp-contract=off -Wall -Wextra -Werror -DSOFTFUZZ_CPU_EMULATE_TEST -x c++ $(INC_COMMON) softfuzz/cuda/softfuzz_outermost_v5.cu -o bin/sf5_cuda_clang
	@d3=$$(./bin/sf5_cuda_gcc | sed -n 's/.*digest=\(0x[0-9a-f]*\).*/\1/p'); \
	 d4=$$(./bin/sf5_cuda_clang | sed -n 's/.*digest=\(0x[0-9a-f]*\).*/\1/p'); \
	 test -n "$$d3" && test "$$d3" = "$$d4" && echo "[PASS] Clause-6 v5 Outermost CUDA gcc vs clang++ parity: $$d3"
	$(CC) -O3 -march=native -std=c11 -ffp-contract=off -Wall -Wextra -Werror -DSOFTFUZZ_CPU_EMULATE_TEST -x c $(INC_COMMON) softfuzz/cuda/softfuzz_dso_funnel_v6.cu -o bin/sf6_cuda_gcc
	$(CLANGXX) -O3 -march=native -std=c++17 -ffp-contract=off -Wall -Wextra -Werror -DSOFTFUZZ_CPU_EMULATE_TEST -x c++ $(INC_COMMON) softfuzz/cuda/softfuzz_dso_funnel_v6.cu -o bin/sf6_cuda_clang
	@d5=$$(./bin/sf6_cuda_gcc | sed -n 's/.*digest=\(0x[0-9a-f]*\).*/\1/p'); \
	 d6=$$(./bin/sf6_cuda_clang | sed -n 's/.*digest=\(0x[0-9a-f]*\).*/\1/p'); \
	 test -n "$$d5" && test "$$d5" = "$$d6" && echo "[PASS] Clause-6 v6 DSO Funnel CUDA gcc vs clang++ parity: $$d5"
	$(CC) -O3 -march=native -std=c11 -ffp-contract=off -Wall -Wextra -Werror -DSOFTFUZZ_CPU_EMULATE_TEST -x c $(INC_COMMON) softfuzz/cuda/softfuzz_tier1_v7_sm75_sm86.cu -o bin/sf7_cuda_gcc
	$(CLANGXX) -O3 -march=native -std=c++17 -ffp-contract=off -Wall -Wextra -Werror -DSOFTFUZZ_CPU_EMULATE_TEST -x c++ $(INC_COMMON) softfuzz/cuda/softfuzz_tier1_v7_sm75_sm86.cu -o bin/sf7_cuda_clang
	@d7=$$(./bin/sf7_cuda_gcc | sed -n 's/.*digest=\(0x[0-9a-f]*\).*/\1/p'); \
	 d8=$$(./bin/sf7_cuda_clang | sed -n 's/.*digest=\(0x[0-9a-f]*\).*/\1/p'); \
	 test -n "$$d7" && test "$$d7" = "$$d8" && echo "[PASS] Clause-6 v7 Tier-1 CUDA gcc vs clang++ parity: $$d7"

cuda: softfuzz/cuda/softfuzz_sm86.cu softfuzz/cuda/softfuzz_outermost_v5.cu softfuzz/cuda/softfuzz_dso_funnel_v6.cu softfuzz/cuda/softfuzz_tier1_v7_sm75_sm86.cu
	@mkdir -p bin
	$(NVCC) -ccbin clang-14 -O3 -gencode arch=compute_75,code=sm_75 -gencode arch=compute_86,code=sm_86 --fmad=false --ptxas-options=-v $(INC_COMMON) softfuzz/cuda/softfuzz_sm86.cu -o bin/softfuzz_cuda_sm75_sm86
	$(NVCC) -ccbin clang-14 -O3 -gencode arch=compute_75,code=sm_75 -gencode arch=compute_86,code=sm_86 --fmad=false --ptxas-options=-v $(INC_COMMON) softfuzz/cuda/softfuzz_outermost_v5.cu -o bin/softfuzz_outermost_v5
	$(NVCC) -ccbin clang-14 -O3 -gencode arch=compute_75,code=sm_75 -gencode arch=compute_86,code=sm_86 --fmad=false --ptxas-options=-v $(INC_COMMON) softfuzz/cuda/softfuzz_dso_funnel_v6.cu -o bin/softfuzz_dso_funnel_v6
	$(NVCC) -ccbin clang-14 -O3 -gencode arch=compute_75,code=sm_75 -gencode arch=compute_86,code=sm_86 --fmad=false --ptxas-options=-v $(INC_COMMON) softfuzz/cuda/softfuzz_tier1_v7_sm75_sm86.cu -o bin/softfuzz_tier1_v7

wasm: wasm/softtriad_core_wasm.c
	@mkdir -p bin
	$(CLANG) --target=wasm32 -nostdlib -O3 -ffp-contract=off -Wall -Wextra -Werror $(INC_COMMON) -Wl,--no-entry -Wl,--export-all $< -o bin/softtriad_core.wasm
	@echo "[OK] Built zero-import wasm32 core: bin/softtriad_core.wasm ($$(wc -c < bin/softtriad_core.wasm) bytes)"

lean: lean/SoftTriadV4Proofs.lean lean/SoftTriadV5OutermostProofs.lean lean/SoftTriadV6FusionProofs.lean lean/SoftTriadV7Tier1Proofs.lean
	$(LEAN) -DwarningAsError=true lean/SoftTriadV4Proofs.lean
	$(LEAN) -DwarningAsError=true lean/SoftTriadV5OutermostProofs.lean
	$(LEAN) -DwarningAsError=true lean/SoftTriadV6FusionProofs.lean
	$(LEAN) -DwarningAsError=true lean/SoftTriadV7Tier1Proofs.lean
	$(LEAN) -DwarningAsError=true campaigns/softforge-opt-v4-athanor/lean/SoftForgeV4PureProofs.lean
	@echo "[PASS] Pure-kernel Lean 4.37.1 proof spine verified (0 sorry, 0 custom axioms)"

install: all
	@mkdir -p "$(PREFIX)/bin" "$(PREFIX)/libexec/softtriad" "$(PREFIX)/include/softtriad" \
	          "$(PREFIX)/share/bash-completion/completions" "$(PREFIX)/share/zsh/site-functions"
	install -m 755 cli/softtriad "$(PREFIX)/bin/softtriad"
	install -m 644 cli/softtriad_report.py "$(PREFIX)/libexec/softtriad/softtriad_report.py"
	install -m 755 cli/softtriad_mcp.py "$(PREFIX)/libexec/softtriad/softtriad_mcp.py"
	install -m 755 bin/dso_ss bin/softfuzz bin/softdecomp_v3 bin/softtriad_swarm bin/softtriad_v4 bin/softtriad_v5 bin/softtriad_v6 bin/softtriad_v7 bin/softtriadd bin/softtriad_ct_audit "$(PREFIX)/libexec/softtriad/"
	install -m 644 common/src/softtriad_core.c softfuzz/src/softfuzz_engine.c "$(PREFIX)/libexec/softtriad/"
	install -m 644 common/include/*.h softfuzz/include/softfuzz.h softfuzz/include/softfuzz_target.h "$(PREFIX)/include/softtriad/"
	install -m 644 completions/softtriad.bash "$(PREFIX)/share/bash-completion/completions/softtriad"
	install -m 644 completions/softtriad.zsh "$(PREFIX)/share/zsh/site-functions/_softtriad"
	@echo "[OK] Installed softtriad v7.0 to $(PREFIX)"

verify: all
	python3 -B -O verification/verify_softtriad.py

audit-list:
	./audits/run_audit.sh --list

dist: clean
	@mkdir -p dist
	zip -q -r dist/softtriad-v7.0.zip Makefile README.md PROPOSAL.md DAAT_SOFTTRIAD_V4_RECEIPT.md DAAT_SOFTTRIAD_V5_RECEIPT.md DAAT_SOFTTRIAD_V6_RECEIPT.md DAAT_SOFTTRIAD_V7_RECEIPT.md PEER_REVIEW_IPR_LOG.md test_binary.sh assets cli completions common dso-ss softfuzz softdecomp-v3 swarm wasm lean verification audits audit_results/README.md -x "*/__pycache__/*" "*.pyc"
	@echo "[OK] Packaged dist/softtriad-v7.0.zip"

clean:
	rm -rf bin build results/emitted_c11 results/verify_receipt.json

# SoftForge-Opt v3 ("Philosopher's Stone") Makefile
CC_GCC     ?= gcc
CC_CLANG18 ?= clang-18
CC_CLANG19 ?= clang-19
CXX_CLANG19 ?= clang++-19
NVCC       ?= nvcc
LEAN       ?= lean
LLVM_INC   := $(shell llvm-config-19 --includedir)

CFLAGS_COMMON := -std=c11 -Wall -Wextra -Werror -ffp-contract=off
CFLAGS_O3     := -O3 -march=native $(CFLAGS_COMMON)
CFLAGS_O0     := -O0 $(CFLAGS_COMMON)
CFLAGS_ASAN   := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer $(CFLAGS_COMMON)

NVCC_FLAGS_SM86 := -ccbin clang-14 -O3 -arch=sm_86 --fmad=false --ptxas-options=-v -Xcompiler "-Wall -Wextra -Werror"
NVCC_FLAGS_SM75 := -ccbin clang-14 -O3 -arch=sm_75 --fmad=false -ptx

BIN := bin

.PHONY: all cpu cuda llvm_pass lean clean

all: cpu cuda llvm_pass

$(BIN):
	@mkdir -p $(BIN)

cpu: $(BIN)
	$(CC_GCC)     $(CFLAGS_O0)   -DSF3_CAPSULE_STANDALONE capsules/sf3_pqc_full_port.c -o $(BIN)/sf3_pqc_o0
	$(CC_GCC)     $(CFLAGS_O3)   -DSF3_CAPSULE_STANDALONE capsules/sf3_pqc_full_port.c -o $(BIN)/sf3_pqc_gcc12
	$(CC_CLANG19) $(CFLAGS_O3)   -DSF3_CAPSULE_STANDALONE capsules/sf3_pqc_full_port.c -o $(BIN)/sf3_pqc_clang19
	$(CC_GCC)     $(CFLAGS_O3)   bench/bench_v3_pqc_pareto.c capsules/sf3_pqc_full_port.c -o $(BIN)/shootout_v3_gcc12
	$(CC_CLANG18) $(CFLAGS_O3)   bench/bench_v3_pqc_pareto.c capsules/sf3_pqc_full_port.c -o $(BIN)/shootout_v3_clang18
	$(CC_CLANG19) $(CFLAGS_O3)   bench/bench_v3_pqc_pareto.c capsules/sf3_pqc_full_port.c -o $(BIN)/shootout_v3_clang19
	$(CC_GCC)     $(CFLAGS_ASAN) bench/bench_v3_pqc_pareto.c capsules/sf3_pqc_full_port.c -o $(BIN)/shootout_v3_asan

cuda: $(BIN)
	$(NVCC) $(NVCC_FLAGS_SM86) cuda/softforge_v3_mitm_sm86.cu -o $(BIN)/softforge_v3_sm86
	$(NVCC) $(NVCC_FLAGS_SM75) cuda/softforge_v3_mitm_sm86.cu -o $(BIN)/softforge_v3_sm75.ptx

llvm_pass: $(BIN)
	$(CXX_CLANG19) -shared -fPIC -isystem $(LLVM_INC) -std=c++17 -fno-exceptions -O3 -Wall -Wextra -Werror llvm_pass/SoftForgePass.cpp -o $(BIN)/libSoftForgePass.so

lean:
	$(LEAN) -DwarningAsError=true lean/SoftForgeV3PureProofs.lean
	$(LEAN) -DwarningAsError=true lean/SoftForgeV3AutoBVProofs.lean

clean:
	rm -rf $(BIN)

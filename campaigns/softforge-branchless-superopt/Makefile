# SoftForge-Opt Real-World Branchless Superoptimizer Makefile
CC_GCC    ?= gcc
CC_CLANG  ?= clang
NVCC      ?= nvcc
LEAN      ?= lean

CFLAGS_COMMON := -std=c11 -Wall -Wextra -Werror -ffp-contract=off
CFLAGS_O3     := -O3 -march=native $(CFLAGS_COMMON)
CFLAGS_O0     := -O0 $(CFLAGS_COMMON)
CFLAGS_ASAN   := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer $(CFLAGS_COMMON)

NVCC_FLAGS_SM86 := -ccbin clang-14 -O3 -arch=sm_86 --fmad=false --ptxas-options=-v -Xcompiler "-Wall -Wextra -Werror"
NVCC_FLAGS_SM75 := -ccbin clang-14 -O3 -arch=sm_75 --fmad=false -ptx

BIN := bin

.PHONY: all cpu cuda lean test clean

all: cpu cuda

$(BIN):
	@mkdir -p $(BIN)

cpu: $(BIN)
	$(CC_GCC)   $(CFLAGS_O3)   -DSF_CAPSULE_STANDALONE capsules/sf_kernels_port.c -o $(BIN)/sf_capsule_gcc
	$(CC_CLANG) $(CFLAGS_O3)   -DSF_CAPSULE_STANDALONE capsules/sf_kernels_port.c -o $(BIN)/sf_capsule_clang
	$(CC_GCC)   $(CFLAGS_O3)   src/softforge_opt_cpu.c capsules/sf_kernels_port.c -o $(BIN)/softforge_opt_cpu_gcc
	$(CC_GCC)   $(CFLAGS_O0)   src/softforge_opt_cpu.c capsules/sf_kernels_port.c -o $(BIN)/softforge_opt_cpu_o0
	$(CC_CLANG) $(CFLAGS_O3)   src/softforge_opt_cpu.c capsules/sf_kernels_port.c -o $(BIN)/softforge_opt_cpu_clang
	$(CC_GCC)   $(CFLAGS_ASAN) src/softforge_opt_cpu.c capsules/sf_kernels_port.c -o $(BIN)/softforge_opt_cpu_asan
	$(CC_GCC)   $(CFLAGS_O3)   bench/bench_compiler_shootout.c capsules/sf_kernels_port.c -o $(BIN)/shootout_gcc
	$(CC_CLANG) $(CFLAGS_O3)   bench/bench_compiler_shootout.c capsules/sf_kernels_port.c -o $(BIN)/shootout_clang
	$(CC_GCC)   $(CFLAGS_ASAN) bench/bench_compiler_shootout.c capsules/sf_kernels_port.c -o $(BIN)/shootout_asan

cuda: $(BIN)
	$(NVCC) $(NVCC_FLAGS_SM86) cuda/softforge_opt_sm86.cu -o $(BIN)/softforge_opt_sm86
	$(NVCC) $(NVCC_FLAGS_SM75) cuda/softforge_opt_sm86.cu -o $(BIN)/softforge_opt_sm75.ptx

lean:
	$(LEAN) -DwarningAsError=true lean/SoftForgeBranchlessProofs.lean

clean:
	rm -rf $(BIN)

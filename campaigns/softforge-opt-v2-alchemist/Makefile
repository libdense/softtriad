# SoftForge-Opt v2 ("Alchemist") Makefile
CC_GCC     ?= gcc
CC_CLANG18 ?= clang-18
CC_CLANG19 ?= clang-19
NVCC       ?= nvcc
LEAN       ?= lean

CFLAGS_COMMON := -std=c11 -Wall -Wextra -Werror -ffp-contract=off
CFLAGS_O3     := -O3 -march=native $(CFLAGS_COMMON)
CFLAGS_O0     := -O0 $(CFLAGS_COMMON)
CFLAGS_ASAN   := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer $(CFLAGS_COMMON)

NVCC_FLAGS_SM86 := -ccbin clang-14 -O3 -arch=sm_86 --fmad=false --ptxas-options=-v -Xcompiler "-Wall -Wextra -Werror"
NVCC_FLAGS_SM75 := -ccbin clang-14 -O3 -arch=sm_75 --fmad=false -ptx

BIN := bin

.PHONY: all cpu cuda lean clean

all: cpu cuda

$(BIN):
	@mkdir -p $(BIN)

cpu: $(BIN)
	$(CC_GCC)     $(CFLAGS_O3)   -DSF2_CAPSULE_STANDALONE capsules/sf_v2_kernels_port.c -o $(BIN)/sf_v2_capsule_gcc
	$(CC_CLANG19) $(CFLAGS_O3)   -DSF2_CAPSULE_STANDALONE capsules/sf_v2_kernels_port.c -o $(BIN)/sf_v2_capsule_clang19
	$(CC_GCC)     $(CFLAGS_O0)   -DSF2_CAPSULE_STANDALONE capsules/sf_v2_kernels_port.c -o $(BIN)/sf_v2_capsule_o0
	$(CC_GCC)     $(CFLAGS_O3)   bench/bench_v2_shootout_ct.c capsules/sf_v2_kernels_port.c -o $(BIN)/shootout_v2_gcc12
	$(CC_CLANG18) $(CFLAGS_O3)   bench/bench_v2_shootout_ct.c capsules/sf_v2_kernels_port.c -o $(BIN)/shootout_v2_clang18
	$(CC_CLANG19) $(CFLAGS_O3)   bench/bench_v2_shootout_ct.c capsules/sf_v2_kernels_port.c -o $(BIN)/shootout_v2_clang19
	$(CC_GCC)     $(CFLAGS_ASAN) bench/bench_v2_shootout_ct.c capsules/sf_v2_kernels_port.c -o $(BIN)/shootout_v2_asan

cuda: $(BIN)
	$(NVCC) $(NVCC_FLAGS_SM86) cuda/softforge_v2_mitm_sm86.cu -o $(BIN)/softforge_v2_sm86
	$(NVCC) $(NVCC_FLAGS_SM75) cuda/softforge_v2_mitm_sm86.cu -o $(BIN)/softforge_v2_sm75.ptx

lean:
	$(LEAN) -DwarningAsError=true lean/SoftForgeV2AutoProofs.lean

clean:
	rm -rf $(BIN)

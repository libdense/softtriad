# SoftForge-Opt v4 ("Athanor") — Reproducible Multi-Toolchain Makefile
CC_GCC      ?= gcc
CC_CLANG18  ?= clang-18
CC_CLANG19  ?= clang-19
CXX_CLANG19 ?= clang++-19
NVCC        ?= nvcc
LLVM_INC    := $(shell llvm-config-19 --includedir)

CFLAGS_X86  := -O3 -mavx2 -Wall -Wextra -Werror -Iinclude -Icapsules
CFLAGS_ASAN := -O2 -mavx2 -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -Iinclude -Icapsules
LLVM_FLAGS  := -shared -fPIC -O3 -std=c++17 -fno-exceptions -Wall -Wextra -Werror -isystem $(LLVM_INC) -Iinclude -Illvm_pass

.PHONY: all clean verify

all: bin/softforge_v4_sm86 bin/softforge_v4_sm75.ptx \
     bin/libSoftForgeExtractPass.so bin/libSoftForgeApplyPass.so \
     bin/bench_v4_gcc bin/bench_v4_clang18 bin/bench_v4_clang19 bin/bench_v4_asan

bin:
	mkdir -p bin receipts

bin/softforge_v4_sm86: cuda/softforge_v4_athanor_sm86.cu include/softforge_v4.h | bin
	$(NVCC) -ccbin clang-14 -O3 -arch=sm_86 --fmad=false --ptxas-options=-v -Xcompiler "-Wall -Wextra -Werror" -Iinclude $< -o $@

bin/softforge_v4_sm75.ptx: cuda/softforge_v4_athanor_sm86.cu include/softforge_v4.h | bin
	$(NVCC) -ccbin clang-14 -O3 -arch=sm_75 --fmad=false -ptx -Iinclude $< -o $@

bin/libSoftForgeExtractPass.so: llvm_pass/SoftForgeExtractPass.cpp llvm_pass/SoftForgeDagExtract.h include/softforge_v4.h | bin
	$(CXX_CLANG19) $(LLVM_FLAGS) $< -o $@

bin/libSoftForgeApplyPass.so: llvm_pass/SoftForgeApplyPass.cpp llvm_pass/SoftForgeDagExtract.h include/softforge_v4.h | bin
	$(CXX_CLANG19) $(LLVM_FLAGS) $< -o $@

bin/bench_v4_gcc: capsules/sf4_pqc_simd_port.c bench/bench_v4_athanor.c include/softforge_v4.h capsules/sf4_pqc_simd_port.h | bin
	$(CC_GCC) $(CFLAGS_X86) capsules/sf4_pqc_simd_port.c bench/bench_v4_athanor.c -lm -o $@

bin/bench_v4_clang18: capsules/sf4_pqc_simd_port.c bench/bench_v4_athanor.c include/softforge_v4.h capsules/sf4_pqc_simd_port.h | bin
	$(CC_CLANG18) $(CFLAGS_X86) capsules/sf4_pqc_simd_port.c bench/bench_v4_athanor.c -lm -o $@

bin/bench_v4_clang19: capsules/sf4_pqc_simd_port.c bench/bench_v4_athanor.c include/softforge_v4.h capsules/sf4_pqc_simd_port.h | bin
	$(CC_CLANG19) $(CFLAGS_X86) capsules/sf4_pqc_simd_port.c bench/bench_v4_athanor.c -lm -o $@

bin/bench_v4_asan: capsules/sf4_pqc_simd_port.c bench/bench_v4_athanor.c include/softforge_v4.h capsules/sf4_pqc_simd_port.h | bin
	$(CC_GCC) $(CFLAGS_ASAN) capsules/sf4_pqc_simd_port.c bench/bench_v4_athanor.c -lm -o $@

verify: all
	python3 -B -O verify_softforge_v4.py

clean:
	rm -rf bin/*.o bin/*.bc bin/*.s bin/*.hwm1 bin/*.bin bin/*.ptx bin/bench_v4_* bin/sf4_llvm_bench_* bin/libSoftForge*.so bin/softforge_v4_sm86

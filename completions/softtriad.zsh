#compdef softtriad
# Zsh completion for softtriad v3.0

_softtriad() {
    local -a subcmds
    subcmds=(
        'inspect:Inspect an ELF64 x86-64 binary'
        'decompile:Lift ELF64 machine code into executable C11'
        'fuzz:Run N5 zero-copy snapshot fuzzing'
        'replay:Replay an 88 B HWM1-SL2 handle (auto-detects target)'
        'optimize:Superoptimize a pure C11 function via sandboxed dso-ss'
        'swarm:Run the 1B 3-epoch hydrostatic IPR hybrid swarm'
        'doctor:Check toolchain, CPU ISA, and sandbox readiness'
        'verify:Run full fail-closed verification suite'
        'init:Scaffold a runnable softtriad starter project'
        'watch:Watch a C11 file and auto-run SoftFuzz / dso-ss on save'
    )
    if (( CURRENT == 2 )); then
        _describe 'command' subcmds
    else
        _files
    fi
}
compdef _softtriad softtriad

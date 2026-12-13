# Bash completion for softtriad v3.0
_softtriad_complete() {
    local cur prev words cword
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    local cmds="inspect decompile fuzz replay optimize swarm doctor verify init watch"

    if (( COMP_CWORD == 1 )); then
        COMPREPLY=( $(compgen -W "$cmds -h --help" -- "$cur") )
        return 0
    fi

    case "${COMP_WORDS[1]}" in
        inspect)   COMPREPLY=( $(compgen -W "--json -h --help" -f -- "$cur") ) ;;
        decompile) COMPREPLY=( $(compgen -W "--func -o --out --superopt --check-equiv --report --json" -f -- "$cur") ) ;;
        fuzz)      COMPREPLY=( $(compgen -W "builtin:0 builtin:2 --iters --threads --save-handles --fast --thorough --ci --report --json" -f -- "$cur") ) ;;
        replay)    COMPREPLY=( $(compgen -W "--target --runner --verify-negative-control --json" -f -- "$cur") ) ;;
        optimize)  COMPREPLY=( $(compgen -W "--func --patch --apply --fast --thorough --report --json" -f -- "$cur") ) ;;
        swarm)     COMPREPLY=( $(compgen -W "--agents --threads --report --json" -f -- "$cur") ) ;;
        doctor)    COMPREPLY=( $(compgen -W "--json" -- "$cur") ) ;;
        init)      COMPREPLY=( $(compgen -W "--json" -d -- "$cur") ) ;;
        watch)     COMPREPLY=( $(compgen -W "--func --once --interval --json" -f -- "$cur") ) ;;
        *)         COMPREPLY=() ;;
    esac
}
complete -F _softtriad_complete softtriad

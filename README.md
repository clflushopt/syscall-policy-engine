# eBPF Policy Design Engine

A Haskell DSL for building Linux seccomp-BPF policies. Defines syscall filtering rules using phantom-typed
syscall numbers (x86_64 / AArch64), compiles them to classic BPF instructions via a two-pass symbolic
assembler, and installs the resulting filter through the kernel's seccomp(2) interface.

This was mostly written for a specific use case but can serve as a useful example.

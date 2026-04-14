{-# LANGUAGE DataKinds #-}

-- | Syscall number constants for AArch64 Linux.
--
-- Subset of common syscalls. AArch64 uses a different numbering
-- scheme from x86-64 — this is exactly why the phantom type exists.
--
-- Full table: @/usr/include/asm-generic/unistd.h@ (AArch64 uses
-- the generic syscall table).
module Policy.Syscall.AArch64 where

import Policy.Types (SyscallNr(..), Arch(..))

sys_io_setup :: SyscallNr 'AArch64
sys_io_setup      = SyscallNr 0

sys_read, sys_write :: SyscallNr 'AArch64
sys_read          = SyscallNr 63
sys_write         = SyscallNr 64

sys_openat :: SyscallNr 'AArch64
sys_openat        = SyscallNr 56

sys_close :: SyscallNr 'AArch64
sys_close         = SyscallNr 57

sys_exit :: SyscallNr 'AArch64
sys_exit          = SyscallNr 93

sys_exit_group :: SyscallNr 'AArch64
sys_exit_group    = SyscallNr 94

sys_clone :: SyscallNr 'AArch64
sys_clone         = SyscallNr 220

sys_execve :: SyscallNr 'AArch64
sys_execve        = SyscallNr 221

sys_mmap :: SyscallNr 'AArch64
sys_mmap          = SyscallNr 222

sys_mprotect :: SyscallNr 'AArch64
sys_mprotect      = SyscallNr 226

sys_munmap :: SyscallNr 'AArch64
sys_munmap        = SyscallNr 215

sys_brk :: SyscallNr 'AArch64
sys_brk           = SyscallNr 214

sys_kill :: SyscallNr 'AArch64
sys_kill          = SyscallNr 129

sys_getpid :: SyscallNr 'AArch64
sys_getpid        = SyscallNr 172

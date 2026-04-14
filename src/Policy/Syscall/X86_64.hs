{-# LANGUAGE DataKinds #-}

-- | Syscall number constants for x86-64 Linux.
--
-- These are provided for convenience — a subset of the most common
-- syscalls you'll use in policies and tests.
--
-- Full table: @/usr/include/asm/unistd_64.h@ or
-- @ausyscall --dump@ on a Linux box.
module Policy.Syscall.X86_64 where

import Policy.Types (SyscallNr(..), Arch(..))

-- System calls ordered by number.
-- Source: Linux kernel arch/x86/entry/syscalls/syscall_64.tbl

sys_read, sys_write, sys_open, sys_close :: SyscallNr 'X86_64
sys_read          = SyscallNr 0
sys_write         = SyscallNr 1
sys_open          = SyscallNr 2
sys_close         = SyscallNr 3

sys_stat, sys_fstat, sys_lstat :: SyscallNr 'X86_64
sys_stat          = SyscallNr 4
sys_fstat         = SyscallNr 5
sys_lstat         = SyscallNr 6

sys_poll :: SyscallNr 'X86_64
sys_poll          = SyscallNr 7

sys_lseek, sys_mmap, sys_mprotect, sys_munmap :: SyscallNr 'X86_64
sys_lseek         = SyscallNr 8
sys_mmap          = SyscallNr 9
sys_mprotect      = SyscallNr 10
sys_munmap        = SyscallNr 11

sys_brk :: SyscallNr 'X86_64
sys_brk           = SyscallNr 12

sys_ioctl :: SyscallNr 'X86_64
sys_ioctl         = SyscallNr 16

sys_access :: SyscallNr 'X86_64
sys_access        = SyscallNr 21

sys_pipe :: SyscallNr 'X86_64
sys_pipe          = SyscallNr 22

sys_dup, sys_dup2 :: SyscallNr 'X86_64
sys_dup           = SyscallNr 32
sys_dup2          = SyscallNr 33

sys_socket, sys_connect, sys_accept, sys_sendto, sys_recvfrom :: SyscallNr 'X86_64
sys_socket        = SyscallNr 41
sys_connect       = SyscallNr 42
sys_accept        = SyscallNr 43
sys_sendto        = SyscallNr 44
sys_recvfrom      = SyscallNr 45

sys_bind, sys_listen :: SyscallNr 'X86_64
sys_bind          = SyscallNr 49
sys_listen        = SyscallNr 50

sys_clone :: SyscallNr 'X86_64
sys_clone         = SyscallNr 56

sys_fork :: SyscallNr 'X86_64
sys_fork          = SyscallNr 57

sys_execve :: SyscallNr 'X86_64
sys_execve        = SyscallNr 59

sys_exit :: SyscallNr 'X86_64
sys_exit          = SyscallNr 60

sys_kill :: SyscallNr 'X86_64
sys_kill          = SyscallNr 62

sys_fcntl :: SyscallNr 'X86_64
sys_fcntl         = SyscallNr 72

sys_getdents :: SyscallNr 'X86_64
sys_getdents      = SyscallNr 78

sys_getcwd :: SyscallNr 'X86_64
sys_getcwd        = SyscallNr 79

sys_chdir :: SyscallNr 'X86_64
sys_chdir         = SyscallNr 80

sys_mkdir :: SyscallNr 'X86_64
sys_mkdir         = SyscallNr 83

sys_rmdir :: SyscallNr 'X86_64
sys_rmdir         = SyscallNr 84

sys_unlink :: SyscallNr 'X86_64
sys_unlink        = SyscallNr 87

sys_getuid :: SyscallNr 'X86_64
sys_getuid        = SyscallNr 102

sys_getgid :: SyscallNr 'X86_64
sys_getgid        = SyscallNr 104

sys_getpid :: SyscallNr 'X86_64
sys_getpid        = SyscallNr 39

sys_prctl :: SyscallNr 'X86_64
sys_prctl         = SyscallNr 157

sys_openat :: SyscallNr 'X86_64
sys_openat        = SyscallNr 257

sys_exit_group :: SyscallNr 'X86_64
sys_exit_group    = SyscallNr 231

sys_seccomp :: SyscallNr 'X86_64
sys_seccomp       = SyscallNr 317

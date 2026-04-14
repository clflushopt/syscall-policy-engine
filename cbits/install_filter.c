/*
 * install_filter.c — seccomp-BPF installation shim.
 *
 * On Linux: prctl(PR_SET_NO_NEW_PRIVS) then seccomp(SECCOMP_SET_MODE_FILTER).
 * On non-Linux: stub that prints the program to stderr and returns success.
 */

#include "seccomp_shim.h"
#include <stdio.h>
#include <errno.h>

#ifdef __linux__

#include <sys/syscall.h>
#include <unistd.h>

int install_filter(struct sock_filter *insns, size_t len) {
    struct sock_fprog prog = {
        .len    = (unsigned short)len,
        .filter = insns,
    };

    /* Required before SECCOMP_SET_MODE_FILTER without CAP_SYS_ADMIN.
     * Prevents setuid escalation. Inherited across fork/exec. */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
        return -1;

    /* Prefer seccomp(2) over prctl(PR_SET_SECCOMP) — it returns the
     * notifier fd when SECCOMP_FILTER_FLAG_NEW_LISTENER is set. */
    return (int)syscall(SYS_seccomp,
                        SECCOMP_SET_MODE_FILTER,
                        SECCOMP_FILTER_FLAG_NEW_LISTENER,
                        &prog);
}

#else /* non-Linux stub */

int install_filter(struct sock_filter *insns, size_t len) {
    fprintf(stderr, "[stub] install_filter: %zu instructions\n", len);
    for (size_t i = 0; i < len && i < 16; i++) {
        fprintf(stderr, "  [%3zu] code=0x%04x jt=%u jf=%u k=0x%08x\n",
                i, insns[i].code, insns[i].jt, insns[i].jf, insns[i].k);
    }
    if (len > 16)
        fprintf(stderr, "  ... (%zu more instructions)\n", len - 16);
    return 0;
}

#endif

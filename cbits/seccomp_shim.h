#ifndef SECCOMP_SHIM_H
#define SECCOMP_SHIM_H

#include <stddef.h>
#include <stdint.h>

/*
 * Portable sock_filter definition.
 *
 * On Linux this matches the kernel's struct sock_filter exactly.
 * On non-Linux platforms it's a compatible stand-in so the Haskell
 * FFI and Storable instance can be developed and tested anywhere.
 *
 * Layout: { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; }
 * Total: 8 bytes, no padding on any platform we care about.
 */
#ifdef __linux__
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#else
/* Stand-in for non-Linux development. */
struct sock_filter {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
};

struct sock_fprog {
    unsigned short      len;
    struct sock_filter  *filter;
};

/* Stub constants so the code compiles. */
#define PR_SET_NO_NEW_PRIVS 38
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_FILTER_FLAG_NEW_LISTENER 0
#endif

/*
 * Install a BPF filter program into the kernel's seccomp subsystem.
 *
 * On Linux: calls prctl(PR_SET_NO_NEW_PRIVS) then seccomp(SECCOMP_SET_MODE_FILTER).
 * On non-Linux: stub that returns 0 (success) for development/testing.
 *
 * Parameters:
 *   insns - pointer to array of sock_filter instructions
 *   len   - number of instructions in the array
 *
 * Returns:
 *   >= 0 on success (on Linux: the notifier fd if FLAG_NEW_LISTENER is set)
 *   -1 on error (errno is set)
 */
int install_filter(struct sock_filter *insns, size_t len);

/*
 * Notifier fd operations for SECCOMP_RET_USER_NOTIF — runtime policy
 * decisions where the kernel suspends the calling thread and asks a
 * supervisor process what to do.
 */
int read_notif(int notif_fd, void *req);
int send_verdict(int notif_fd, uint64_t id, int error, int64_t val);

#endif /* SECCOMP_SHIM_H */

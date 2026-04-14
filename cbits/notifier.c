/*
 * notifier.c — seccomp notifier fd operations.
 *
 * SECCOMP_RET_USER_NOTIF suspends the calling thread and writes a
 * notification to the fd returned by seccomp(2). A supervisor reads
 * the notification, inspects arguments (possibly via /proc/PID/mem),
 * and writes back a verdict. The tracee then resumes.
 *
 * These two functions handle the raw ioctl interface.
 * The Haskell side drives an event loop over the fd.
 */

#include "seccomp_shim.h"
#include <stdio.h>
#include <errno.h>

#ifdef __linux__

#include <sys/ioctl.h>
#include <linux/seccomp.h>

int read_notif(int notif_fd, void *req) {
    return ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_RECV, req);
}

int send_verdict(int notif_fd, uint64_t id, int error, int64_t val) {
    struct seccomp_notif_resp resp = {
        .id    = id,
        .error = error,
        .val   = val,
        .flags = 0,
    };
    return ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
}

#else /* non-Linux stub */

int read_notif(int notif_fd, void *req) {
    (void)notif_fd;
    (void)req;
    fprintf(stderr, "[stub] read_notif: not supported on this platform\n");
    errno = ENOSYS;
    return -1;
}

int send_verdict(int notif_fd, uint64_t id, int error, int64_t val) {
    (void)notif_fd;
    (void)id;
    (void)error;
    (void)val;
    fprintf(stderr, "[stub] send_verdict: not supported on this platform\n");
    errno = ENOSYS;
    return -1;
}

#endif

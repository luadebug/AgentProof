// First process of the disposable guest. It loads the virtiofs modules the host kernel
// does not build in, mounts the host's /usr and the session shares, then hands over to
// guest.py. Any failure powers off.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static void fail(const char* what) {
    int console = open("/dev/hvc0", O_WRONLY | O_NOCTTY);
    if (console >= 0) dprintf(console, "agentproof-vm: %s failed\n", what);
    sync();
    reboot(RB_POWER_OFF);
    _exit(1);
}

static void need(int ok, const char* what) {
    if (!ok) fail(what);
}

static void share(const char* tag, const char* target, unsigned long flags) {
    need(mount(tag, target, "virtiofs", flags | MS_NOSUID | MS_NODEV, NULL) == 0, target);
}

int main(void) {
    // The kernel creates the initramfs root world-writable; only /tmp should be.
    need(chmod("/", 0755) == 0, "/");
    need(mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755") == 0, "/dev");
    need(mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == 0, "/proc");
    need(mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == 0, "/sys");
    // The host writes the modules in dependency order as /modules/0.ko, 1.ko, ...
    for (int i = 0;; ++i) {
        char path[64];
        snprintf(path, sizeof path, "/modules/%d.ko", i);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) break;
        need(syscall(SYS_finit_module, fd, "", 0) == 0, path);
        close(fd);
    }
    // On a Linux host /usr is a share from the host and the initramfs only carries the links and
    // modules. Apple's Virtualization.framework boots a self-contained Alpine rootfs in the
    // initramfs instead; its /usr/bin/python3 is already present and no usr share is mounted.
    if (access("/usr/bin/python3", X_OK) != 0)
        share("usr", "/usr", MS_RDONLY);
    // The guard, launcher and agent executable.
    share("boot", "/boot", MS_RDONLY);
    // The FUSE tier (agentproof-fuse=1) mounts /work and /home/agent in guest.py from the host's
    // interception file systems; the virtiofs tier gets them as shares.
    char command[1024] = {};
    int command_fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
    ssize_t used = command_fd >= 0 ? read(command_fd, command, sizeof command - 1) : 0;
    if (command_fd >= 0) close(command_fd);
    const int fuse_tier = used > 0 && strstr(command, "agentproof-fuse=1");
    if (!fuse_tier) {
        share("work", "/work", 0);
        // The agent's own state, for example omp's SQLite databases.
        share("home", "/home/agent", 0);
    }
    // A demonstration job sees the original read-only; other sessions have no such share.
    if (mkdir("/original", 0755) == 0 &&
        mount("original", "/original", "virtiofs", MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0)
        rmdir("/original");
    need(mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "size=256m,mode=1777") == 0, "/tmp");
    need(mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=1m,mode=0755") == 0, "/run");
    char* argv[] = {"python3", "-I", "/boot/guest.py", NULL};
    char* envp[] = {"PATH=/usr/bin", NULL};
    execve("/usr/bin/python3", argv, envp);
    fail("guest supervisor");
}

/* taper-launch: create one TAPER execution domain.
 *
 * usage: taper-launch --root DIR [--ro SRC:DST]... [--rw SRC:DST]...
 *                     [--sock SRC:DST] [--net host|none] [--status-fd N]
 *                     [--broker-fd N] [--sharing allow|deny] -- CMD ARG...
 *
 * The launcher builds fresh user, mount, PID, network, IPC and UTS namespaces,
 * assembles a private root from read-only system mounts and the mapped
 * resources, drops every capability, sets no_new_privs, and installs a seccomp
 * filter. The command then runs as a child of PID 1 of the new PID namespace.
 * SIGKILL on PID 1 therefore removes the complete process tree of the domain.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAXM 256
struct map { char *src, *dst; int ro; };
static struct map maps[MAXM];
static int nmaps;
static char *root;
static int net_host;
static int status_fd = -1;
static int broker_fd = -1;
static int restricted;
#define BROKER_PORT 7070

static void die(const char *m) { fprintf(stderr, "taper-launch: %s: %s\n", m, strerror(errno)); _exit(125); }

static void put(const char *p, const char *s) {
    int f = open(p, O_WRONLY | O_CLOEXEC);
    if (f < 0 || write(f, s, strlen(s)) < 0) die(p);
    close(f);
}

/* Resolve without following any symbolic link. A worker may have planted links in a mapped tree. */
static int open_strict(const char *p) {
    struct open_how h = {.flags = O_PATH | O_CLOEXEC, .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS};
    return syscall(SYS_openat2, AT_FDCWD, p, &h, sizeof h);
}

/* Open the mount target below the private root and create missing components. */
static int open_target(const char *dst, int isdir) {
    char p[4096];
    snprintf(p, sizeof p, "%s", dst);
    int fd = open_strict(root);
    if (fd < 0) die(root);
    char *save = NULL;
    for (char *c = strtok_r(p, "/", &save); c;) {
        char *next = strtok_r(NULL, "/", &save);
        int last = !next, dir = !last || isdir;
        int n = openat(fd, c, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (n < 0 && errno == ENOENT) {
            if (dir) { if (mkdirat(fd, c, 0755) && errno != EEXIST) die(dst); }
            else { int f = openat(fd, c, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0644); if (f < 0) die(dst); close(f); }
            n = openat(fd, c, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        }
        struct stat st;
        if (n < 0 || fstat(n, &st)) die(dst);
        if (S_ISLNK(st.st_mode) || (S_ISDIR(st.st_mode) ? 1 : 0) != dir) { errno = ELOOP; die(dst); }
        close(fd);
        fd = n;
        c = next;
    }
    return fd;
}

static void add(char *spec, int ro) {
    char *c = strchr(spec, ':');
    if (!c || nmaps == MAXM) { errno = EINVAL; die("map"); }
    *c = 0;
    maps[nmaps++] = (struct map){spec, c + 1, ro};
}

/* Clone, restrict, then attach. All three steps use descriptors, so a concurrent rename has no effect. */
static void bind_one(const struct map *m) {
    struct stat st;
    int src = open_strict(m->src);
    if (src < 0 || fstat(src, &st)) die(m->src);
    int tree = syscall(SYS_open_tree, src, "", AT_EMPTY_PATH | OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE);
    if (tree < 0) die("open_tree");
    struct mount_attr a = {.attr_set = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | (m->ro ? MOUNT_ATTR_RDONLY : 0)};
    if (!strncmp(m->dst, "/dev/", 5)) a.attr_set &= ~MOUNT_ATTR_NODEV;
    if (syscall(SYS_mount_setattr, tree, "", AT_EMPTY_PATH | AT_RECURSIVE, &a, sizeof a)) die("mount_setattr");
    int dst = open_target(m->dst, S_ISDIR(st.st_mode));
    if (syscall(SYS_move_mount, tree, "", dst, "", MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH)) die("move_mount");
    close(src); close(tree); close(dst);
}

#define DENY(nr) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
                 BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)

static void filter(void) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),           /* x32 ABI */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        DENY(SYS_mount), DENY(SYS_umount2), DENY(SYS_pivot_root), DENY(SYS_chroot),
        DENY(SYS_move_mount), DENY(SYS_open_tree), DENY(SYS_fsopen), DENY(SYS_fsconfig),
        DENY(SYS_fsmount), DENY(SYS_fspick), DENY(SYS_mount_setattr),
        DENY(SYS_unshare), DENY(SYS_setns), DENY(SYS_ptrace),
        DENY(SYS_process_vm_readv), DENY(SYS_process_vm_writev), DENY(SYS_pidfd_getfd),
        DENY(SYS_bpf), DENY(SYS_perf_event_open), DENY(SYS_userfaultfd),
        DENY(SYS_io_uring_setup), DENY(SYS_io_uring_enter), DENY(SYS_io_uring_register),
        DENY(SYS_keyctl), DENY(SYS_add_key), DENY(SYS_request_key),
        DENY(SYS_kexec_load), DENY(SYS_kexec_file_load), DENY(SYS_init_module),
        DENY(SYS_finit_module), DENY(SYS_delete_module), DENY(SYS_reboot),
        DENY(SYS_swapon), DENY(SYS_swapoff), DENY(SYS_open_by_handle_at),
        /* Hard links and UNIX sockets can carry write access from one domain to another. Only the root domain of a
         * stage keeps them (POSIX semaphores need link): its revocation ends every other domain of the stage. */
        DENY(restricted ? SYS_link : 0x3fffffff), DENY(restricted ? SYS_linkat : 0x3fffffff),
        /* socket families: INET, INET6, NETLINK, and UNIX unless denied. VSOCK and others ignore network namespaces.
         * Delegated domains get no UNIX socket, since such sockets can carry descriptors between domains. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 0, 7),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_NETLINK, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, restricted ? AF_INET : AF_UNIX, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EAFNOSUPPORT),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        /* clone3 hides its flags behind a pointer: report ENOSYS so libc falls back */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
        /* clone with any namespace flag */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID |
                 CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = {.len = sizeof f / sizeof *f, .filter = f};
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p)) die("seccomp");
}

/* A new network namespace has one interface, a loopback that is private to the domain. */
static void loopback_up(void) {
    struct ifreq r = {.ifr_name = "lo"};
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0 || ioctl(s, SIOCGIFFLAGS, &r)) die("loopback");
    r.ifr_flags |= IFF_UP;
    if (ioctl(s, SIOCSIFFLAGS, &r)) die("loopback up");
    close(s);
}

/* The broker channel is a listener on the private loopback. It is bound before the command starts, and only
 * the supervisor keeps it. The network namespace is the identity of the caller. */
static void broker_listener(void) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(BROKER_PORT), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 64)) die("broker listener");
    char byte = 'L', ctl[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec io = {&byte, 1};
    struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = sizeof ctl};
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &s, sizeof s);
    if (sendmsg(broker_fd, &m, 0) != 1) die("broker handover");
    close(s); close(broker_fd);
}

/* Kernel settings must stay read-only even if the supervisor runs as root. */
static void mask_proc(void) {
    const char *ro[] = {"sys", "sysrq-trigger", "irq", "bus", "fs", "acpi", "scsi", "kcore", "keys", "timer_list", "latency_stats", "sched_debug"};
    char p[4096];
    for (unsigned k = 0; k < sizeof ro / sizeof *ro; k++) {
        snprintf(p, sizeof p, "%s/proc/%s", root, ro[k]);
        if (access(p, F_OK)) continue;
        if (mount(p, p, NULL, MS_BIND | MS_REC, NULL)) die(p);
        struct mount_attr a = {.attr_set = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC};
        if (syscall(SYS_mount_setattr, AT_FDCWD, p, AT_RECURSIVE, &a, sizeof a)) die(p);
        if (k >= 7) {                                    /* sensitive files: hide the content, too */
            char z[4096]; snprintf(z, sizeof z, "%s/dev/null", root);
            if (mount("/dev/null", p, NULL, MS_BIND, NULL)) die(p);
        }
    }
}

static void drop_caps(void) {
    for (int c = 0; c <= CAP_LAST_CAP; c++) prctl(PR_CAPBSET_DROP, c, 0, 0, 0);
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2] = {{0}};
    if (syscall(SYS_capset, &h, d)) die("capset");
}

int main(int argc, char **argv) {
    int i = 1;
    for (; i < argc && strcmp(argv[i], "--"); i++) {
        if (i + 1 >= argc) { errno = EINVAL; die("args"); }
        if (!strcmp(argv[i], "--root")) root = argv[++i];
        else if (!strcmp(argv[i], "--ro")) add(argv[++i], 1);
        else if (!strcmp(argv[i], "--rw") || !strcmp(argv[i], "--sock")) add(argv[++i], 0);
        else if (!strcmp(argv[i], "--net")) net_host = !strcmp(argv[++i], "host");
        else if (!strcmp(argv[i], "--broker-fd")) broker_fd = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--sharing")) restricted = !strcmp(argv[++i], "deny");
        else if (!strcmp(argv[i], "--status-fd")) status_fd = atoi(argv[++i]);
        else { errno = EINVAL; die(argv[i]); }
    }
    if (!root || i + 1 >= argc) { errno = EINVAL; die("args"); }
    char **cmd = argv + i + 1;
    char m[64];
    int uid = geteuid(), gid = getegid();

    if (prctl(PR_SET_PDEATHSIG, SIGKILL)) die("pdeathsig");
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS |
                (net_host ? 0 : CLONE_NEWNET))) die("unshare");
    put("/proc/self/setgroups", "deny");
    snprintf(m, sizeof m, "0 %d 1", uid); put("/proc/self/uid_map", m);
    snprintf(m, sizeof m, "0 %d 1", gid); put("/proc/self/gid_map", m);

    pid_t init = fork();
    if (init < 0) die("fork");
    if (init) {                         /* outer process: mirror the exit status of PID 1 */
        int s;
        while (waitpid(init, &s, 0) < 0 && errno == EINTR) ;
        _exit(WIFEXITED(s) ? WEXITSTATUS(s) : 128 + WTERMSIG(s));
    }
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) die("private");
    if (mount("tmpfs", root, "tmpfs", MS_NOSUID | MS_NODEV, "size=64m,mode=755")) die("tmpfs");
    char p[4096];
    const char *d[] = {"/proc", "/tmp", "/dev", "/.old"};
    for (int k = 0; k < 4; k++) { snprintf(p, sizeof p, "%s%s", root, d[k]); mkdir(p, 0755); }
    snprintf(p, sizeof p, "%s/proc", root);
    if (mount("proc", p, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL)) die("proc");
    mask_proc();
    snprintf(p, sizeof p, "%s/tmp", root);
    if (mount("tmpfs", p, "tmpfs", MS_NOSUID | MS_NODEV, "size=64m,mode=1777")) die("tmp");
    const char *dev[] = {"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"};
    for (int k = 0; k < 4; k++) bind_one(&(struct map){(char *)dev[k], (char *)dev[k], 0});
    snprintf(p, sizeof p, "%s/dev/shm", root); mkdir(p, 01777);
    if (mount("tmpfs", p, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=256m,mode=1777")) die("shm");
    const char *std[][2] = {{"/proc/self/fd", "/dev/fd"}, {"/proc/self/fd/0", "/dev/stdin"}, {"/proc/self/fd/1", "/dev/stdout"}, {"/proc/self/fd/2", "/dev/stderr"}};
    for (int k = 0; k < 4; k++) { snprintf(p, sizeof p, "%s%s", root, std[k][1]); if (symlink(std[k][0], p)) die("symlink"); }
    if (!net_host) loopback_up();
    if (broker_fd >= 0) broker_listener();
    const char *ln[][2] = {{"usr/bin", "/bin"}, {"usr/lib", "/lib"}, {"usr/lib64", "/lib64"}, {"usr/sbin", "/sbin"}};
    for (int k = 0; k < 4; k++) { snprintf(p, sizeof p, "%s%s", root, ln[k][1]); if (symlink(ln[k][0], p)) die("symlink"); }
    for (int k = 0; k < nmaps; k++) bind_one(&maps[k]);
    snprintf(p, sizeof p, "%s/.old", root);
    if (syscall(SYS_pivot_root, root, p)) die("pivot_root");
    if (chdir("/") || umount2("/.old", MNT_DETACH) || rmdir("/.old")) die("detach");
    if (mount(NULL, "/", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL)) die("ro root");
    if (sethostname("worker", 6)) die("hostname");
    struct rlimit nofile = {1024, 1024}, core = {0, 0};
    setrlimit(RLIMIT_NOFILE, &nofile); setrlimit(RLIMIT_CORE, &core);
    char *wd = getenv("TAPER_CWD");
    if (wd && chdir(wd)) die("cwd");
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) die("nnp");
    drop_caps();
    if (prctl(PR_SET_DUMPABLE, 0)) die("dumpable");         /* closes /proc/1/fd and /proc/1/mem to the worker */
    filter();

    if (status_fd >= 0) fcntl(status_fd, F_SETFD, FD_CLOEXEC);
    pid_t w = fork();
    if (w < 0) die("fork worker");
    if (!w) { execvp(cmd[0], cmd); die(cmd[0]); }
    int code = 1;
    for (int s;;) {
        /* PID 1 reaps. With --status-fd it reports the end of the command and then
         * stays until every background process of the domain has ended, so that the
         * supervisor keeps one handle on the complete tree. */
        pid_t r = wait(&s);
        if (r == w) {
            code = WIFEXITED(s) ? WEXITSTATUS(s) : 128 + WTERMSIG(s);
            if (status_fd < 0) _exit(code);
            dprintf(status_fd, "%d\n", code);
            close(status_fd);
        }
        if (r < 0 && errno == ECHILD) _exit(code);
    }
}

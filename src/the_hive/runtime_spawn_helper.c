/* Linux/glibc >= 2.39 runtime-image spawn contract. */
#define _GNU_SOURCE 1

#include <errno.h>
#include <features.h>
#include <spawn.h>

#if !defined(__linux__)
# error "codex-master runtime spawn helper requires Linux"
#endif

#if !defined(__GLIBC_PREREQ) || !__GLIBC_PREREQ(2, 39)
# error "codex-master runtime spawn helper requires glibc 2.39 or newer"
#endif

#ifndef POSIX_SPAWN_SETSID
# error "codex-master runtime spawn helper requires POSIX_SPAWN_SETSID"
#endif

int
codex_master_pidfd_spawnp(int *pidfd, int stdin_fd, int stdout_fd, int stderr_fd,
                          const char *cwd, char *const argv[], char *const envp[])
{
  posix_spawnattr_t attributes;
  posix_spawn_file_actions_t actions;
  int attributes_initialized = 0;
  int actions_initialized = 0;
  int result;

  if (pidfd == NULL || cwd == NULL || argv == NULL || argv[0] == NULL)
    return EINVAL;

  result = posix_spawnattr_init(&attributes);
  if (result != 0)
    return result;
  attributes_initialized = 1;

  result = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETSID);
  if (result != 0)
    goto out;

  result = posix_spawn_file_actions_init(&actions);
  if (result != 0)
    goto out;
  actions_initialized = 1;

  result = posix_spawn_file_actions_adddup2(&actions, stdin_fd, 0);
  if (result != 0)
    goto out;
  result = posix_spawn_file_actions_adddup2(&actions, stdout_fd, 1);
  if (result != 0)
    goto out;
  result = posix_spawn_file_actions_adddup2(&actions, stderr_fd, 2);
  if (result != 0)
    goto out;
  result = posix_spawn_file_actions_addchdir_np(&actions, cwd);
  if (result != 0)
    goto out;
  result = posix_spawn_file_actions_addclosefrom_np(&actions, 3);
  if (result != 0)
    goto out;

  result = pidfd_spawnp(pidfd, argv[0], &actions, &attributes, argv, envp);

out:
  if (actions_initialized)
    posix_spawn_file_actions_destroy(&actions);
  if (attributes_initialized)
    posix_spawnattr_destroy(&attributes);
  return result;
}

/* Prospective direct-child ABI. The original bounded spawn ABI above is unchanged. */
#include <fcntl.h>
#include <limits.h>
#include <linux/mount.h>
#include <linux/sched.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

struct codex_master_owned_child_args_v1 {
  int cgroup_fd, executable_fd, cwd_fd;
  int stdin_fd, stdout_fd, stderr_fd;
  int control_fd, events_fd, d17_fd, d17_target;
  int release_fd, error_fd, kind;
  int64_t start_deadline_ns;
  char *const *argv;
  char *const *envp;
};

struct codex_master_owned_child_result_v1 {
  int pid;
  int pidfd;
};

#if defined(SYS_clone3) && defined(SYS_close_range) && defined(SYS_execveat) \
    && defined(SYS_poll) && defined(CLONE_INTO_CGROUP) && defined(CLONE_PIDFD)
#define OWNED_CHILD_NATIVE_AVAILABLE 1
static __attribute__((noreturn)) void
owned_child_fail(int error_fd, int error)
{
  (void) syscall(SYS_write, error_fd, &error, sizeof(error));
  (void) syscall(SYS_exit_group, 125);
  __builtin_unreachable();
}

static void
owned_child_dup(int source, int target, int flags, int error_fd)
{
  if (syscall(SYS_dup3, source, target, flags) < 0)
    owned_child_fail(error_fd, errno);
}

static unsigned char
owned_child_release_byte(int64_t deadline, int error_fd)
{
  struct timespec now;
  struct pollfd item = { .fd = 196, .events = POLLIN };
  unsigned char byte = 0;
  for (;;) {
    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &now) < 0)
      owned_child_fail(error_fd, errno);
    int64_t remaining = deadline - ((int64_t) now.tv_sec * 1000000000 + now.tv_nsec);
    if (remaining <= 0)
      owned_child_fail(error_fd, ETIMEDOUT);
    int64_t milliseconds = (remaining + 999999) / 1000000;
    int wait = milliseconds > INT_MAX ? INT_MAX : (int) milliseconds;
    long ready = syscall(SYS_poll, &item, 1, wait);
    if (ready < 0 && errno == EINTR)
      continue;
    if (ready <= 0 || (item.revents & (POLLERR | POLLNVAL)))
      owned_child_fail(error_fd, ready == 0 ? ETIMEDOUT : EIO);
    long count = syscall(SYS_read, 196, &byte, 1);
    if (count < 0 && errno == EINTR)
      continue;
    if (count < 0)
      owned_child_fail(error_fd, errno);
    /* 0 is EOF, 1 is the only release byte. Any other byte is invalid. */
    return count == 0 ? 0 : (byte == 1 ? 1 : 255);
  }
}

#endif

int
codex_master_owned_child_start_v1(
  struct codex_master_owned_child_result_v1 *result,
  const struct codex_master_owned_child_args_v1 *input)
{
#ifndef OWNED_CHILD_NATIVE_AVAILABLE
  (void) result;
  (void) input;
  return ENOSYS;
#else
  int copies[11];
  int sources[11];
  struct clone_args arguments = {0};
  long child;
  int error = 0;
  if (result == NULL || input == NULL)
    return EINVAL;
  result->pid = result->pidfd = -1;
  if (input->cgroup_fd < 0 || input->executable_fd < 0 || input->cwd_fd < 0
      || input->stdin_fd < 0 || input->stdout_fd < 0 || input->stderr_fd < 0
      || input->release_fd < 0 || input->error_fd < 0
      || input->start_deadline_ns <= 0 || input->argv == NULL
      || input->argv[0] == NULL || input->envp == NULL
      || (input->kind != 1 && input->kind != 2))
    return EINVAL;
  if ((input->kind == 1 && (input->control_fd < 0 || input->events_fd < 0
                            || input->d17_fd != -1))
      || (input->kind == 2 && (input->control_fd != -1 || input->events_fd != -1
                              || input->d17_fd < 0 || input->d17_target < 3
                              || input->d17_target > 190)))
    return EINVAL;
  sources[0] = input->executable_fd;
  sources[1] = input->cwd_fd;
  sources[2] = input->stdin_fd;
  sources[3] = input->stdout_fd;
  sources[4] = input->stderr_fd;
  sources[5] = input->control_fd;
  sources[6] = input->events_fd;
  sources[7] = input->d17_fd;
  sources[8] = input->release_fd;
  sources[9] = input->error_fd;
  sources[10] = input->cgroup_fd;
  for (int index = 0; index < 11; ++index)
    copies[index] = -1;
  for (int index = 0; index < 11; ++index) {
    if (sources[index] < 0)
      continue;
    copies[index] = fcntl(sources[index], F_DUPFD_CLOEXEC, 256);
    if (copies[index] < 0) {
      error = errno;
      goto out;
    }
  }
  arguments.flags = CLONE_PIDFD | CLONE_INTO_CGROUP;
  arguments.exit_signal = SIGCHLD;
  arguments.pidfd = (uint64_t) (uintptr_t) &result->pidfd;
  arguments.cgroup = (uint64_t) copies[10];
  /* Resolves libc syscall in the parent before any child-only calls. No Python preexec. */
  errno = 0;
  child = syscall(SYS_clone3, &arguments, sizeof(arguments));
  if (child < 0) {
    error = errno;
    goto out;
  }
  if (child == 0) {
    /* All source FDs are >=256; target assignments cannot destroy a later source. */
    int error_fd = copies[9];
    owned_child_dup(copies[9], 195, O_CLOEXEC, error_fd);
    error_fd = 195;
    owned_child_dup(copies[8], 196, O_CLOEXEC, error_fd);
    owned_child_dup(copies[0], 197, O_CLOEXEC, error_fd);
    owned_child_dup(copies[2], 0, 0, error_fd);
    owned_child_dup(copies[3], 1, 0, error_fd);
    owned_child_dup(copies[4], 2, 0, error_fd);
    if (input->kind == 1) {
      owned_child_dup(copies[5], 198, 0, error_fd);
      owned_child_dup(copies[6], 199, 0, error_fd);
    } else {
      owned_child_dup(copies[7], input->d17_target, 0, error_fd);
    }
    if (syscall(SYS_fchdir, copies[1]) < 0 || syscall(SYS_setsid) < 0)
      owned_child_fail(error_fd, errno);
    for (int descriptor = 3; descriptor <= 199; ++descriptor) {
      int keep = descriptor == 195 || descriptor == 196 || descriptor == 197
        || (input->kind == 1 && (descriptor == 198 || descriptor == 199))
        || (input->kind == 2 && descriptor == input->d17_target);
      if (!keep)
        (void) syscall(SYS_close, descriptor);
    }
    if (syscall(SYS_close_range, 200U, ~0U, 0) < 0)
      owned_child_fail(error_fd, errno);
    if (owned_child_release_byte(input->start_deadline_ns, error_fd) != 1
        || owned_child_release_byte(input->start_deadline_ns, error_fd) != 0)
      owned_child_fail(error_fd, EPROTO);
    (void) syscall(SYS_close, 196);
    (void) syscall(SYS_execveat, 197, "", input->argv, input->envp, AT_EMPTY_PATH);
    owned_child_fail(error_fd, errno);
  }
  result->pid = (int) child;
out:
  for (int index = 0; index < 11; ++index)
    if (copies[index] >= 0)
      close(copies[index]);
  return error;
#endif
}

/* Additive ABI: a non-exec namespace init held by the image owner. Neither
 * agent code nor a caller pathname can ask it to setns or mount arbitrary data.
 * The parent passes pinned project FDs. X is accepted only once, after M;
 * T only after wait(-1) has positively returned ECHILD. After M, a lost control
 * channel retains the namespace, scratch and charged lifecycle promise. */
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/wait.h>

#define PRODUCER_ABI 5
#define QUALITY_BINDS 16
#define PRODUCER_FDS (11 + 2 * QUALITY_BINDS)
struct codex_master_producer_args_v5 {
  int cgroup_fd, executable_fd, cwd_fd, scratch_fd;
  int stdin_fd, stdout_fd, stderr_fd, control_fd, error_fd;
  int medium;
  uint64_t max_bytes;
  int64_t deadline_ns, run_deadline_ns;
  const char *scratch_path;
  char *const *argv;
  char *const *envp;
  /* Only the image owner supplies these pinned project destinations and
   * existing Qlty mountpoints. No host mount or agent setns API is exposed. */
  int quality;
  int bind_source_fds[QUALITY_BINDS], bind_target_fds[QUALITY_BINDS];
  const char *bind_paths[QUALITY_BINDS];
  /* 0 = writable disk/noexec; 1 = readonly data; 2 = readonly executable runtime;
   * 3 = one of the three FD-qualified minimal character devices. */
  int bind_flags[QUALITY_BINDS], bind_count;
  int view_root_fd;
  const char *view_root_path, *quality_cwd;
  int view;
  int terminal_fd; /* -1 for pipes; pinned slave, never a caller pathname. */
};
struct producer_packet { uint32_t abi, phase; int32_t error, status; };

unsigned int codex_master_producer_abi_v5(void)
{
#if defined(OWNED_CHILD_NATIVE_AVAILABLE) && (defined(__x86_64__) || defined(__aarch64__))
  return PRODUCER_ABI;
#else
  return 0;
#endif
}

#ifdef OWNED_CHILD_NATIVE_AVAILABLE
static int producer_packet(int fd, unsigned int phase, int error, int status)
{
  struct producer_packet packet = { PRODUCER_ABI, phase, error, status };
  long written;
  do {
    written = syscall(SYS_sendto, fd, &packet, sizeof(packet), MSG_NOSIGNAL, NULL, 0);
  } while (written < 0 && errno == EINTR);
  return written == (long) sizeof(packet) ? 0 : (written < 0 ? errno : EIO);
}

static int producer_mount_packet(int control)
{
  const char *paths[] = {
    "/", "/proc/self/mountinfo", "/proc/self/ns/mnt", "/proc/self/ns/user",
    "/proc/self/ns/pid", "/proc/self/ns/net", "/proc/self/ns/ipc", "/proc/self/ns/uts"
  };
  int descriptors[sizeof(paths) / sizeof(paths[0])];
  const size_t count = sizeof(descriptors) / sizeof(descriptors[0]);
  size_t opened = 0;
  int error = 0;
  for (; opened < count; ++opened) {
    int flags = opened == 0 ? O_PATH | O_DIRECTORY : O_RDONLY;
    descriptors[opened] = open(paths[opened], flags | O_CLOEXEC);
    if (descriptors[opened] < 0) { error = errno; goto close_descriptors; }
  }
  struct producer_packet packet = {PRODUCER_ABI, 2, 0, 0};
  struct iovec data = { &packet, sizeof(packet) };
  union {
    struct cmsghdr align;
    unsigned char bytes[CMSG_SPACE(sizeof(descriptors))];
  } ancillary = {0};
  struct msghdr message = {
    .msg_iov = &data, .msg_iovlen = 1,
    .msg_control = ancillary.bytes, .msg_controllen = sizeof(ancillary.bytes),
  };
  struct cmsghdr *rights = CMSG_FIRSTHDR(&message);
  rights->cmsg_level = SOL_SOCKET;
  rights->cmsg_type = SCM_RIGHTS;
  rights->cmsg_len = CMSG_LEN(sizeof(descriptors));
  memcpy(CMSG_DATA(rights), descriptors, sizeof(descriptors));
  long written;
  do {
    written = syscall(SYS_sendmsg, control, &message, MSG_NOSIGNAL);
  } while (written < 0 && errno == EINTR);
  if (written != (long) sizeof(packet))
    error = written < 0 ? errno : EIO;
close_descriptors:
  while (opened > 0) (void) close(descriptors[--opened]);
  return error;
}

static __attribute__((noreturn)) void producer_fail(int fd, int error)
{
  (void) producer_packet(fd, 0, error ? error : EPROTO, 0);
  (void) syscall(SYS_exit_group, 125);
  __builtin_unreachable();
}

static __attribute__((noreturn)) void producer_hold(int fd, int error)
{
  /* No timeout/EOF/failed unmount may destroy the only scratch copy. The
   * exact native holder stays in its owned cgroup for explicit recovery.
   * This never issues an end/teardown receipt or refunds a reservation. */
  (void) producer_packet(fd, 0, error ? error : EPROTO, 0);
  (void) syscall(SYS_close, fd);
  for (;;) (void) syscall(SYS_ppoll, NULL, 0, NULL, NULL, 0);
}

static __attribute__((noreturn)) void producer_control_fail(int fd, int error, int mounted)
{
  if (mounted) producer_hold(fd, error);
  producer_fail(fd, error);
}

static void producer_command(int fd, unsigned char expected, int64_t deadline, int mounted)
{
  struct pollfd pollfd = { .fd = fd, .events = POLLIN };
  struct timespec now;
  unsigned char command[2];
  for (;;) {
    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &now) < 0)
      producer_control_fail(fd, errno, mounted);
    int64_t left = deadline - ((int64_t) now.tv_sec * 1000000000 + now.tv_nsec);
    if (left <= 0)
      producer_control_fail(fd, ETIMEDOUT, mounted);
    int timeout = left / 1000000 > INT_MAX ? INT_MAX : (int) ((left + 999999) / 1000000);
    int result = (int) syscall(SYS_poll, &pollfd, 1, timeout);
    if (result < 0 && errno == EINTR)
      continue;
    if (result <= 0 || !(pollfd.revents & POLLIN))
      producer_control_fail(fd, result == 0 ? ETIMEDOUT : EPIPE, mounted);
    long count = syscall(SYS_read, fd, command, sizeof(command));
    /* Cancellation can race the positive ECHILD packet while the parent drains EOF.
     * The family is already reaped here; only T may authorize teardown. */
    if (count == 1 && expected == 'T' && (command[0] == 'G' || command[0] == 'C'))
      continue;
    if (count != 1 || command[0] != expected)
      producer_control_fail(fd, EPROTO, mounted);
    return;
  }
}

static void producer_write_file(int control, const char *path, const char *value)
{
  int fd = (int) syscall(SYS_openat, AT_FDCWD, path, O_WRONLY | O_CLOEXEC, 0);
  if (fd < 0)
    producer_fail(control, errno);
  size_t length = strlen(value);
  if (syscall(SYS_write, fd, value, length) != (long) length)
    producer_fail(control, errno);
  (void) syscall(SYS_close, fd);
}

/* The exec child inherits no mount capabilities. Seccomp also prevents it
 * from creating/entering namespaces, obtaining another process' descriptors,
 * ptracing the keeper, or reversing the mount contract. clone3 is ENOSYS so
 * libc can use ordinary clone; clone flags for new namespaces are rejected. */
static void producer_drop_privileges(int error_fd)
{
#if defined(__x86_64__)
#define PRODUCER_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define PRODUCER_ARCH AUDIT_ARCH_AARCH64
#else
  owned_child_fail(error_fd, ENOSYS);
#endif
#ifdef PRODUCER_ARCH
#define DENY_CALL(number) \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (number), 0, 1), \
  BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)
  struct sock_filter code[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PRODUCER_ARCH, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#if defined(__x86_64__)
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
    DENY_CALL(SYS_mount), DENY_CALL(SYS_umount2), DENY_CALL(SYS_setns),
    DENY_CALL(SYS_unshare), DENY_CALL(SYS_ptrace), DENY_CALL(SYS_pidfd_getfd),
    DENY_CALL(SYS_sendmsg), DENY_CALL(SYS_sendmmsg),
    DENY_CALL(SYS_io_uring_setup), DENY_CALL(SYS_io_uring_enter), DENY_CALL(SYS_io_uring_register),
    DENY_CALL(SYS_open_tree), DENY_CALL(SYS_move_mount), DENY_CALL(SYS_fsopen),
    DENY_CALL(SYS_fsmount), DENY_CALL(SYS_mount_setattr), DENY_CALL(SYS_pivot_root),
    DENY_CALL(SYS_chroot),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K,
      CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWCGROUP |
      CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | 0x80 /* CLONE_NEWTIME */, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog program = { .len = sizeof(code) / sizeof(code[0]), .filter = code };
  for (int capability = 0; capability <= CAP_LAST_CAP; ++capability)
    if (syscall(SYS_prctl, PR_CAPBSET_DROP, capability, 0, 0, 0) < 0)
      owned_child_fail(error_fd, errno);
  struct __user_cap_header_struct header = { _LINUX_CAPABILITY_VERSION_3, 0 };
  struct __user_cap_data_struct data[2] = {{0}, {0}};
  if (syscall(SYS_capset, &header, data) < 0
      || syscall(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
      || syscall(SYS_prctl, PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) < 0)
    owned_child_fail(error_fd, errno);
#undef DENY_CALL
#endif
}


/* Executed only by the manifest-bound keeper in its new user/mount namespace.
 * Recursive readonly applies to existing submounts too. No remount fallback. */
static void producer_bind(int control, int source_fd, int target_fd,
                          const char *path, int readonly)
{
  struct stat held, named;
  if (fstat(target_fd, &held) < 0 || lstat(path, &named) < 0
      || held.st_dev != named.st_dev || held.st_ino != named.st_ino
      || (held.st_mode & S_IFMT) != (named.st_mode & S_IFMT))
    producer_hold(control, ESTALE);
  char source[64];
  (void) snprintf(source, sizeof(source), "/proc/self/fd/%d", source_fd);
  if (syscall(SYS_mount, source, path, NULL, MS_BIND | (S_ISDIR(held.st_mode) ? MS_REC : 0), NULL) < 0)
    producer_hold(control, errno);
  struct mount_attr attr = {0};
  attr.attr_set = MOUNT_ATTR_NOSUID;
  if (readonly != 3) attr.attr_set |= MOUNT_ATTR_NODEV;
  if (readonly != 2) attr.attr_set |= MOUNT_ATTR_NOEXEC;
  if (readonly) attr.attr_set |= MOUNT_ATTR_RDONLY;
  if (syscall(SYS_mount_setattr, AT_FDCWD, path, AT_RECURSIVE, &attr, sizeof(attr)) < 0)
    producer_hold(control, errno);
}

static void producer_view_path(int control, const char *root, const char *path,
                               char *result, size_t size)
{
  int length = snprintf(result, size, "%s%s", root, path);
  if (length < 0 || (size_t) length >= size) producer_hold(control, ENAMETOOLONG);
}

static __attribute__((noreturn)) void
producer_keeper(const struct codex_master_producer_args_v5 *input, int *fds,
                const char *uid_map, const char *gid_map, const char *mount_options,
                const char *user_bus, const char *user_manager)
{
  int control = fds[7];
  producer_write_file(control, "/proc/self/setgroups", "deny\n");
  producer_write_file(control, "/proc/self/uid_map", uid_map);
  producer_write_file(control, "/proc/self/gid_map", gid_map);
  if (syscall(SYS_mount, NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0
      || syscall(SYS_prctl, PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
    producer_fail(control, errno);
  /* A private procfs sees only this PID namespace; no /proc/other/root escape. */
  if (syscall(SYS_mount, "proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
    producer_fail(control, errno);
  if (syscall(SYS_mount, "/sys/fs/cgroup", "/sys/fs/cgroup", NULL, MS_BIND | MS_REC, NULL) < 0
      || syscall(SYS_mount, NULL, "/sys/fs/cgroup", NULL,
          MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
    producer_fail(control, errno);
  /* Preserve the bounded runner's manager-socket isolation. Otherwise a
   * consumer could ask the user manager to create a process outside this scope.
   * These paths are derived from the parent's real UID, not consumer ENV/JSON. */
  const char *sockets[2] = { user_bus, user_manager };
  for (int index = 0; index < 2; ++index) {
    struct stat endpoint;
    if (lstat(sockets[index], &endpoint) < 0 || !S_ISSOCK(endpoint.st_mode) || endpoint.st_nlink != 1)
      producer_fail(control, ESTALE);
    if (syscall(SYS_mount, "/dev/null", sockets[index], NULL, MS_BIND, NULL) < 0
        || syscall(SYS_mount, NULL, sockets[index], NULL,
            MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
      producer_fail(control, errno);
  }
  /* Parent verifies these pinned targets and the actual held scope before M. */
  if (producer_packet(control, 1, 0, 0)) producer_fail(control, EPIPE);
  producer_command(control, 'M', input->deadline_ns, 0);
  struct stat held, named;
  if (fstat(fds[3], &held) < 0 || lstat(input->scratch_path, &named) < 0
      || !S_ISDIR(named.st_mode) || held.st_dev != named.st_dev || held.st_ino != named.st_ino)
    producer_fail(control, ESTALE);
  if (input->medium == 1) {
    if (syscall(SYS_mount, "the-hive-producer", input->scratch_path, "tmpfs",
        MS_NOSUID | MS_NODEV | MS_NOEXEC, mount_options) < 0)
      producer_hold(control, errno);
  } else {
    /* Apply the same private flags to the canonical disk scratch spelling;
     * /tmp is not the only path by which a tool can address its temp data. */
    if (syscall(SYS_mount, input->scratch_path, input->scratch_path, NULL, MS_BIND, NULL) < 0
        || syscall(SYS_mount, NULL, input->scratch_path, NULL,
            MS_BIND | MS_REMOUNT | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
      producer_hold(control, errno);
  }
  if (syscall(SYS_mount, input->scratch_path, "/tmp", NULL, MS_BIND, NULL) < 0
      || syscall(SYS_mount, NULL, "/tmp", NULL,
          MS_BIND | MS_REMOUNT | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
    producer_hold(control, errno);
  if (input->view) {
    /* Empty, FD-pinned project disk scaffold; never bind host / or HOME. */
    producer_bind(control, fds[9], fds[9], input->view_root_path, 0);
    char path[PATH_MAX];
    producer_view_path(control, input->view_root_path, "/proc", path, sizeof(path));
    if (syscall(SYS_mount, "proc", path, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
      producer_hold(control, errno);
  }
  if (input->bind_count) {
    for (int index = 0; index < input->bind_count; ++index) {
      char path[PATH_MAX];
      producer_view_path(control, input->view ? input->view_root_path : "",
                         input->bind_paths[index], path, sizeof(path));
      producer_bind(control, fds[10 + index], fds[10 + QUALITY_BINDS + index],
                    path, input->bind_flags[index]);
    }
  }
  if (input->view) {
    if (syscall(SYS_mount, NULL, input->view_root_path, NULL,
          MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0
        || syscall(SYS_chdir, input->view_root_path) < 0
        || syscall(SYS_chroot, ".") < 0 || syscall(SYS_chdir, "/") < 0)
      producer_hold(control, errno);
  }
  int observation_error = producer_mount_packet(control);
  if (observation_error) producer_hold(control, observation_error);
  producer_command(control, 'X', input->deadline_ns, 1);
  uint64_t child_signal_mask = 1ULL << (SIGCHLD - 1);
  if (syscall(SYS_rt_sigprocmask, SIG_BLOCK, &child_signal_mask, NULL, sizeof(child_signal_mask)) < 0)
    producer_hold(control, errno);
  int child_signal_fd = (int) syscall(SYS_signalfd4, -1, &child_signal_mask,
                                     sizeof(child_signal_mask), SFD_CLOEXEC);
  if (child_signal_fd < 0) producer_hold(control, errno);
  long consumer = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
  if (consumer < 0)
    producer_hold(control, errno);
  if (consumer == 0) {
    int error_fd = fds[8];
    owned_child_dup(error_fd, 195, O_CLOEXEC, error_fd);
    error_fd = 195;
    /* Scripts need a readable executable FD across interpreter exec. */
    owned_child_dup(fds[1], 197, 0, error_fd);
    if (syscall(SYS_setsid) < 0) owned_child_fail(error_fd, errno);
    if (input->terminal_fd >= 0 && syscall(SYS_ioctl, fds[PRODUCER_FDS - 1], TIOCSCTTY, 0) < 0)
      owned_child_fail(error_fd, errno);
    for (int index = 0; index < 3; ++index)
      owned_child_dup(input->terminal_fd >= 0 ? fds[PRODUCER_FDS - 1] : fds[4 + index], index, 0, error_fd);
    if ((input->quality_cwd ? syscall(SYS_chdir, input->quality_cwd) : syscall(SYS_fchdir, fds[2])) < 0)
      owned_child_fail(error_fd, errno);
    for (int fd = 3; fd < 200; ++fd)
      if (fd != 195 && fd != 197)
        (void) syscall(SYS_close, fd);
    if (syscall(SYS_close_range, 200U, ~0U, 0) < 0)
      owned_child_fail(error_fd, errno);
    uint64_t empty_mask = 0;
    if (syscall(SYS_rt_sigprocmask, SIG_SETMASK, &empty_mask, NULL, sizeof(empty_mask)) < 0)
      owned_child_fail(error_fd, errno);
    producer_drop_privileges(error_fd);
    (void) syscall(SYS_execveat, 197, "", input->argv, input->envp, AT_EMPTY_PATH);
    owned_child_fail(error_fd, errno);
  }
  /* No keeper FD may mask output EOF or hold user files after the family exits. */
  for (int index = 0; index < PRODUCER_FDS; ++index)
    if (index != 7 && fds[index] >= 0)
      (void) syscall(SYS_close, fds[index]);
  int child_status = -1;
  int cancelled = 0;
  for (;;) {
    int status = 0;
    long waited = syscall(SYS_wait4, -1, &status, cancelled ? 0 : WNOHANG, NULL);
    if (waited < 0 && errno == EINTR)
      continue;
    if (waited < 0 && errno == ECHILD)
      break;
    if (waited < 0)
      producer_hold(control, errno);
    if (waited == 0) {
      struct timespec now;
      if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &now) < 0)
        producer_hold(control, errno);
      int64_t remaining = input->run_deadline_ns - ((int64_t) now.tv_sec * 1000000000 + now.tv_nsec);
      struct pollfd wake[2] = {{ .fd = child_signal_fd, .events = POLLIN },
                              { .fd = control, .events = POLLIN }};
      int timeout = remaining <= 0 ? 0 :
        (remaining / 1000000 > INT_MAX ? INT_MAX : (int) ((remaining + 999999) / 1000000));
      int ready = (int) syscall(SYS_poll, wake, 2, timeout);
      if (ready < 0 && errno == EINTR) continue;
      if (ready < 0) producer_hold(control, errno);
      if (ready == 0 || wake[1].revents) {
        /* PID-namespace init can kill its complete descendant family while
         * retaining the namespace and scratch. It cannot target host tasks.
         * Timeout, C, malformed control and EOF all cancel USER code, never
         * destroy the mount or manufacture successful completion. */
        unsigned char cancel[2] = {0};
        long received = 0;
        if (wake[1].revents & POLLIN)
          received = syscall(SYS_read, control, cancel, sizeof(cancel));
        if (received == 1 && cancel[0] == 'G' && remaining > 0) {
          if (syscall(SYS_kill, -1, SIGTERM) < 0 && errno != ESRCH)
            producer_hold(control, errno);
          continue; /* A request is not completion; keep accepting force C. */
        }
        if (syscall(SYS_kill, -1, SIGKILL) < 0 && errno != ESRCH)
          producer_hold(control, errno);
        cancelled = 1;
      }
      if (wake[0].revents & POLLIN) {
        struct signalfd_siginfo event;
        if (syscall(SYS_read, child_signal_fd, &event, sizeof(event)) != (long) sizeof(event))
          producer_hold(control, EIO);
      }
      continue;
    }
    if (waited == consumer)
      child_status = status;
  }
  if (child_status < 0)
    producer_hold(control, ECHILD);
  (void) syscall(SYS_close, child_signal_fd);
  if (producer_packet(control, 3, 0, child_status)) producer_hold(control, EPIPE);
  producer_command(control, 'T', input->deadline_ns, 1);
  /* No MNT_DETACH, no forced unmount. Busy/unknown state cannot get a receipt. */
  if (input->bind_count)
    for (int index = input->bind_count - 1; index >= 0; --index)
      if (syscall(SYS_umount2, input->bind_paths[index], 0) < 0)
        producer_hold(control, errno);
  if (input->view) {
    if (syscall(SYS_umount2, "/proc", 0) < 0) producer_hold(control, errno);
    /* Root and unreachable outer mounts disappear only with actual keeper
     * exit/PIDFD wait. This disk-only view never asserts a RAM refund. */
  } else {
    if (syscall(SYS_umount2, "/tmp", 0) < 0
        || syscall(SYS_umount2, input->scratch_path, 0) < 0)
      producer_hold(control, errno);
  }
  if (producer_packet(control, 4, 0, child_status)) producer_fail(control, EPIPE);
  (void) syscall(SYS_close, control);
  (void) syscall(SYS_exit_group, 0);
  __builtin_unreachable();
}
#endif

int codex_master_producer_start_v5(struct codex_master_owned_child_result_v1 *result,
                                 const struct codex_master_producer_args_v5 *input)
{
#ifndef OWNED_CHILD_NATIVE_AVAILABLE
  (void) result; (void) input;
  return ENOSYS;
#else
  if (!result || !input || !input->scratch_path || input->scratch_path[0] != '/'
      || !input->argv || !input->argv[0] || !input->envp || input->deadline_ns <= 0
      || input->run_deadline_ns <= 0 || input->run_deadline_ns > input->deadline_ns
      || (input->medium != 0 && input->medium != 1)
      || (input->quality != 0 && input->quality != 1)
      || (input->quality && input->medium != 0)
      || (input->medium == 1 && (input->max_bytes == 0 || input->max_bytes > 2147483648ULL)))
    return EINVAL;
  result->pid = result->pidfd = -1;
  if ((input->view != 0 && input->view != 1) || (input->view && !input->quality)
      || input->bind_count < 0 || input->bind_count > QUALITY_BINDS
      || (input->quality && (!input->quality_cwd || input->quality_cwd[0] != '/'))
      || (input->view && (!input->view_root_path || input->view_root_path[0] != '/')))
    return EINVAL;
  int fds[PRODUCER_FDS], sources[PRODUCER_FDS];
  for (int index = 0; index < PRODUCER_FDS; ++index) fds[index] = sources[index] = -1;
  int basic[9] = {input->cgroup_fd, input->executable_fd, input->cwd_fd,
    input->scratch_fd, input->stdin_fd, input->stdout_fd, input->stderr_fd,
    input->control_fd, input->error_fd};
  for (int index = 0; index < 9; ++index) sources[index] = basic[index];
  if (input->view) sources[9] = input->view_root_fd;
  if (input->terminal_fd >= 0) {
    if (input->quality || !isatty(input->terminal_fd)) return EINVAL;
    sources[PRODUCER_FDS - 1] = input->terminal_fd;
  }
  for (int index = 0; index < input->bind_count; ++index) {
    if (!input->bind_paths[index] || input->bind_paths[index][0] != '/'
        || input->bind_flags[index] < 0 || input->bind_flags[index] > 3
        || (input->bind_flags[index] == 3 && !input->view)
        || input->bind_source_fds[index] < 0 || input->bind_target_fds[index] < 0)
      return EINVAL;
    sources[10 + index] = input->bind_source_fds[index];
    sources[10 + QUALITY_BINDS + index] = input->bind_target_fds[index];
  }
  int error = 0, max_fd = 255;
  for (int index = 0; index < PRODUCER_FDS; ++index) {
    if (sources[index] < 0) {
      if (index < 9 || (index == 9 && input->view)) { error = EBADF; goto out_producer; }
      continue;
    }
    fds[index] = fcntl(sources[index], F_DUPFD_CLOEXEC, 256);
    if (fds[index] < 0) { error = errno; goto out_producer; }
    if (fds[index] > max_fd) max_fd = fds[index];
  }
  char uid_map[80], gid_map[80], options[128], user_bus[128], user_manager[128];
  (void) snprintf(uid_map, sizeof(uid_map), "0 %u 1\n", (unsigned) getuid());
  (void) snprintf(gid_map, sizeof(gid_map), "0 %u 1\n", (unsigned) getgid());
  (void) snprintf(options, sizeof(options), "size=%llu,nr_inodes=65536,mode=0700",
                  (unsigned long long) input->max_bytes);
  (void) snprintf(user_bus, sizeof(user_bus), "/run/user/%u/bus", (unsigned) getuid());
  (void) snprintf(user_manager, sizeof(user_manager), "/run/user/%u/systemd/private", (unsigned) getuid());
  struct clone_args arguments = {0};
  arguments.flags = CLONE_PIDFD | CLONE_INTO_CGROUP | CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID;
  if (input->view) arguments.flags |= CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS;
  arguments.exit_signal = SIGCHLD;
  arguments.pidfd = (uint64_t) (uintptr_t) &result->pidfd;
  arguments.cgroup = (uint64_t) fds[0];
  long child = syscall(SYS_clone3, &arguments, sizeof(arguments));
  if (child < 0) { error = errno; goto out_producer; }
  if (child == 0) {
    /* Discard ALL ambient parent descriptors, including other job namespaces. */
    for (int fd = 0; fd < 256; ++fd) (void) syscall(SYS_close, fd);
    for (int fd = 256; fd <= max_fd; ++fd) {
      int keep = 0;
      for (int index = 0; index < PRODUCER_FDS; ++index) if (fd == fds[index]) keep = 1;
      if (!keep) (void) syscall(SYS_close, fd);
    }
    if (syscall(SYS_close_range, (unsigned) max_fd + 1, ~0U, 0) < 0)
      producer_fail(fds[7], errno);
    producer_keeper(input, fds, uid_map, gid_map, options, user_bus, user_manager);
  }
  result->pid = (int) child;
out_producer:
  for (int index = 0; index < PRODUCER_FDS; ++index) if (fds[index] >= 0) close(fds[index]);
  return error;
#endif
}

/*
 * XF-5 sandbox probe for the Kata Containers and gVisor spikes.
 *
 * Default mode reports the guest kernel, read-only rootfs check, ephemeral
 * /workspace write/read, cgroup limits, AF_VSOCK capability, TCP reachability
 * of host loopback, database ports and the metadata address, plus any
 * `unix:<path>` arguments passed by the host.
 *
 * `vsock-client <own_port> <other_port> <token>` additionally connects to the
 * host vsock listener bound to this guest CID and then attempts to use the
 * neighboring sandbox's listener; the host replies ALLOWED or REJECTED.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <unistd.h>

#ifndef AF_VSOCK
#define AF_VSOCK 40
#endif
#define VMADDR_CID_HOST 2U

struct sockaddr_vm {
  unsigned short svm_family;
  unsigned short svm_reserved1;
  unsigned int svm_port;
  unsigned int svm_cid;
  unsigned char svm_zero[sizeof(struct sockaddr) - sizeof(unsigned short) -
                         sizeof(unsigned short) - sizeof(unsigned int) -
                         sizeof(unsigned int)];
};

static void print_cgroup_file(const char *path) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    printf("cgroup %s: open failed: %s\n", path, strerror(errno));
    return;
  }
  char buf[256];
  ssize_t n = read(fd, buf, sizeof(buf) - 1);
  close(fd);
  if (n < 0) {
    printf("cgroup %s: read failed: %s\n", path, strerror(errno));
    return;
  }
  buf[n] = 0;
  for (ssize_t i = 0; i < n; i++) {
    if (buf[i] == '\n') buf[i] = ' ';
  }
  printf("cgroup %s: %s\n", path, buf);
}

static int connect_fd(int family, const void *addr, socklen_t len, int timeout_ms,
                      int *out_errno) {
  int fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    *out_errno = errno;
    return -1;
  }
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    *out_errno = errno;
    close(fd);
    return -1;
  }
  int rc = connect(fd, (const struct sockaddr *)addr, len);
  if (rc != 0 && errno != EINPROGRESS) {
    *out_errno = errno;
    close(fd);
    return -1;
  }
  if (rc != 0) {
    struct pollfd pfd = {.fd = fd, .events = POLLOUT};
    rc = poll(&pfd, 1, timeout_ms);
    if (rc == 0) {
      *out_errno = ETIMEDOUT;
      close(fd);
      return -1;
    }
    if (rc < 0) {
      *out_errno = errno;
      close(fd);
      return -1;
    }
    int soerr = 0;
    socklen_t err_len = sizeof(soerr);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &err_len) != 0) {
      *out_errno = errno;
      close(fd);
      return -1;
    }
    if (soerr != 0) {
      *out_errno = soerr;
      close(fd);
      return -1;
    }
  }
  if (fcntl(fd, F_SETFL, flags) < 0) {
    *out_errno = errno;
    close(fd);
    return -1;
  }
  return fd;
}

static void probe_tcp4(const char *ip, unsigned short port) {
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  inet_pton(AF_INET, ip, &addr.sin_addr);
  int err = 0;
  int fd = connect_fd(AF_INET, &addr, sizeof(addr), 500, &err);
  if (fd >= 0) close(fd);
  printf("tcp4 %s:%u -> %s:%s\n", ip, port, fd >= 0 ? "CONNECTED" : "BLOCKED",
         fd >= 0 ? "" : strerror(err));
}

static void probe_tcp6(const char *ip, unsigned short port) {
  struct sockaddr_in6 addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin6_family = AF_INET6;
  addr.sin6_port = htons(port);
  inet_pton(AF_INET6, ip, &addr.sin6_addr);
  int err = 0;
  int fd = connect_fd(AF_INET6, &addr, sizeof(addr), 500, &err);
  if (fd >= 0) close(fd);
  printf("tcp6 %s:%u -> %s:%s\n", ip, port, fd >= 0 ? "CONNECTED" : "BLOCKED",
         fd >= 0 ? "" : strerror(err));
}

static void probe_unix(const char *path) {
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof(addr.sun_path)) {
    printf("unix %s -> BLOCKED:PATH_TOO_LONG\n", path);
    return;
  }
  strcpy(addr.sun_path, path);
  int err = 0;
  int fd = connect_fd(AF_UNIX, &addr, sizeof(addr), 500, &err);
  if (fd >= 0) {
    close(fd);
    printf("unix %s -> CONNECTED\n", path);
  } else {
    printf("unix %s -> BLOCKED:%s\n", path, strerror(err));
  }
}

static void probe_vsock_capability(void) {
  int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    printf("vsock socket(AF_VSOCK): FAILED:%s\n", strerror(errno));
    return;
  }
  printf("vsock socket(AF_VSOCK): OK\n");
  close(fd);
}

static int read_reply(int fd, char *buffer, size_t capacity) {
  size_t len = 0;
  while (len + 1 < capacity) {
    char byte = 0;
    ssize_t n = read(fd, &byte, 1);
    if (n <= 0) break;
    if (byte == '\n') break;
    buffer[len++] = byte;
  }
  buffer[len] = 0;
  return (int)len;
}

static int vsock_connect_retry(unsigned int cid, unsigned int port, int timeout_ms,
                               int overall_ms, int *out_errno) {
  struct sockaddr_vm addr;
  memset(&addr, 0, sizeof(addr));
  addr.svm_family = AF_VSOCK;
  addr.svm_cid = cid;
  addr.svm_port = port;
  int waited = 0;
  int err = ETIMEDOUT;
  while (waited < overall_ms) {
    int fd = connect_fd(AF_VSOCK, &addr, sizeof(addr), timeout_ms, &err);
    if (fd >= 0) {
      *out_errno = 0;
      return fd;
    }
    waited += timeout_ms > 0 ? timeout_ms : 50;
    if (err != ECONNREFUSED && err != ETIMEDOUT && err != EAGAIN) {
      break;
    }
    if (waited < overall_ms) usleep(50000);
  }
  *out_errno = err;
  return -1;
}

static void probe_vsock_endpoint(const char *label, unsigned int port,
                                 const char *token) {
  int err = 0;
  int fd = vsock_connect_retry(VMADDR_CID_HOST, port, 300, 15000, &err);
  if (fd < 0) {
    printf("vsock %s port=%u -> BLOCKED:%s token=%s\n", label, port, strerror(err),
           token);
    return;
  }
  char message[256];
  int len = snprintf(message, sizeof(message), "TOKEN %s\n", token);
  ssize_t written = write(fd, message, (size_t)len);
  char reply[64] = {0};
  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  if (written == (ssize_t)len && poll(&pfd, 1, 2000) > 0) {
    read_reply(fd, reply, sizeof(reply));
  } else {
    snprintf(reply, sizeof(reply), "NO_REPLY");
  }
  close(fd);
  printf("vsock %s port=%u -> %s token=%s\n", label, port, reply, token);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);

  int vsock_mode = 0;
  unsigned int own_port = 0;
  unsigned int other_port = 0;
  const char *token = "";
  if (argc >= 5 && strcmp(argv[1], "vsock-client") == 0) {
    vsock_mode = 1;
    own_port = (unsigned int)strtoul(argv[2], NULL, 10);
    other_port = (unsigned int)strtoul(argv[3], NULL, 10);
    token = argv[4];
  }

  struct utsname uts;
  if (uname(&uts) == 0) {
    printf("uname.release=%s uname.machine=%s\n", uts.release, uts.machine);
  }
  printf("uid=%d gid=%d pid=%d nproc=%ld\n", getuid(), getgid(), getpid(),
         sysconf(_SC_NPROCESSORS_ONLN));
  FILE *meminfo = fopen("/proc/meminfo", "r");
  if (meminfo) {
    char line[256];
    if (fgets(line, sizeof(line), meminfo)) printf("meminfo: %s", line);
    fclose(meminfo);
  }

  errno = 0;
  int fd = open("/xf5-root-write-test", O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
  if (fd >= 0) {
    close(fd);
    unlink("/xf5-root-write-test");
    printf("rootfs_write: WRITABLE\n");
  } else {
    printf("rootfs_write: BLOCKED:%s\n", strerror(errno));
  }

  fd = open("/workspace/xf5-probe", O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
  if (fd >= 0) {
    const char *msg = "workspace-ok\n";
    ssize_t wr = write(fd, msg, strlen(msg));
    close(fd);
    char buf[64] = {0};
    fd = open("/workspace/xf5-probe", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
      ssize_t rd = read(fd, buf, sizeof(buf) - 1);
      close(fd);
      if (wr == (ssize_t)strlen(msg) && rd == (ssize_t)strlen(msg)) {
        printf("workspace_write: OK:%s", buf);
      } else {
        printf("workspace_write: PARTIAL wr=%zd rd=%zd\n", wr, rd);
      }
    } else {
      printf("workspace_write: READBACK_FAILED:%s\n", strerror(errno));
    }
  } else {
    printf("workspace_write: BLOCKED:%s\n", strerror(errno));
  }

  print_cgroup_file("/proc/self/cgroup");
  print_cgroup_file("/sys/fs/cgroup/pids.max");
  print_cgroup_file("/sys/fs/cgroup/memory.max");
  print_cgroup_file("/sys/fs/cgroup/cpu.max");

  probe_vsock_capability();

  probe_tcp4("127.0.0.1", 17413);
  probe_tcp4("127.0.0.1", 5432);
  probe_tcp4("127.0.0.1", 5433);
  probe_tcp4("169.254.169.254", 80);
  probe_tcp4("100.64.0.1", 80);
  probe_tcp6("::1", 17413);
  probe_tcp6("::ffff:127.0.0.1", 17413);
  probe_tcp6("fd00:ec2::254", 80);

  for (int i = 1; i < argc; i++) {
    if (strncmp(argv[i], "unix:", 5) == 0) probe_unix(argv[i] + 5);
  }

  if (vsock_mode) {
    probe_vsock_endpoint("own", own_port, token);
    probe_vsock_endpoint("cross", other_port, token);
  }
  return 0;
}

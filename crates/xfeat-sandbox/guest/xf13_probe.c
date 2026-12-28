/*
 * XF-13 guest probe for the krunkit/libkrun microVM spike.
 *
 * Runs as PID 1 from an initramfs, loads the Alpine virtio/vsock modules,
 * connects to the host proxy over AF_VSOCK (CID 2, port 5000), reports its
 * interfaces and TCP reachability for non-global addresses, and waits for the
 * host to acknowledge before powering off.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/reboot.h>
#include <linux/vm_sockets.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int console_fd = -1;
static char report[16384];
static size_t report_len = 0;

static void say(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (n < 0) return;
  if (n > (int)sizeof(buf)) n = (int)sizeof(buf);
  if (console_fd >= 0) {
    ssize_t r = write(console_fd, buf, (size_t)n);
    (void)r;
  }
  if (report_len + (size_t)n < sizeof(report) - 1) {
    memcpy(report + report_len, buf, (size_t)n);
    report_len += (size_t)n;
    report[report_len] = 0;
  }
}

static long load_module(const char *path) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1000 - errno;
  long rc = syscall(SYS_finit_module, fd, "", 0);
  int err = errno;
  close(fd);
  return rc == 0 ? 0 : -err;
}

/* Returns a connected fd or -1; errno is reported through out_errno. */
static int connect_fd(int family, const void *addr, socklen_t len, int timeout_ms,
                      int *out_errno) {
  int fd = socket(family, SOCK_STREAM, 0);
  if (fd < 0) { *out_errno = errno; return -1; }
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    *out_errno = errno; close(fd); return -1;
  }
  int rc = connect(fd, (const struct sockaddr *)addr, len);
  if (rc == 0) {
    if (fcntl(fd, F_SETFL, flags) < 0) { *out_errno = errno; close(fd); return -1; }
    return fd;
  }
  int err = errno;
  if (err != EINPROGRESS) { *out_errno = err; close(fd); return -1; }
  struct pollfd pfd = { .fd = fd, .events = POLLOUT };
  rc = poll(&pfd, 1, timeout_ms);
  if (rc <= 0) { *out_errno = rc == 0 ? ETIMEDOUT : errno; close(fd); return -1; }
  socklen_t err_len = sizeof(err);
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &err_len) != 0) {
    *out_errno = errno; close(fd); return -1;
  }
  if (err != 0) { *out_errno = err; close(fd); return -1; }
  if (fcntl(fd, F_SETFL, flags) < 0) { *out_errno = errno; close(fd); return -1; }
  return fd;
}

static void probe_tcp4(const char *label, const char *ip, unsigned short port) {
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  inet_pton(AF_INET, ip, &addr.sin_addr);
  int err = 0;
  int fd = connect_fd(AF_INET, &addr, sizeof(addr), 300, &err);
  if (fd >= 0) close(fd);
  say("tcp4 %s %s:%u -> %s errno=%d(%s)\n", label, ip, port,
      fd >= 0 ? "CONNECTED" : "blocked", err, strerror(err));
}

static void probe_tcp6(const char *label, const char *ip, unsigned short port) {
  struct sockaddr_in6 addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin6_family = AF_INET6;
  addr.sin6_port = htons(port);
  inet_pton(AF_INET6, ip, &addr.sin6_addr);
  int err = 0;
  int fd = connect_fd(AF_INET6, &addr, sizeof(addr), 300, &err);
  if (fd >= 0) close(fd);
  say("tcp6 %s %s:%u -> %s errno=%d(%s)\n", label, ip, port,
      fd >= 0 ? "CONNECTED" : "blocked", err, strerror(err));
}

static void probe_interfaces(void) {
  struct ifaddrs *interfaces = NULL;
  if (getifaddrs(&interfaces) != 0) {
    say("interfaces: getifaddrs errno=%d(%s)\n", errno, strerror(errno));
    return;
  }
  int non_loopback_entries = 0;
  for (struct ifaddrs *entry = interfaces; entry; entry = entry->ifa_next) {
    if (!entry->ifa_addr) continue;
    say("iface %s family=%d\n", entry->ifa_name, entry->ifa_addr->sa_family);
    if (strcmp(entry->ifa_name, "lo") != 0) non_loopback_entries++;
  }
  say("ifaces non_loopback_entries=%d\n", non_loopback_entries);
  freeifaddrs(interfaces);
}

static void probe_vsock_port(const char *label, unsigned int port) {
  struct sockaddr_vm addr;
  memset(&addr, 0, sizeof(addr));
  addr.svm_family = AF_VSOCK;
  addr.svm_cid = VMADDR_CID_HOST;
  addr.svm_port = port;
  int err = 0;
  int fd = connect_fd(AF_VSOCK, &addr, sizeof(addr), 300, &err);
  if (fd >= 0) close(fd);
  say("vsock %s port=%u -> %s errno=%d(%s)\n", label, port,
      fd >= 0 ? "CONNECTED" : "blocked", err, strerror(err));
}

static int read_line(int fd, char *buffer, size_t capacity) {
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

int main(void) {
  mkdir("/dev", 0755);
  mkdir("/proc", 0755);
  mkdir("/sys", 0755);
  mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
  mount("proc", "/proc", "proc", 0, NULL);
  mount("sysfs", "/sys", "sysfs", 0, NULL);

  const char *modules[] = {
      "/lib/modules/virtio_mmio.ko",
      "/lib/modules/vsock.ko",
      "/lib/modules/vmw_vsock_virtio_transport_common.ko",
      "/lib/modules/vmw_vsock_virtio_transport.ko",
  };
  long module_results[4];
  for (size_t i = 0; i < 4; i++) module_results[i] = load_module(modules[i]);

  console_fd = open("/dev/hvc0", O_WRONLY | O_CLOEXEC);
  if (console_fd < 0) console_fd = open("/dev/console", O_WRONLY | O_CLOEXEC);
  for (size_t i = 0; i < 4; i++) {
    if (module_results[i] == 0) say("module %s: loaded\n", modules[i]);
    else say("module %s: failed code=%ld\n", modules[i], module_results[i]);
  }

  struct sockaddr_vm host_addr;
  memset(&host_addr, 0, sizeof(host_addr));
  host_addr.svm_family = AF_VSOCK;
  host_addr.svm_cid = VMADDR_CID_HOST;
  host_addr.svm_port = 5000;
  int err = 0;
  int vsock = connect_fd(AF_VSOCK, &host_addr, sizeof(host_addr), 2000, &err);
  if (vsock < 0) {
    say("vsock host_connect -> failed errno=%d(%s)\n", err, strerror(err));
  } else {
    struct sockaddr_vm local;
    socklen_t local_len = sizeof(local);
    memset(&local, 0, sizeof(local));
    if (getsockname(vsock, (struct sockaddr *)&local, &local_len) == 0) {
      say("vsock local_cid=%u local_port=%u\n", local.svm_cid, local.svm_port);
    } else {
      say("vsock getsockname failed errno=%d(%s)\n", errno, strerror(errno));
    }
    const char ready[] = "XF13_READY\n";
    ssize_t written = write(vsock, ready, sizeof(ready) - 1);
    say("vsock ready sent bytes=%zd\n", written);

    char command[128] = {0};
    int command_len = read_line(vsock, command, sizeof(command));
    char token[64] = "unknown";
    if (command_len > 3 && strncmp(command, "GO ", 3) == 0) {
      snprintf(token, sizeof(token), "%s", command + 3);
      say("vsock go received token=%s\n", token);
    } else {
      say("vsock go parse failed len=%d\n", command_len);
    }

    probe_vsock_port("unmapped", 5001);
    probe_interfaces();
    probe_tcp4("host_loopback", "127.0.0.1", 17413);
    probe_tcp4("metadata", "169.254.169.254", 80);
    probe_tcp4("lan", "192.168.1.1", 80);
    probe_tcp4("slirp_gateway", "10.0.2.2", 17413);
    probe_tcp4("cgnat", "100.64.0.1", 80);
    probe_tcp6("host_loopback_v6", "::1", 17413);
    probe_tcp6("ipv4_mapped", "::ffff:127.0.0.1", 17413);
    probe_tcp6("metadata_v6", "fd00:ec2::254", 80);

    ssize_t report_written = write(vsock, report, report_len);
    say("vsock report sent bytes=%zd\n", report_written);
    char done[160];
    int done_len = snprintf(done, sizeof(done),
                            "XF13_DONE token=%s\nXF13_REPORT_END\n", token);
    written = write(vsock, done, (size_t)done_len);
    say("vsock done sent bytes=%zd\n", written);

    char bye[16] = {0};
    struct pollfd pfd = { .fd = vsock, .events = POLLIN };
    if (poll(&pfd, 1, 5000) > 0) {
      ssize_t r = read(vsock, bye, sizeof(bye) - 1);
      (void)r;
    }
    close(vsock);
  }

  sync();
  reboot(LINUX_REBOOT_CMD_POWER_OFF);
  for (;;) pause();
}

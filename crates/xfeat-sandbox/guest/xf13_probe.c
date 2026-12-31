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

static int console_descriptor = -1;
static char report[16384];
static size_t report_length = 0;

static void say(const char *fmt, ...) {
  char buffer[1024];
  va_list ap;
  va_start(ap, fmt);
  int count = vsnprintf(buffer, sizeof(buffer), fmt, ap);
  va_end(ap);
  if (count < 0) return;
  if (count > (int)sizeof(buffer)) count = (int)sizeof(buffer);
  if (console_descriptor >= 0) {
    ssize_t written = write(console_descriptor, buffer, (size_t)count);
    (void)written;
  }
  if (report_length + (size_t)count < sizeof(report) - 1) {
    memcpy(report + report_length, buffer, (size_t)count);
    report_length += (size_t)count;
    report[report_length] = 0;
  }
}

static long load_module(const char *path) {
  int descriptor = open(path, O_RDONLY | O_CLOEXEC);
  if (descriptor < 0) return -1000 - errno;
  long result = syscall(SYS_finit_module, descriptor, "", 0);
  int error = errno;
  close(descriptor);
  return result == 0 ? 0 : -error;
}

/* Returns a connected descriptor or -1; errno is reported through out_errno. */
static int connect_descriptor(int family, const void *address, socklen_t length,
                              int timeout_ms, int *out_errno) {
  int descriptor = socket(family, SOCK_STREAM, 0);
  if (descriptor < 0) { *out_errno = errno; return -1; }
  int flags = fcntl(descriptor, F_GETFL, 0);
  if (flags < 0 || fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) < 0) {
    *out_errno = errno; close(descriptor); return -1;
  }
  int result = connect(descriptor, (const struct sockaddr *)address, length);
  if (result == 0) {
    if (fcntl(descriptor, F_SETFL, flags) < 0) { *out_errno = errno; close(descriptor); return -1; }
    return descriptor;
  }
  int error = errno;
  if (error != EINPROGRESS) { *out_errno = error; close(descriptor); return -1; }
  struct pollfd poll_descriptor = { .fd = descriptor, .events = POLLOUT };
  result = poll(&poll_descriptor, 1, timeout_ms);
  if (result <= 0) { *out_errno = result == 0 ? ETIMEDOUT : errno; close(descriptor); return -1; }
  socklen_t error_length = sizeof(error);
  if (getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &error, &error_length) != 0) {
    *out_errno = errno; close(descriptor); return -1;
  }
  if (error != 0) { *out_errno = error; close(descriptor); return -1; }
  if (fcntl(descriptor, F_SETFL, flags) < 0) { *out_errno = errno; close(descriptor); return -1; }
  return descriptor;
}

static void probe_tcp4(const char *label, const char *ip, unsigned short port) {
  struct sockaddr_in address;
  memset(&address, 0, sizeof(address));
  address.sin_family = AF_INET;
  address.sin_port = htons(port);
  inet_pton(AF_INET, ip, &address.sin_addr);
  int error = 0;
  int descriptor = connect_descriptor(AF_INET, &address, sizeof(address), 300, &error);
  if (descriptor >= 0) close(descriptor);
  say("tcp4 %s %s:%u -> %s errno=%d(%s)\n", label, ip, port,
      descriptor >= 0 ? "CONNECTED" : "blocked", error, strerror(error));
}

static void probe_tcp6(const char *label, const char *ip, unsigned short port) {
  struct sockaddr_in6 address;
  memset(&address, 0, sizeof(address));
  address.sin6_family = AF_INET6;
  address.sin6_port = htons(port);
  inet_pton(AF_INET6, ip, &address.sin6_addr);
  int error = 0;
  int descriptor = connect_descriptor(AF_INET6, &address, sizeof(address), 300, &error);
  if (descriptor >= 0) close(descriptor);
  say("tcp6 %s %s:%u -> %s errno=%d(%s)\n", label, ip, port,
      descriptor >= 0 ? "CONNECTED" : "blocked", error, strerror(error));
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
  struct sockaddr_vm address;
  memset(&address, 0, sizeof(address));
  address.svm_family = AF_VSOCK;
  address.svm_cid = VMADDR_CID_HOST;
  address.svm_port = port;
  int error = 0;
  int descriptor = connect_descriptor(AF_VSOCK, &address, sizeof(address), 300, &error);
  if (descriptor >= 0) close(descriptor);
  say("vsock %s port=%u -> %s errno=%d(%s)\n", label, port,
      descriptor >= 0 ? "CONNECTED" : "blocked", error, strerror(error));
}

static int read_line(int descriptor, char *buffer, size_t capacity) {
  size_t length = 0;
  while (length + 1 < capacity) {
    char byte = 0;
    ssize_t count = read(descriptor, &byte, 1);
    if (count <= 0) break;
    if (byte == '\n') break;
    buffer[length++] = byte;
  }
  buffer[length] = 0;
  return (int)length;
}

static int valid_token(const char *token) {
  size_t length = strlen(token);
  if (length == 0 || length >= 64) return 0;
  for (size_t index = 0; index < length; index++) {
    char character = token[index];
    if (!((character >= 'a' && character <= 'z') ||
          (character >= 'A' && character <= 'Z') ||
          (character >= '0' && character <= '9') ||
          character == '-' || character == '_')) {
      return 0;
    }
  }
  return 1;
}

static int parse_port(const char *text, unsigned int *port_out) {
  if (text[0] == '\0') return 0;
  unsigned long value = 0;
  for (const char *cursor = text; *cursor != '\0'; cursor++) {
    if (*cursor < '0' || *cursor > '9') return 0;
    value = value * 10UL + (unsigned long)(*cursor - '0');
    if (value > 65535UL) return 0;
  }
  if (value == 0) return 0;
  *port_out = (unsigned int)value;
  return 1;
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
  for (size_t index = 0; index < 4; index++) module_results[index] = load_module(modules[index]);

  console_descriptor = open("/dev/hvc0", O_WRONLY | O_CLOEXEC);
  if (console_descriptor < 0) console_descriptor = open("/dev/console", O_WRONLY | O_CLOEXEC);
  for (size_t index = 0; index < 4; index++) {
    if (module_results[index] == 0) say("module %s: loaded\n", modules[index]);
    else say("module %s: failed code=%ld\n", modules[index], module_results[index]);
  }

  struct sockaddr_vm host_address;
  memset(&host_address, 0, sizeof(host_address));
  host_address.svm_family = AF_VSOCK;
  host_address.svm_cid = VMADDR_CID_HOST;
  host_address.svm_port = 5000;
  int error = 0;
  int vsock = connect_descriptor(AF_VSOCK, &host_address, sizeof(host_address), 2000, &error);
  if (vsock < 0) {
    say("vsock host_connect -> failed errno=%d(%s)\n", error, strerror(error));
  } else {
    struct sockaddr_vm local;
    socklen_t local_length = sizeof(local);
    memset(&local, 0, sizeof(local));
    if (getsockname(vsock, (struct sockaddr *)&local, &local_length) == 0) {
      say("vsock local_cid=%u local_port=%u\n", local.svm_cid, local.svm_port);
    } else {
      say("vsock getsockname failed errno=%d(%s)\n", errno, strerror(errno));
    }
    const char ready[] = "XF13_READY\n";
    ssize_t written = write(vsock, ready, sizeof(ready) - 1);
    say("vsock ready sent bytes=%zd\n", written);

    char command[128] = {0};
    int command_length = read_line(vsock, command, sizeof(command));
    char token[64] = "unknown";
    unsigned int probe_port = 0;
    int go_valid = 0;
    if (command_length > 3 && strncmp(command, "GO ", 3) == 0) {
      char parsed_token[64];
      char parsed_port[16];
      int consumed = 0;
      if (sscanf(command + 3, "%63s %15s%n", parsed_token, parsed_port, &consumed) == 2 &&
          command[3 + consumed] == '\0' &&
          valid_token(parsed_token) &&
          parse_port(parsed_port, &probe_port)) {
        snprintf(token, sizeof(token), "%s", parsed_token);
        go_valid = 1;
      }
    }
    if (!go_valid) {
      say("vsock go parse failed len=%d\n", command_length);
    } else {
      say("vsock go received token=%s\n", token);

      probe_vsock_port("unmapped", 5001);
      probe_interfaces();
      probe_tcp4("host_loopback", "127.0.0.1", (unsigned short)probe_port);
      probe_tcp4("metadata", "169.254.169.254", 80);
      probe_tcp4("lan", "192.168.1.1", 80);
      probe_tcp4("slirp_gateway", "10.0.2.2", (unsigned short)probe_port);
      probe_tcp4("cgnat", "100.64.0.1", 80);
      probe_tcp6("host_loopback_v6", "::1", (unsigned short)probe_port);
      probe_tcp6("ipv4_mapped", "::ffff:127.0.0.1", (unsigned short)probe_port);
      probe_tcp6("metadata_v6", "fd00:ec2::254", 80);

      ssize_t report_written = write(vsock, report, report_length);
      say("vsock report sent bytes=%zd\n", report_written);
      char done[160];
      int done_length = snprintf(done, sizeof(done),
                                 "XF13_DONE token=%s\nXF13_REPORT_END\n", token);
      written = write(vsock, done, (size_t)done_length);
      say("vsock done sent bytes=%zd\n", written);

      char bye[16] = {0};
      struct pollfd poll_descriptor = { .fd = vsock, .events = POLLIN };
      if (poll(&poll_descriptor, 1, 5000) > 0) {
        ssize_t read_count = read(vsock, bye, sizeof(bye) - 1);
        (void)read_count;
      }
    }
    close(vsock);
  }

  sync();
  reboot(LINUX_REBOOT_CMD_POWER_OFF);
  for (;;) pause();
}

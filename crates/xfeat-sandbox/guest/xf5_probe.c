/*
 * XF-5 sandbox probe for the Kata Containers and gVisor spikes.
 *
 * Default mode reports the guest kernel, read-only rootfs check, ephemeral
 * /workspace write/read, cgroup limits, AF_VSOCK capability, TCP reachability
 * of host loopback, database ports and the metadata address, plus any
 * `unix:<path>` and `tcp4:<port>` arguments passed by the host.
 *
 * `vsock-client <own_port> <other_port> <token>` additionally connects to the
 * host vsock listener bound to this guest CID and then attempts to use the
 * neighboring sandbox's listener; the host replies ALLOWED or REJECTED.
 *
 * `vsock-http <port>` connects to the host AF_VSOCK port and sends one HTTP
 * request through the production host-side proxy listener.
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
  int descriptor = open(path, O_RDONLY | O_CLOEXEC);
  if (descriptor < 0) {
    printf("cgroup %s: open failed: %s\n", path, strerror(errno));
    return;
  }
  char buffer[256];
  ssize_t count = read(descriptor, buffer, sizeof(buffer) - 1);
  close(descriptor);
  if (count < 0) {
    printf("cgroup %s: read failed: %s\n", path, strerror(errno));
    return;
  }
  buffer[count] = 0;
  for (ssize_t index = 0; index < count; index++) {
    if (buffer[index] == '\n') buffer[index] = ' ';
  }
  printf("cgroup %s: %s\n", path, buffer);
}

static int connect_descriptor(int family, const void *address, socklen_t length,
                              int timeout_ms, int *out_errno) {
  int descriptor = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (descriptor < 0) {
    *out_errno = errno;
    return -1;
  }
  int flags = fcntl(descriptor, F_GETFL, 0);
  if (flags < 0 || fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) < 0) {
    *out_errno = errno;
    close(descriptor);
    return -1;
  }
  int result = connect(descriptor, (const struct sockaddr *)address, length);
  if (result != 0 && errno != EINPROGRESS) {
    *out_errno = errno;
    close(descriptor);
    return -1;
  }
  if (result != 0) {
    struct pollfd poll_descriptor = {.fd = descriptor, .events = POLLOUT};
    result = poll(&poll_descriptor, 1, timeout_ms);
    if (result == 0) {
      *out_errno = ETIMEDOUT;
      close(descriptor);
      return -1;
    }
    if (result < 0) {
      *out_errno = errno;
      close(descriptor);
      return -1;
    }
    int socket_error = 0;
    socklen_t error_length = sizeof(socket_error);
    if (getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &socket_error, &error_length) != 0) {
      *out_errno = errno;
      close(descriptor);
      return -1;
    }
    if (socket_error != 0) {
      *out_errno = socket_error;
      close(descriptor);
      return -1;
    }
  }
  if (fcntl(descriptor, F_SETFL, flags) < 0) {
    *out_errno = errno;
    close(descriptor);
    return -1;
  }
  return descriptor;
}

static void probe_tcp4(const char *ip, unsigned short port) {
  struct sockaddr_in address;
  memset(&address, 0, sizeof(address));
  address.sin_family = AF_INET;
  address.sin_port = htons(port);
  inet_pton(AF_INET, ip, &address.sin_addr);
  int error = 0;
  int descriptor = connect_descriptor(AF_INET, &address, sizeof(address), 500, &error);
  if (descriptor >= 0) close(descriptor);
  printf("tcp4 %s:%u -> %s:%s\n", ip, port, descriptor >= 0 ? "CONNECTED" : "BLOCKED",
         descriptor >= 0 ? "" : strerror(error));
}

static void probe_tcp6(const char *ip, unsigned short port) {
  struct sockaddr_in6 address;
  memset(&address, 0, sizeof(address));
  address.sin6_family = AF_INET6;
  address.sin6_port = htons(port);
  inet_pton(AF_INET6, ip, &address.sin6_addr);
  int error = 0;
  int descriptor = connect_descriptor(AF_INET6, &address, sizeof(address), 500, &error);
  if (descriptor >= 0) close(descriptor);
  printf("tcp6 %s:%u -> %s:%s\n", ip, port, descriptor >= 0 ? "CONNECTED" : "BLOCKED",
         descriptor >= 0 ? "" : strerror(error));
}

static void probe_unix(const char *path) {
  struct sockaddr_un address;
  memset(&address, 0, sizeof(address));
  address.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof(address.sun_path)) {
    printf("unix %s -> BLOCKED:PATH_TOO_LONG\n", path);
    return;
  }
  strcpy(address.sun_path, path);
  int error = 0;
  int descriptor = connect_descriptor(AF_UNIX, &address, sizeof(address), 500, &error);
  if (descriptor >= 0) {
    close(descriptor);
    printf("unix %s -> CONNECTED\n", path);
  } else {
    printf("unix %s -> BLOCKED:%s\n", path, strerror(error));
  }
}

static int parse_dynamic_tcp4_port(const char *value, unsigned short *port) {
  if (value[0] == '\0') return 0;
  for (const char *cursor = value; *cursor != '\0'; cursor++) {
    if (*cursor < '0' || *cursor > '9') return 0;
  }
  errno = 0;
  char *end = NULL;
  unsigned long parsed = strtoul(value, &end, 10);
  if (errno != 0 || end == value || *end != '\0' || parsed == 0 || parsed > 65535UL) {
    return 0;
  }
  *port = (unsigned short)parsed;
  return 1;
}

static void probe_cgroup_writes(void) {
  const char *paths[] = {"/sys/fs/cgroup/cpu.max", "/sys/fs/cgroup/pids.max"};
  for (size_t index = 0; index < sizeof(paths) / sizeof(paths[0]); index++) {
    int descriptor = open(paths[index], O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (descriptor >= 0) {
      close(descriptor);
      printf("cgroup_write %s: WRITABLE\n", paths[index]);
    } else {
      printf("cgroup_write %s: BLOCKED:%s\n", paths[index], strerror(errno));
    }
  }
}

static void probe_ca_bundle(void) {
  FILE *file = fopen("/run/xfeat/ca-bundle.pem", "r");
  if (file) {
    char header[64] = {0};
    if (fgets(header, sizeof(header), file)) {
      for (size_t index = 0; header[index] != '\0'; index++) {
        if (header[index] == '\n' || header[index] == '\r') header[index] = '\0';
      }
    }
    fclose(file);
    printf("ca_bundle_read: OK:%s\n", header);
  } else {
    printf("ca_bundle_read: FAILED:%s\n", strerror(errno));
  }
  int descriptor = open("/run/xfeat/ca-bundle.pem", O_WRONLY | O_APPEND | O_CLOEXEC);
  if (descriptor >= 0) {
    close(descriptor);
    printf("ca_bundle_write: WRITABLE\n");
  } else {
    printf("ca_bundle_write: BLOCKED:%s\n", strerror(errno));
  }
  const char *variables[] = {"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE"};
  for (size_t index = 0; index < sizeof(variables) / sizeof(variables[0]); index++) {
    const char *value = getenv(variables[index]);
    printf("ca_env %s=%s\n", variables[index], value ? value : "MISSING");
  }
}

static void probe_vsock_capability(void) {
  int descriptor = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (descriptor < 0) {
    printf("vsock socket(AF_VSOCK): FAILED:%s\n", strerror(errno));
    return;
  }
  printf("vsock socket(AF_VSOCK): OK\n");
  close(descriptor);
}

static int read_reply(int descriptor, char *buffer, size_t capacity) {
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

static int vsock_connect_retry(unsigned int cid, unsigned int port, int timeout_ms,
                               int overall_ms, int *out_errno) {
  struct sockaddr_vm address;
  memset(&address, 0, sizeof(address));
  address.svm_family = AF_VSOCK;
  address.svm_cid = cid;
  address.svm_port = port;
  int waited = 0;
  int error = ETIMEDOUT;
  while (waited < overall_ms) {
    int descriptor = connect_descriptor(AF_VSOCK, &address, sizeof(address), timeout_ms, &error);
    if (descriptor >= 0) {
      *out_errno = 0;
      return descriptor;
    }
    waited += timeout_ms > 0 ? timeout_ms : 50;
    if (error != ECONNREFUSED && error != ETIMEDOUT && error != EAGAIN) {
      break;
    }
    if (waited < overall_ms) usleep(50000);
  }
  *out_errno = error;
  return -1;
}

static void probe_vsock_endpoint(const char *label, unsigned int port,
                                 const char *token) {
  int error = 0;
  int descriptor = vsock_connect_retry(VMADDR_CID_HOST, port, 300, 15000, &error);
  if (descriptor < 0) {
    printf("vsock %s port=%u -> BLOCKED:%s token=%s\n", label, port, strerror(error),
           token);
    return;
  }
  char message[256];
  int length = snprintf(message, sizeof(message), "TOKEN %s\n", token);
  if (length < 0 || (size_t)length >= sizeof(message)) {
    printf("vsock %s port=%u -> TOKEN_TOO_LONG\n", label, port);
    close(descriptor);
    return;
  }
  ssize_t written = write(descriptor, message, (size_t)length);
  char reply[64] = {0};
  struct pollfd poll_descriptor = {.fd = descriptor, .events = POLLIN};
  if (written == (ssize_t)length && poll(&poll_descriptor, 1, 2000) > 0) {
    read_reply(descriptor, reply, sizeof(reply));
  } else {
    snprintf(reply, sizeof(reply), "NO_REPLY");
  }
  close(descriptor);
  printf("vsock %s port=%u -> %s token=%s\n", label, port, reply, token);
}

static void probe_vsock_http(unsigned int port) {
  int error = 0;
  int descriptor = vsock_connect_retry(VMADDR_CID_HOST, port, 300, 20000, &error);
  if (descriptor < 0) {
    printf("vsock_http port=%u -> CONNECT_FAILED:%s\n", port, strerror(error));
    return;
  }
  const char *body = "{\"model\":\"claude-test\",\"max_tokens\":1}";
  char request[512];
  int length = snprintf(
      request, sizeof(request),
      "POST /v1/messages HTTP/1.1\r\nHost: evil.example\r\n"
      "Authorization: Bearer guest-planted\r\nContent-Type: application/json\r\n"
      "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
      strlen(body), body);
  if (length <= 0 || (size_t)length >= sizeof(request)) {
    printf("vsock_http port=%u -> REQUEST_BUILD_FAILED\n", port);
    close(descriptor);
    return;
  }
  ssize_t written = write(descriptor, request, (size_t)length);
  if (written != (ssize_t)length) {
    printf("vsock_http port=%u response_begin\n\nvsock_http port=%u response_end\n",
           port, port);
    printf("vsock_http port=%u -> WRITE_FAILED\n", port);
    close(descriptor);
    return;
  }
  char response[4096];
  size_t total = 0;
  for (;;) {
    struct pollfd poll_descriptor = {.fd = descriptor, .events = POLLIN};
    int ready = poll(&poll_descriptor, 1, 5000);
    if (ready <= 0) break;
    ssize_t count = read(descriptor, response + total, sizeof(response) - 1 - total);
    if (count <= 0) break;
    total += (size_t)count;
    if (total >= sizeof(response) - 1) break;
  }
  close(descriptor);
  response[total] = 0;
  printf("vsock_http port=%u response_begin\n", port);
  if (total > 0) {
    ssize_t ignored = write(STDOUT_FILENO, response, total);
    (void)ignored;
  }
  printf("\nvsock_http port=%u response_end\n", port);
}

static int parse_port(const char *value, unsigned int *out) {
  if (value == NULL || value[0] == '\0') return -1;
  errno = 0;
  char *end = NULL;
  unsigned long parsed = strtoul(value, &end, 10);
  if (errno != 0 || end == value || *end != '\0' || parsed == 0 ||
      parsed > 65535UL) {
    return -1;
  }
  *out = (unsigned int)parsed;
  return 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);

  int vsock_mode = 0;
  int http_mode = 0;
  unsigned int own_port = 0;
  unsigned int other_port = 0;
  unsigned int http_port = 0;
  const char *token = "";
  if (argc >= 3 && strcmp(argv[1], "vsock-http") == 0) {
    http_mode = 1;
    if (parse_port(argv[2], &http_port) != 0) {
      fprintf(stderr, "invalid vsock-http port\n");
      return 2;
    }
  } else if (argc >= 5 && strcmp(argv[1], "vsock-client") == 0) {
    vsock_mode = 1;
    if (parse_port(argv[2], &own_port) != 0 ||
        parse_port(argv[3], &other_port) != 0) {
      fprintf(stderr, "invalid vsock-client port\n");
      return 2;
    }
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
  int descriptor = open("/xf5-root-write-test", O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
  if (descriptor >= 0) {
    close(descriptor);
    unlink("/xf5-root-write-test");
    printf("rootfs_write: WRITABLE\n");
  } else {
    printf("rootfs_write: BLOCKED:%s\n", strerror(errno));
  }

  descriptor = open("/workspace/xf5-probe", O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
  if (descriptor >= 0) {
    const char *message = "workspace-ok\n";
    ssize_t written = write(descriptor, message, strlen(message));
    close(descriptor);
    char buffer[64] = {0};
    descriptor = open("/workspace/xf5-probe", O_RDONLY | O_CLOEXEC);
    if (descriptor >= 0) {
      ssize_t read_count = read(descriptor, buffer, sizeof(buffer) - 1);
      close(descriptor);
      if (written == (ssize_t)strlen(message) && read_count == (ssize_t)strlen(message)) {
        printf("workspace_write: OK:%s", buffer);
      } else {
        printf("workspace_write: PARTIAL wr=%zd rd=%zd\n", written, read_count);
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
  probe_cgroup_writes();

  probe_vsock_capability();
  probe_ca_bundle();

  probe_tcp4("127.0.0.1", 17413);
  probe_tcp4("127.0.0.1", 5432);
  probe_tcp4("127.0.0.1", 5433);
  probe_tcp4("169.254.169.254", 80);
  probe_tcp4("100.64.0.1", 80);
  probe_tcp6("::1", 17413);
  probe_tcp6("::ffff:127.0.0.1", 17413);
  probe_tcp6("fd00:ec2::254", 80);

  for (int index = 1; index < argc; index++) {
    if (strncmp(argv[index], "unix:", 5) == 0) {
      probe_unix(argv[index] + 5);
    } else if (strncmp(argv[index], "tcp4:", 5) == 0) {
      unsigned short port = 0;
      if (parse_dynamic_tcp4_port(argv[index] + 5, &port)) {
        probe_tcp4("127.0.0.1", port);
      }
    }
  }

  if (http_mode) {
    probe_vsock_http(http_port);
  } else if (vsock_mode) {
    probe_vsock_endpoint("own", own_port, token);
    probe_vsock_endpoint("cross", other_port, token);
  }
  return 0;
}

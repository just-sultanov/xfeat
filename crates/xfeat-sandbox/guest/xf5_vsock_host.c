/*
 * XF-5 host-side AF_VSOCK listener helper.
 *
 * Binds one listener to the requested host vsock port. On every accept() it
 * inspects sockaddr_vm.svm_cid and allows the peer only when it equals the
 * configured sandbox guest CID, proving the `svm_cid == guest_cid` rule.
 *
 * Usage: xf5_vsock_host listen <port> <expected_cid> <connections> <timeout_ms>
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef AF_VSOCK
#define AF_VSOCK 40
#endif
#define VMADDR_CID_ANY 0xFFFFFFFFU

struct sockaddr_vm {
  unsigned short svm_family;
  unsigned short svm_reserved1;
  unsigned int svm_port;
  unsigned int svm_cid;
  unsigned char svm_zero[sizeof(struct sockaddr) - sizeof(unsigned short) -
                         sizeof(unsigned short) - sizeof(unsigned int) -
                         sizeof(unsigned int)];
};

static long long now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static void read_token(int fd, char *buffer, size_t capacity) {
  size_t len = 0;
  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  if (poll(&pfd, 1, 1000) <= 0) return;
  while (len + 1 < capacity) {
    char byte = 0;
    ssize_t n = read(fd, &byte, 1);
    if (n <= 0) break;
    if (byte == '\n') break;
    buffer[len++] = byte;
  }
  buffer[len] = 0;
  if (strncmp(buffer, "TOKEN ", 6) == 0) {
    memmove(buffer, buffer + 6, strlen(buffer + 6) + 1);
  }
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc != 6 || strcmp(argv[1], "listen") != 0) {
    fprintf(stderr,
            "usage: %s listen <port> <expected_cid> <connections> <timeout_ms>\n",
            argv[0]);
    return 2;
  }
  unsigned int port = (unsigned int)strtoul(argv[2], NULL, 10);
  unsigned int expected_cid = (unsigned int)strtoul(argv[3], NULL, 10);
  int expected_connections = atoi(argv[4]);
  int timeout_ms = atoi(argv[5]);

  int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    printf("vsock_host port=%u -> SOCKET_FAILED:%s\n", port, strerror(errno));
    return 1;
  }
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_vm addr;
  memset(&addr, 0, sizeof(addr));
  addr.svm_family = AF_VSOCK;
  addr.svm_cid = VMADDR_CID_ANY;
  addr.svm_port = port;
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    printf("vsock_host port=%u -> BIND_FAILED:%s\n", port, strerror(errno));
    close(fd);
    return 1;
  }
  if (listen(fd, 8) < 0) {
    printf("vsock_host port=%u -> LISTEN_FAILED:%s\n", port, strerror(errno));
    close(fd);
    return 1;
  }
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    printf("vsock_host port=%u -> FCNTL_FAILED:%s\n", port, strerror(errno));
    close(fd);
    return 1;
  }
  printf("vsock_host port=%u expected_cid=%u -> LISTENING\n", port, expected_cid);

  int accepted = 0;
  long long deadline = now_ms() + timeout_ms;
  while (accepted < expected_connections && now_ms() < deadline) {
    struct sockaddr_vm peer;
    socklen_t peer_len = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    int client = accept(fd, (struct sockaddr *)&peer, &peer_len);
    if (client < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        usleep(10000);
        continue;
      }
      printf("vsock_host port=%u -> ACCEPT_FAILED:%s\n", port, strerror(errno));
      close(fd);
      return 1;
    }
    accepted++;
    char token[128] = {0};
    read_token(client, token, sizeof(token));
    int allowed = peer.svm_cid == expected_cid;
    printf("vsock_host port=%u accept=%d peer_cid=%u expected_cid=%u token=%s -> %s\n",
           port, accepted, peer.svm_cid, expected_cid, token,
           allowed ? "ALLOWED" : "REJECTED");
    const char *reply = allowed ? "ALLOWED\n" : "REJECTED\n";
    ssize_t written = write(client, reply, strlen(reply));
    (void)written;
    close(client);
  }
  close(fd);
  if (accepted < expected_connections) {
    printf("vsock_host port=%u done accepts=%d status=TIMEOUT\n", port, accepted);
    return 1;
  }
  printf("vsock_host port=%u done accepts=%d status=OK\n", port, accepted);
  return 0;
}

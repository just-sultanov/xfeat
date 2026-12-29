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

static void read_token(int descriptor, char *buffer, size_t capacity) {
  size_t length = 0;
  struct pollfd poll_descriptor = {.fd = descriptor, .events = POLLIN};
  if (poll(&poll_descriptor, 1, 1000) <= 0) return;
  while (length + 1 < capacity) {
    char byte = 0;
    ssize_t count = read(descriptor, &byte, 1);
    if (count <= 0) break;
    if (byte == '\n') break;
    buffer[length++] = byte;
  }
  buffer[length] = 0;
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

  int descriptor = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (descriptor < 0) {
    printf("vsock_host port=%u -> SOCKET_FAILED:%s\n", port, strerror(errno));
    return 1;
  }
  int enabled = 1;
  setsockopt(descriptor, SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof(enabled));
  struct sockaddr_vm address;
  memset(&address, 0, sizeof(address));
  address.svm_family = AF_VSOCK;
  address.svm_cid = VMADDR_CID_ANY;
  address.svm_port = port;
  if (bind(descriptor, (struct sockaddr *)&address, sizeof(address)) < 0) {
    printf("vsock_host port=%u -> BIND_FAILED:%s\n", port, strerror(errno));
    close(descriptor);
    return 1;
  }
  if (listen(descriptor, 8) < 0) {
    printf("vsock_host port=%u -> LISTEN_FAILED:%s\n", port, strerror(errno));
    close(descriptor);
    return 1;
  }
  int flags = fcntl(descriptor, F_GETFL, 0);
  if (flags < 0 || fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) < 0) {
    printf("vsock_host port=%u -> FCNTL_FAILED:%s\n", port, strerror(errno));
    close(descriptor);
    return 1;
  }
  printf("vsock_host port=%u expected_cid=%u -> LISTENING\n", port, expected_cid);

  int accepted = 0;
  long long deadline = now_ms() + timeout_ms;
  while (accepted < expected_connections && now_ms() < deadline) {
    struct sockaddr_vm peer;
    socklen_t peer_length = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    int connection = accept(descriptor, (struct sockaddr *)&peer, &peer_length);
    if (connection < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        usleep(10000);
        continue;
      }
      printf("vsock_host port=%u -> ACCEPT_FAILED:%s\n", port, strerror(errno));
      close(descriptor);
      return 1;
    }
    accepted++;
    char token[128] = {0};
    read_token(connection, token, sizeof(token));
    int allowed = peer.svm_cid == expected_cid;
    printf("vsock_host port=%u accept=%d peer_cid=%u expected_cid=%u token=%s -> %s\n",
           port, accepted, peer.svm_cid, expected_cid, token,
           allowed ? "ALLOWED" : "REJECTED");
    const char *reply = allowed ? "ALLOWED\n" : "REJECTED\n";
    ssize_t written = write(connection, reply, strlen(reply));
    (void)written;
    close(connection);
  }
  close(descriptor);
  if (accepted < expected_connections) {
    printf("vsock_host port=%u done accepts=%d status=TIMEOUT\n", port, accepted);
    return 1;
  }
  printf("vsock_host port=%u done accepts=%d status=OK\n", port, accepted);
  return 0;
}

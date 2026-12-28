#include <errno.h>
#include <linux/vm_sockets.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int send_all(int fd, const char *buffer, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ssize_t sent = send(fd, buffer + offset, length - offset, 0);
        if (sent < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        offset += (size_t)sent;
    }
    return 0;
}

static int relay_to_unix(int vsock, const char *socket_path) {
    int unix_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (unix_fd < 0) {
        perror("xf7-vsock-bridge: unix socket");
        return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(socket_path) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "xf7-vsock-bridge: unix socket path too long\n");
        close(unix_fd);
        return 1;
    }
    strcpy(addr.sun_path, socket_path);
    if (connect(unix_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("xf7-vsock-bridge: connect unix");
        close(unix_fd);
        return 1;
    }
    char buffer[4096];
    for (;;) {
        ssize_t n = recv(vsock, buffer, sizeof(buffer), 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("xf7-vsock-bridge: recv vsock");
            close(unix_fd);
            return 1;
        }
        if (n == 0) {
            break;
        }
        if (send_all(unix_fd, buffer, (size_t)n) != 0) {
            perror("xf7-vsock-bridge: send unix");
            close(unix_fd);
            return 1;
        }
    }
    shutdown(unix_fd, SHUT_WR);
    for (;;) {
        ssize_t n = recv(unix_fd, buffer, sizeof(buffer), 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("xf7-vsock-bridge: recv unix");
            close(unix_fd);
            return 1;
        }
        if (n == 0) {
            break;
        }
        if (send_all(vsock, buffer, (size_t)n) != 0) {
            perror("xf7-vsock-bridge: send vsock");
            close(unix_fd);
            return 1;
        }
    }
    close(unix_fd);
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 5) {
        fprintf(stderr, "usage: xf7-vsock-bridge <port> <expected-cid> <unix-socket> <connections>\n");
        return 2;
    }
    unsigned int port = (unsigned int)strtoul(argv[1], NULL, 10);
    unsigned int expected_cid = (unsigned int)strtoul(argv[2], NULL, 10);
    const char *socket_path = argv[3];
    int connections = atoi(argv[4]);
    if (port == 0 || expected_cid == 0 || connections <= 0) {
        fprintf(stderr, "xf7-vsock-bridge: invalid arguments\n");
        return 2;
    }
    int listener = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (listener < 0) {
        perror("xf7-vsock-bridge: socket");
        return 1;
    }
    int reuse = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_port = port;
    addr.svm_cid = VMADDR_CID_ANY;
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("xf7-vsock-bridge: bind");
        close(listener);
        return 1;
    }
    if (listen(listener, 8) != 0) {
        perror("xf7-vsock-bridge: listen");
        close(listener);
        return 1;
    }
    printf("xf7: vsock_bridge port=%u expected_cid=%u listening=true\n", port, expected_cid);
    int accepted = 0;
    int failures = 0;
    while (accepted < connections) {
        struct sockaddr_vm peer;
        socklen_t peer_len = sizeof(peer);
        memset(&peer, 0, sizeof(peer));
        int conn = accept(listener, (struct sockaddr *)&peer, &peer_len);
        if (conn < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("xf7-vsock-bridge: accept");
            failures++;
            break;
        }
        accepted++;
        if (peer.svm_cid != expected_cid) {
            printf("xf7: vsock_bridge accept=%d peer_cid=%u expected_cid=%u -> REJECTED\n",
                   accepted, peer.svm_cid, expected_cid);
            close(conn);
            failures++;
            continue;
        }
        printf("xf7: vsock_bridge accept=%d peer_cid=%u expected_cid=%u -> ALLOWED\n",
               accepted, peer.svm_cid, expected_cid);
        if (relay_to_unix(conn, socket_path) != 0) {
            failures++;
        }
        close(conn);
    }
    close(listener);
    printf("xf7: vsock_bridge done accepts=%d failures=%d\n", accepted, failures);
    return failures == 0 ? 0 : 1;
}
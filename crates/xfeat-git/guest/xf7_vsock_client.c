#include <errno.h>
#include <linux/vm_sockets.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static int connect_vsock(unsigned int port) {
    struct timespec deadline;
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += 8;
    for (;;) {
        int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
        if (fd < 0) {
            perror("xf7-vsock-client: socket");
            return -1;
        }
        struct sockaddr_vm addr;
        memset(&addr, 0, sizeof(addr));
        addr.svm_family = AF_VSOCK;
        addr.svm_port = port;
        addr.svm_cid = VMADDR_CID_HOST;
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return fd;
        }
        close(fd);
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec > deadline.tv_sec ||
            (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec)) {
            fprintf(stderr, "xf7-vsock-client: connect failed: %s\n", strerror(errno));
            return -1;
        }
        usleep(100 * 1000);
    }
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: xf7-vsock-client <port>\n");
        return 2;
    }
    unsigned int port = (unsigned int)strtoul(argv[1], NULL, 10);
    if (port == 0) {
        fprintf(stderr, "xf7-vsock-client: invalid port\n");
        return 2;
    }
    int vsock = connect_vsock(port);
    if (vsock < 0) {
        return 1;
    }
    char buffer[4096];
    for (;;) {
        ssize_t n = read(STDIN_FILENO, buffer, sizeof(buffer));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("xf7-vsock-client: read stdin");
            close(vsock);
            return 1;
        }
        if (n == 0) {
            break;
        }
        ssize_t offset = 0;
        while (offset < n) {
            ssize_t sent = send(vsock, buffer + offset, (size_t)(n - offset), 0);
            if (sent < 0) {
                if (errno == EINTR) {
                    continue;
                }
                perror("xf7-vsock-client: send");
                close(vsock);
                return 1;
            }
            offset += sent;
        }
    }
    shutdown(vsock, SHUT_WR);
    for (;;) {
        ssize_t n = recv(vsock, buffer, sizeof(buffer), 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("xf7-vsock-client: recv");
            close(vsock);
            return 1;
        }
        if (n == 0) {
            break;
        }
        ssize_t offset = 0;
        while (offset < n) {
            ssize_t written = write(STDOUT_FILENO, buffer + offset, (size_t)(n - offset));
            if (written < 0) {
                if (errno == EINTR) {
                    continue;
                }
                perror("xf7-vsock-client: write stdout");
                close(vsock);
                return 1;
            }
            offset += written;
        }
    }
    close(vsock);
    return 0;
}
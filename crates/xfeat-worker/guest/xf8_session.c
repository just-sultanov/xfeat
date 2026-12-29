/*
 * XF-8 guest agent-session probe for the gVisor pause/resume spike.
 *
 * Runs as container init inside the read-only Alpine rootfs. The writable
 * workspace is /workspace/rw and serialized transcript/ACP state lives in
 * /workspace/session. Commands and FILE frames travel over the per-sandbox
 * host Unix socket mounted at /run/xf8-host/host.sock.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#define WORKSPACE_ROOT "/workspace"
#define RW_ROOT WORKSPACE_ROOT "/rw"
#define SESSION_ROOT WORKSPACE_ROOT "/session"
#define MAX_FRAME_SIZE (64 * 1024 * 1024)

static int send_all(int descriptor, const void *buffer, size_t length) {
  const char *bytes = (const char *)buffer;
  size_t offset = 0;
  while (offset < length) {
    ssize_t sent = send(descriptor, bytes + offset, length - offset, 0);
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

static int write_all_descriptor(int descriptor, const void *buffer, size_t length) {
  const char *bytes = (const char *)buffer;
  size_t offset = 0;
  while (offset < length) {
    ssize_t written = write(descriptor, bytes + offset, length - offset);
    if (written < 0) {
      if (errno == EINTR) {
        continue;
      }
      return -1;
    }
    offset += (size_t)written;
  }
  return 0;
}

static int sendf(int descriptor, const char *format, ...) {
  char buffer[8192];
  va_list args;
  va_start(args, format);
  int length = vsnprintf(buffer, sizeof(buffer), format, args);
  va_end(args);
  if (length < 0 || (size_t)length >= sizeof(buffer)) {
    return -1;
  }
  return send_all(descriptor, buffer, (size_t)length);
}

static int read_line(int descriptor, char *buffer, size_t capacity) {
  size_t length = 0;
  while (length + 1 < capacity) {
    char byte = 0;
    ssize_t got = recv(descriptor, &byte, 1, 0);
    if (got < 0) {
      if (errno == EINTR) {
        continue;
      }
      return -1;
    }
    if (got == 0) {
      return -1;
    }
    if (byte == '\n') {
      break;
    }
    if (byte != '\r') {
      buffer[length++] = byte;
    }
  }
  buffer[length] = 0;
  return (int)length;
}

static int read_exact(int descriptor, void *buffer, size_t length) {
  char *bytes = (char *)buffer;
  size_t offset = 0;
  while (offset < length) {
    ssize_t got = recv(descriptor, bytes + offset, length - offset, 0);
    if (got < 0) {
      if (errno == EINTR) {
        continue;
      }
      return -1;
    }
    if (got == 0) {
      return -1;
    }
    offset += (size_t)got;
  }
  return 0;
}

static int mkdir_p(const char *path) {
  char buffer[1024];
  if (strlen(path) >= sizeof(buffer)) {
    return -1;
  }
  strcpy(buffer, path);
  for (char *cursor = buffer + 1; *cursor; cursor++) {
    if (*cursor == '/') {
      *cursor = 0;
      if (mkdir(buffer, 0755) != 0 && errno != EEXIST) {
        return -1;
      }
      *cursor = '/';
    }
  }
  if (mkdir(buffer, 0755) != 0 && errno != EEXIST) {
    return -1;
  }
  return 0;
}

static int write_file(const char *path, const void *data, size_t length) {
  char parent[1024];
  if (strlen(path) >= sizeof(parent)) {
    return -1;
  }
  strcpy(parent, path);
  char *slash = strrchr(parent, '/');
  if (!slash) {
    return -1;
  }
  *slash = 0;
  if (mkdir_p(parent) != 0) {
    return -1;
  }
  int descriptor = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (descriptor < 0) {
    return -1;
  }
  int result = write_all_descriptor(descriptor, data, length);
  if (close(descriptor) != 0) {
    return -1;
  }
  return result;
}

static int write_text(const char *path, const char *text) {
  return write_file(path, text, strlen(text));
}

static int read_text(const char *path, char *buffer, size_t capacity) {
  int descriptor = open(path, O_RDONLY);
  if (descriptor < 0) {
    return -1;
  }
  size_t offset = 0;
  while (offset + 1 < capacity) {
    ssize_t got = read(descriptor, buffer + offset, capacity - 1 - offset);
    if (got < 0) {
      if (errno == EINTR) {
        continue;
      }
      close(descriptor);
      return -1;
    }
    if (got == 0) {
      break;
    }
    offset += (size_t)got;
  }
  close(descriptor);
  buffer[offset] = 0;
  return 0;
}

static int append_transcript(int turn, const char *node, const char *text) {
  char path[512];
  snprintf(path, sizeof(path), "%s/transcript.jsonl", SESSION_ROOT);
  int descriptor = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
  if (descriptor < 0) {
    return -1;
  }
  char line[1024];
  int length = snprintf(line, sizeof(line),
                        "{\"turn\":%d,\"node\":\"%s\",\"text\":\"%s\"}\n", turn,
                        node, text);
  if (length < 0 || (size_t)length >= sizeof(line)) {
    close(descriptor);
    return -1;
  }
  int result = write_all_descriptor(descriptor, line, (size_t)length);
  if (close(descriptor) != 0) {
    return -1;
  }
  return result;
}

static int parse_session_state(char *session_id, size_t session_capacity,
                               char *node, size_t node_capacity,
                               int *last_turn) {
  char path[512];
  char buffer[2048];
  snprintf(path, sizeof(path), "%s/acp_state.json", SESSION_ROOT);
  if (read_text(path, buffer, sizeof(buffer)) != 0) {
    return -1;
  }
  const char *session_marker = "\"session_id\":\"";
  const char *session_start = strstr(buffer, session_marker);
  if (!session_start) {
    return -1;
  }
  session_start += strlen(session_marker);
  const char *session_end = strchr(session_start, '"');
  if (!session_end || (size_t)(session_end - session_start) >= session_capacity) {
    return -1;
  }
  memcpy(session_id, session_start, (size_t)(session_end - session_start));
  session_id[session_end - session_start] = 0;

  const char *node_marker = "\"node\":\"";
  const char *node_start = strstr(buffer, node_marker);
  if (!node_start) {
    return -1;
  }
  node_start += strlen(node_marker);
  const char *node_end = strchr(node_start, '"');
  if (!node_end || (size_t)(node_end - node_start) >= node_capacity) {
    return -1;
  }
  memcpy(node, node_start, (size_t)(node_end - node_start));
  node[node_end - node_start] = 0;

  const char *turn_marker = "\"last_turn\":";
  const char *turn_start = strstr(buffer, turn_marker);
  if (!turn_start) {
    return -1;
  }
  *last_turn = atoi(turn_start + strlen(turn_marker));
  return 0;
}

static int write_session_state(const char *session_id, const char *node,
                               int last_turn) {
  char path[512];
  char content[1024];
  snprintf(path, sizeof(path), "%s/acp_state.json", SESSION_ROOT);
  int length = snprintf(content, sizeof(content),
                        "{\"session_id\":\"%s\",\"node\":\"%s\",\"last_turn\":%d}",
                        session_id, node, last_turn);
  if (length < 0 || (size_t)length >= sizeof(content)) {
    return -1;
  }
  return write_file(path, content, (size_t)length);
}

static int export_directory(int descriptor, const char *root_relative,
                            const char *real_path) {
  DIR *directory = opendir(real_path);
  if (!directory) {
    return -1;
  }
  int result = 0;
  struct dirent *entry;
  while ((entry = readdir(directory)) != NULL) {
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
      continue;
    }
    char child_real[1024];
    char child_relative[1024];
    snprintf(child_real, sizeof(child_real), "%s/%s", real_path, entry->d_name);
    snprintf(child_relative, sizeof(child_relative), "%s/%s", root_relative,
             entry->d_name);
    struct stat metadata;
    if (lstat(child_real, &metadata) != 0) {
      result = -1;
      break;
    }
    if (S_ISDIR(metadata.st_mode)) {
      if (export_directory(descriptor, child_relative, child_real) != 0) {
        result = -1;
        break;
      }
    } else if (S_ISREG(metadata.st_mode)) {
      if (strstr(child_relative, "..") != NULL ||
          sendf(descriptor, "FILE %s %lld\n", child_relative,
                (long long)metadata.st_size) != 0) {
        result = -1;
        break;
      }
      int file = open(child_real, O_RDONLY);
      if (file < 0) {
        result = -1;
        break;
      }
      char buffer[4096];
      off_t remaining = metadata.st_size;
      while (remaining > 0) {
        ssize_t got = read(file, buffer,
                           remaining < (off_t)sizeof(buffer) ? (size_t)remaining
                                                              : sizeof(buffer));
        if (got <= 0) {
          result = -1;
          break;
        }
        if (send_all(descriptor, buffer, (size_t)got) != 0) {
          result = -1;
          break;
        }
        remaining -= got;
      }
      close(file);
      if (result != 0) {
        break;
      }
    } else {
      result = -1;
      break;
    }
  }
  closedir(directory);
  return result;
}

static int export_snapshot(int descriptor) {
  if (export_directory(descriptor, "rw", RW_ROOT) != 0) {
    return -1;
  }
  if (export_directory(descriptor, "session", SESSION_ROOT) != 0) {
    return -1;
  }
  return send_all(descriptor, "END\n", 4);
}

static int connect_guest_socket(const char *path) {
  struct sockaddr_un address;
  if (strlen(path) >= sizeof(address.sun_path)) {
    return -1;
  }
  for (int attempt = 0; attempt < 200; attempt++) {
    int descriptor = socket(AF_UNIX, SOCK_STREAM, 0);
    if (descriptor < 0) {
      return -1;
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    strcpy(address.sun_path, path);
    if (connect(descriptor, (struct sockaddr *)&address, sizeof(address)) == 0) {
      return descriptor;
    }
    close(descriptor);
    usleep(50 * 1000);
  }
  return -1;
}

static int initialize_agent_session(const char *session_id, const char *node,
                                    int turns) {
  if (mkdir_p(RW_ROOT "/agent") != 0 || mkdir_p(RW_ROOT "/repository/src") != 0 ||
      mkdir_p(SESSION_ROOT) != 0) {
    return -1;
  }
  char content[512];
  snprintf(content, sizeof(content), "main file for session %s on %s\n",
           session_id, node);
  if (write_text(RW_ROOT "/repository/src/main.txt", content) != 0) {
    return -1;
  }
  for (int turn = 1; turn <= turns; turn++) {
    char path[512];
    char text[512];
    snprintf(path, sizeof(path), "%s/agent/turn-%d.txt", RW_ROOT, turn);
    snprintf(text, sizeof(text), "session=%s node=%s turn=%d\n", session_id,
             node, turn);
    if (write_text(path, text) != 0) {
      return -1;
    }
    if (append_transcript(turn, node, "agent work") != 0) {
      return -1;
    }
  }
  return write_session_state(session_id, node, turns);
}

static int safe_restore_path(const char *path) {
  if (!path || path[0] == '/' || strstr(path, "..") != NULL) {
    return 0;
  }
  return strncmp(path, "rw/", 3) == 0 || strncmp(path, "session/", 8) == 0;
}

static int receive_restore(int descriptor, const char *expected_session,
                           int *turns_before) {
  for (;;) {
    char header[2048];
    if (read_line(descriptor, header, sizeof(header)) < 0) {
      return -1;
    }
    if (strcmp(header, "RESTORE_END") == 0) {
      break;
    }
    char *space = strchr(header, ' ');
    if (!space) {
      return -1;
    }
    *space = 0;
    if (strcmp(header, "FILE") != 0) {
      return -1;
    }
    char *path = space + 1;
    char *size_text = strchr(path, ' ');
    if (!size_text) {
      return -1;
    }
    *size_text = 0;
    size_text++;
    long long size = strtoll(size_text, NULL, 10);
    if (!safe_restore_path(path) || size < 0 || size > MAX_FRAME_SIZE) {
      return -1;
    }
    char destination[1024];
    snprintf(destination, sizeof(destination), "%s/%s", WORKSPACE_ROOT, path);
    char *last_slash = strrchr(destination, '/');
    if (!last_slash) {
      return -1;
    }
    *last_slash = 0;
    if (mkdir_p(destination) != 0) {
      return -1;
    }
    *last_slash = '/';
    int file = open(destination, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (file < 0) {
      return -1;
    }
    char *buffer = NULL;
    if (size > 0) {
      buffer = (char *)malloc((size_t)size);
      if (!buffer) {
        close(file);
        return -1;
      }
      if (read_exact(descriptor, buffer, (size_t)size) != 0) {
        free(buffer);
        close(file);
        return -1;
      }
      if (write_all_descriptor(file, buffer, (size_t)size) != 0) {
        free(buffer);
        close(file);
        return -1;
      }
      free(buffer);
    }
    if (close(file) != 0) {
      return -1;
    }
  }
  char session_id[256];
  char node[256];
  int last_turn = 0;
  if (parse_session_state(session_id, sizeof(session_id), node, sizeof(node),
                          &last_turn) != 0) {
    return -1;
  }
  if (strcmp(session_id, expected_session) != 0) {
    return -1;
  }
  *turns_before = last_turn;
  return 0;
}

static int run_agent(int descriptor, const char *node, const char *session_id,
                     int initial_turns) {
  if (initialize_agent_session(session_id, node, initial_turns) != 0) {
    return 1;
  }
  if (sendf(descriptor, "READY role=agent session_id=%s turns=%d node=%s\n", session_id,
            initial_turns, node) != 0) {
    return 1;
  }
  int quiesced_turns = initial_turns;
  for (;;) {
    char line[1024];
    if (read_line(descriptor, line, sizeof(line)) < 0) {
      return 1;
    }
    if (strcmp(line, "QUIESCE") == 0) {
      quiesced_turns = initial_turns;
      if (sendf(descriptor, "QUIESCED session_id=%s turns=%d node=%s\n", session_id,
                quiesced_turns, node) != 0) {
        return 1;
      }
    } else if (strcmp(line, "EXPORT") == 0) {
      if (export_snapshot(descriptor) != 0) {
        return 1;
      }
    } else if (strcmp(line, "STOP") == 0) {
      send_all(descriptor, "STOPPED\n", 8);
      return 0;
    } else {
      sendf(descriptor, "ERROR unknown-command\n");
      return 1;
    }
  }
}

static int run_restore(int descriptor, const char *node, const char *session_id) {
  if (sendf(descriptor, "READY role=restore session_id=%s turns=0 node=%s\n", session_id,
            node) != 0) {
    return 1;
  }
  int current_turns = 0;
  for (;;) {
    char line[1024];
    if (read_line(descriptor, line, sizeof(line)) < 0) {
      return 1;
    }
    if (strncmp(line, "RESTORE_BEGIN ", 14) == 0) {
      int turns_before = 0;
      if (receive_restore(descriptor, session_id, &turns_before) != 0) {
        sendf(descriptor, "ERROR restore-failed\n");
        return 1;
      }
      current_turns = turns_before;
      if (sendf(descriptor, "RESTORED session_id=%s turns_before=%d\n", session_id,
                turns_before) != 0) {
        return 1;
      }
    } else if (strncmp(line, "RESUME ", 7) == 0) {
      const char *target_node = line + 7;
      char state_session[256];
      char state_node[256];
      int last_turn = 0;
      if (parse_session_state(state_session, sizeof(state_session), state_node,
                              sizeof(state_node), &last_turn) != 0) {
        sendf(descriptor, "ERROR state-unreadable\n");
        return 1;
      }
      int turns_after = last_turn + 1;
      char path[512];
      char content[512];
      snprintf(path, sizeof(path), "%s/resumed-by-%s.txt", RW_ROOT,
               target_node);
      snprintf(content, sizeof(content),
               "semantic restart by %s at turn %d\n", target_node, turns_after);
      if (write_text(path, content) != 0 ||
          append_transcript(turns_after, target_node,
                            "explicit semantic restart") != 0 ||
          write_session_state(state_session, target_node, turns_after) != 0) {
        sendf(descriptor, "ERROR resume-write-failed\n");
        return 1;
      }
      current_turns = turns_after;
      if (sendf(descriptor,
                "RESUMED session_id=%s turns_before=%d turns_after=%d node=%s\n",
                state_session, last_turn, turns_after, target_node) != 0) {
        return 1;
      }
    } else if (strcmp(line, "QUIESCE") == 0) {
      if (sendf(descriptor, "QUIESCED session_id=%s turns=%d node=%s\n", session_id,
                current_turns, node) != 0) {
        return 1;
      }
    } else if (strcmp(line, "EXPORT") == 0) {
      if (export_snapshot(descriptor) != 0) {
        return 1;
      }
    } else if (strcmp(line, "STOP") == 0) {
      send_all(descriptor, "STOPPED\n", 8);
      return 0;
    } else {
      sendf(descriptor, "ERROR unknown-command\n");
      return 1;
    }
  }
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc != 6) {
    fprintf(stderr,
            "usage: xf8-session <agent|restore> <socket> <node> <session-id> <turns>\n");
    return 2;
  }
  const char *role = argv[1];
  const char *socket_path = argv[2];
  const char *node = argv[3];
  const char *session_id = argv[4];
  int turns = atoi(argv[5]);
  int descriptor = connect_guest_socket(socket_path);
  if (descriptor < 0) {
    fprintf(stderr, "xf8-session: cannot connect to %s: %s\n", socket_path,
            strerror(errno));
    return 1;
  }
  int exit_code = 2;
  if (strcmp(role, "agent") == 0) {
    exit_code = run_agent(descriptor, node, session_id, turns);
  } else if (strcmp(role, "restore") == 0) {
    exit_code = run_restore(descriptor, node, session_id);
  } else {
    fprintf(stderr, "xf8-session: unknown role %s\n", role);
  }
  close(descriptor);
  return exit_code;
}
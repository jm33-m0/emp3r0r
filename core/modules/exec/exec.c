/*
 * exec.c — run a shell command on a C agent, as a Linux BOF.
 *
 * The BOF owns argument handling, process creation, output capture and
 * printing; the beacon exposes no ExecCmd host primitive. The child runs
 * through
 * `/bin/sh -c`, or directly after word splitting, and the same source builds
 * for RV32 through the interpreter on non-x86-64 C agents.
 *
 * Process spawning is not opsec: the child appears in the host's process table
 * and audit trail, and its command line is readable by any process monitor. The
 * C2 warns the operator before dispatching this module.
 */

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define CALLBACK_OUTPUT 0x0
#define CALLBACK_ERROR 0x0d

/* Must match C2_EXEC_OUT_MAX in the agent's bof_host.c: a buffer that fills up
 * means the agent stopped capturing, and this object says so. */
#define EXEC_OUT_CAP (64 * 1024)
#define EXEC_ERR_CAP 160

typedef struct {
  char *buffer;
  int length;
  int size;
} datap;

/* The argument block is the Windows COFFLoader wire format: a 4-byte body
 * length followed by length-prefixed values. Parsing it here keeps the object
 * free of the x86-only syscall helpers in bof_common, so the same source also
 * builds for RV32. */
static void BeaconDataParse(datap *parser, char *buffer, int size) {
  if (parser == NULL)
    return;
  parser->buffer = buffer;
  parser->length = 0;
  parser->size = 0;
  if (buffer == NULL || size < 4)
    return;
  int body = 0;
  memcpy(&body, buffer, 4);
  int available = size - 4;
  if (body < 0 || body > available)
    body = available;
  parser->buffer = buffer + 4;
  parser->length = body;
  parser->size = body;
}

static char *BeaconDataExtract(datap *parser, int *size) {
  if (size != NULL)
    *size = 0;
  if (parser == NULL || parser->length < 4)
    return NULL;
  int len = 0;
  memcpy(&len, parser->buffer, 4);
  parser->buffer += 4;
  parser->length -= 4;
  if (len < 0 || len > parser->length)
    return NULL;
  char *out = parser->buffer;
  parser->buffer += len;
  parser->length -= len;
  if (size != NULL)
    *size = len;
  return out;
}

extern void BeaconPrintf(int type, const char *fmt, ...);
extern void BeaconOutput(int type, const char *data, int len);
static int split_words(char *line, char **argv, int cap) {
  int argc = 0;
  char *p = line;
  for (;;) {
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
      p++;
    if (*p == '\0')
      break;
    if (argc >= cap - 1)
      return -1;
    argv[argc++] = p;
    char quote = 0;
    while (*p != '\0') {
      char c = *p;
      if (quote == '\'') {
        if (c == '\'') {
          quote = 0;
          p++;
          continue;
        }
        p++;
        continue;
      }
      if (quote == '"') {
        if (c == '"') {
          quote = 0;
          p++;
          continue;
        }
        if (c == '\\' && p[1] != '\0')
          *p = p[1], memmove(p, p + 1, strlen(p + 1) + 1), p++;
        else
          p++;
        continue;
      }
      if (c == '\'' || c == '"') {
        quote = c;
        memmove(p, p + 1, strlen(p + 1) + 1);
        continue;
      }
      if (c == '\\' && p[1] != '\0') {
        memmove(p, p + 1, strlen(p + 1) + 1);
        p++;
        continue;
      }
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
        break;
      p++;
    }
    if (quote != 0)
      return -1;
    if (*p != '\0') {
      *p = '\0';
      p++;
    }
  }
  argv[argc] = NULL;
  return argc;
}

static int exec_command(const char *cmd, int shell, char *out, size_t out_cap,
                        char *err, int err_cap) {
  if (cmd == NULL || out == NULL || out_cap < 2)
    return -22;
  char *line = (char *)malloc(strlen(cmd) + 1);
  char *argvbuf = (char *)malloc(strlen(cmd) + 1);
  char **argv = NULL;
  if (line == NULL || argvbuf == NULL) {
    free(line);
    free(argvbuf);
    return -12;
  }
  strcpy(line, cmd);
  if (!shell) {
    memcpy(argvbuf, cmd, strlen(cmd) + 1);
    argv = (char **)calloc(strlen(cmd) / 2 + 3, sizeof(*argv));
    if (argv == NULL ||
        split_words(argvbuf, argv, (int)(strlen(cmd) / 2 + 3)) <= 0) {
      free(argv);
      free(line);
      free(argvbuf);
      if (err && err_cap)
        snprintf(err, (size_t)err_cap, "invalid command line");
      return -22;
    }
  }
  int p[2];
  if (pipe(p) != 0) {
    free(argv);
    free(line);
    free(argvbuf);
    return -5;
  }
  int pid = fork();
  if (pid < 0) {
    close(p[0]);
    close(p[1]);
    free(argv);
    free(line);
    free(argvbuf);
    return -5;
  }
  if (pid == 0) {
    dup2(p[1], 1);
    dup2(p[1], 2);
    close(p[0]);
    close(p[1]);
    for (int fd = 3; fd < 1024; fd++)
      close(fd);
    if (shell) {
      char *sh_argv[] = {"sh", "-c", line, NULL};
      execvp("/bin/sh", sh_argv);
    } else {
      execvp(argv[0], argv);
    }
    _exit(127);
  }
  close(p[1]);
  size_t used = 0;
  int timed_out = 0, truncated = 0;
  struct pollfd pfd = {p[0], POLLIN, 0};
  for (;;) {
    int pr = poll(&pfd, 1, 30000);
    if (pr < 0 && errno == EINTR)
      continue;
    if (pr == 0) {
      timed_out = 1;
      break;
    }
    size_t room = out_cap - 1 - used;
    if (room == 0) {
      truncated = 1;
      break;
    }
    long n = read(p[0], out + used, room);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      break;
    used += (size_t)n;
  }
  close(p[0]);
  out[used] = '\0';
  if (timed_out || truncated) {
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    free(argv);
    free(line);
    free(argvbuf);
    if (err && err_cap)
      snprintf(err, (size_t)err_cap,
               timed_out ? "command timed out" : "output truncated");
    return timed_out ? -7 : (int)used;
  }
  int status = 0;
  waitpid(pid, &status, 0);
  free(argv);
  free(line);
  free(argvbuf);
  (void)status;
  return (int)used;
}

void go(char *args, int len) {
  datap parser;
  BeaconDataParse(&parser, args, len);

  int cmd_len = 0;
  char *cmd = BeaconDataExtract(&parser, &cmd_len);
  if (cmd == NULL || cmd_len <= 0) {
    BeaconPrintf(CALLBACK_ERROR, "exec: missing command");
    return;
  }

  /* "shell" (default) runs through /bin/sh -c; "exec" splits the command line
   * into words and execs the program directly, so no shell is involved. */
  int shell = 1;
  int mode_len = 0;
  char *mode = BeaconDataExtract(&parser, &mode_len);
  if (mode != NULL && mode_len > 0) {
    char mode_z[16];
    int copy =
        mode_len < (int)sizeof(mode_z) - 1 ? mode_len : (int)sizeof(mode_z) - 1;
    memcpy(mode_z, mode, (size_t)copy);
    mode_z[copy] = '\0';
    size_t mode_used =
        strlen(mode_z); /* a packed terminator is not part of it */
    if (mode_used == 4 && memcmp(mode_z, "exec", 4) == 0) {
      shell = 0;
    } else if (!(mode_used == 5 && memcmp(mode_z, "shell", 5) == 0)) {
      BeaconPrintf(CALLBACK_ERROR, "exec: invalid mode %s", mode_z);
      return;
    }
  }

  char *cmd_z = (char *)malloc((size_t)cmd_len + 1);
  char *out = (char *)malloc(EXEC_OUT_CAP);
  if (cmd_z == NULL || out == NULL) {
    free(cmd_z);
    free(out);
    BeaconPrintf(CALLBACK_ERROR, "exec: out of memory");
    return;
  }
  memcpy(cmd_z, cmd, (size_t)cmd_len);
  cmd_z[cmd_len] = '\0';
  /* The packer may hand over a zero-length value as a lone NUL. */
  if (cmd_z[0] == '\0') {
    free(cmd_z);
    free(out);
    BeaconPrintf(CALLBACK_ERROR, "exec: missing command");
    return;
  }

  char err[EXEC_ERR_CAP];
  err[0] = '\0';
  int rc = exec_command(cmd_z, shell, out, EXEC_OUT_CAP, err, (int)sizeof(err));
  free(cmd_z);

  if (rc < 0) {
    BeaconPrintf(CALLBACK_ERROR, "exec: %s", err[0] != '\0' ? err : "failed");
    free(out);
    return;
  }
  if (rc > 0) {
    /* Raw bytes, not a format string: command output may contain '%'. */
    BeaconOutput(CALLBACK_OUTPUT, out, rc);
    if (out[rc - 1] != '\n')
      BeaconOutput(CALLBACK_OUTPUT, "\n", 1);
    if (rc == EXEC_OUT_CAP - 1)
      BeaconPrintf(CALLBACK_ERROR, "exec: output truncated at %d bytes", rc);
  }
  free(out);
}

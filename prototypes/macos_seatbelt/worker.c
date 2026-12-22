#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void mark(const char *output, const char *stage) {
 char path[4096];
 snprintf(path, sizeof(path), "%s/progress.txt", output);
 int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
 if (fd < 0) return;
 write(fd, stage, strlen(stage));
 write(fd, "\n", 1);
 close(fd);
}

int main(int argc, char **argv) {
 if (argc != 5) return 64;
 mark(argv[1], "main-start");
 char result[4096];
 snprintf(result, sizeof(result), "%s/result.txt", argv[1]);
 int fd = open(result, O_WRONLY | O_CREAT | O_EXCL, 0600);
 if (fd < 0 || write(fd, "seatbelt-ok\n", 12) != 12) return 10;
 close(fd);
 mark(argv[1], "output-written");
 void *handle = dlopen(argv[3], RTLD_NOW | RTLD_LOCAL);
 if (!handle) return 11;
 int (*value)(void) = dlsym(handle, "fixture_value");
 if (!value || value() != 42) return 12;
 dlclose(handle);
 mark(argv[1], "dylib-loaded");
 fd = open(argv[2], O_WRONLY | O_CREAT | O_EXCL, 0600);
 if (fd >= 0) { close(fd); return 13; }
 if (errno != EACCES && errno != EPERM) return 14;
 mark(argv[1], "outside-write-denied");
 mark(argv[1], "before-fork");
 pid_t child = fork();
 if (child == 0) _exit(0);
 if (child > 0) { waitpid(child, NULL, 0); return 15; }
 if (errno != EACCES && errno != EPERM) return 16;
 mark(argv[1], "fork-denied");
 fd = socket(AF_INET, SOCK_STREAM, 0);
 if (fd < 0) return 17;
 struct sockaddr_in addr = {0};
 addr.sin_family = AF_INET;
 addr.sin_port = htons((unsigned short)atoi(argv[4]));
 addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
 mark(argv[1], "before-connect");
 int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
 int err = errno;
 close(fd);
 if (rc == 0) return 18;
 if (err != EACCES && err != EPERM) return 19;
 mark(argv[1], "network-denied");
 puts("checks=output-write,dylib-load,outside-write-denied,fork-denied,network-denied");
 return 0;
}
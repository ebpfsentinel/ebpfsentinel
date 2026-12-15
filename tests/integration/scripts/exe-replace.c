// Replace the process's executable with another file through
// prctl(PR_SET_MM, PR_SET_MM_EXE_FILE), then connect to IP:PORT over TCP.
// The kernel refuses the change while the old executable is still mapped, so
// the code doing it runs from an anonymous copy after unmapping the binary.
// Exit status: 0 connected, 100+errno prctl refused, 150+errno socket,
// 200+errno connect, 2 setup.
#include <arpa/inet.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

struct args {
    unsigned long ranges[16][2];
    int nranges;
    int fd;
    struct sockaddr_in sa;
};

#define SEC __attribute__((section(".text.payload"), noinline, used))

static inline __attribute__((always_inline)) long sc(long n, long a, long b, long c, long d, long e) {
    long r;
    register long r10 asm("r10") = d;
    register long r8 asm("r8") = e;
    asm volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
    return r;
}

SEC void payload(struct args *a) {
    for (int i = 0; i < a->nranges; i++)
        sc(11, a->ranges[i][0], a->ranges[i][1] - a->ranges[i][0], 0, 0, 0); // munmap
    long r = sc(157, 35, 13, a->fd, 0, 0); // prctl(PR_SET_MM, PR_SET_MM_EXE_FILE, fd)
    if (r < 0) sc(231, 100 + (-r % 50), 0, 0, 0, 0);
    long s = sc(41, 2, 1, 0, 0, 0); // socket(AF_INET, SOCK_STREAM, 0)
    if (s < 0) sc(231, 150 + (-s % 50), 0, 0, 0, 0);
    r = sc(42, s, (long)&a->sa, sizeof(a->sa), 0, 0); // connect
    if (r < 0) sc(231, 200 + (-r % 50), 0, 0, 0, 0);
    sc(231, 0, 0, 0, 0, 0);
}
SEC void payload_end(void) {}

int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: %s TARGET_EXE IP PORT\n", argv[0]); return 2; }
    struct args a;
    memset(&a, 0, sizeof a);
    char self[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n < 0) return 2;
    self[n] = 0;
    FILE *m = fopen("/proc/self/maps", "r");
    char line[PATH_MAX + 128];
    while (m && fgets(line, sizeof line, m) && a.nranges < 16) {
        unsigned long lo, hi;
        char path[PATH_MAX] = "";
        if (sscanf(line, "%lx-%lx %*s %*s %*s %*s %4095s", &lo, &hi, path) >= 2 && strcmp(path, self) == 0) {
            a.ranges[a.nranges][0] = lo;
            a.ranges[a.nranges][1] = hi;
            a.nranges++;
        }
    }
    if (m) fclose(m);
    a.fd = open(argv[1], O_RDONLY);
    if (a.fd < 0) { perror("open"); return 2; }
    a.sa.sin_family = AF_INET;
    a.sa.sin_port = htons(atoi(argv[3]));
    inet_pton(AF_INET, argv[2], &a.sa.sin_addr);
    size_t len = (char *)payload_end - (char *)payload;
    void *code = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) return 2;
    memcpy(code, (void *)payload, len);
    fflush(stdout);
    ((void (*)(struct args *))code)(&a);
    return 2;
}

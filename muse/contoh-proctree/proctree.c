/* Sampel Phase 4 buatan sendiri: process tree + data flow antarproses.
 * main --fork--> child --fork--> grandchild (exit 5)
 * main --vfork+exec--> /usr/bin/true (exit 0)
 * main --clone(pthread)--> thread
 * Data: main menulis token ke pipe, child membaca, mentransformasi,
 * menulis /evidence/child-out.txt. Ground truth: ground-truth.json. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <pthread.h>

__attribute__((noinline)) int parent_work(int x) { return x + 1; }
__attribute__((noinline)) int child_work(int x) { return x * 2; }
__attribute__((noinline)) int grandchild_work(int x) { return x + 5; }
__attribute__((noinline)) int thread_work(int x) { return x + 3; }
__attribute__((noinline)) int dead_work(int x) { return x + 9; }

static void *th(void *a) {
    long r = thread_work(4);
    return (void *)r;
}

int main(void) {
    int fds[2];
    if (pipe(fds) != 0) return 1;
    printf("parent=%d\n", parent_work(1));
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        close(fds[1]);
        char buf[64] = {0};
        ssize_t n = read(fds[0], buf, sizeof buf - 1);
        close(fds[0]);
        if (n <= 0) _exit(2);
        int v = child_work(42); /* 84 */
        FILE *f = fopen("/evidence/child-out.txt", "w");
        if (!f) _exit(2);
        fprintf(f, "child:%s:%d\n", buf, v);
        fclose(f);
        pid_t gc = fork();
        if (gc == 0) {
            printf("grandchild=%d\n", grandchild_work(0));
            fflush(stdout);
            _exit(5);
        }
        int st;
        waitpid(gc, &st, 0);
        _exit(7);
    }
    close(fds[0]);
    const char *token = "REA-TOKEN-42";
    if (write(fds[1], token, strlen(token)) < 0) return 1;
    close(fds[1]);
    int st;
    waitpid(child, &st, 0);
    pid_t v = vfork();
    if (v == 0) {
        execl("/usr/bin/true", "true", (char *)0);
        _exit(127);
    }
    waitpid(v, &st, 0);
    pthread_t t;
    pthread_create(&t, NULL, th, NULL);
    pthread_join(t, NULL);
    printf("done\n");
    return 0;
}

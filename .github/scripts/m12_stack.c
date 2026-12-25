// m12: a SA_NODEFER handler that raises its own signal nests every time. What ends a process whose stack that fills,
// and does "raise only while less than half the stack is used" stop it? Each case in a child of its own.
// The cases without the bound crash, so they need an argument: CI only.
#include <dispatch/dispatch.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
static int bounded;
static volatile int depth, deepest;
static volatile size_t used_most, size;
static void handler(int s) {
    char here;
    size_t used = (char *)pthread_get_stackaddr_np(pthread_self()) - &here;
    size = pthread_get_stacksize_np(pthread_self());
    if (used > used_most) used_most = used;
    if (++depth > deepest) deepest = depth;
    if (!bounded || used < size / 2) kill(getpid(), s);
    depth--;
}
static void *run(void *p) {
    (void)p;
    sigset_t u;
    sigemptyset(&u);
    sigaddset(&u, SIGUSR1);
    pthread_sigmask(SIG_UNBLOCK, &u, NULL);
    kill(getpid(), SIGUSR1);
    return NULL;
}
static void work(void *p) { run(p); }
int main(int argc, char **argv) {
    (void)argv;
    struct rlimit none = {0, 0};
    setrlimit(RLIMIT_CORE, &none);
    for (int worker = 0; worker < 2; worker++)
        for (bounded = 1; bounded >= (argc > 1 ? 0 : 1); bounded--) {
            fflush(stdout);
            pid_t pid = fork();
            if (pid == 0) {
                struct sigaction a;
                memset(&a, 0, sizeof a);
                a.sa_handler = handler;
                a.sa_flags = SA_NODEFER;
                sigaction(SIGUSR1, &a, NULL);
                // The main thread never accepts it: the one that unblocks it does.
                sigset_t b;
                sigemptyset(&b);
                sigaddset(&b, SIGUSR1);
                pthread_sigmask(SIG_BLOCK, &b, NULL);
                if (worker) {
                    dispatch_group_t g = dispatch_group_create();
                    dispatch_group_async_f(g, dispatch_get_global_queue(0, 0), NULL, work);
                    dispatch_group_wait(g, DISPATCH_TIME_FOREVER);
                } else {
                    pthread_t t;
                    pthread_attr_t at;
                    pthread_attr_init(&at);
                    pthread_attr_setstacksize(&at, 2 << 20);
                    pthread_create(&t, &at, run, NULL);
                    pthread_join(t, NULL);
                }
                printf("deepest %d, used %zu of %zu; ", deepest, used_most, size);
                fflush(stdout);
                _exit(0);
            }
            int st;
            waitpid(pid, &st, 0);
            printf("%s, %s: %s %d\n", worker ? "GCD worker" : "2 MiB thread", bounded ? "bounded" : "unbounded",
                   WIFSIGNALED(st) ? "killed by signal" : "exit", WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st));
        }
}

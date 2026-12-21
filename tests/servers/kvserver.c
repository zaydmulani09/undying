#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAXCONN 4096
#define BUCKETS 4096

struct entry {
    char *key;
    char *val;
    struct entry *next;
};

struct conn {
    int fd;
    char in[65536];
    size_t inlen;
    char *out;
    size_t outlen;
};

struct greeter {
    char name[32];
    void (*say)(struct conn *, const char *);
};

static struct entry *table[BUCKETS];
static struct conn *conns[MAXCONN];
static struct greeter greeter;
static long served;
static long long bomb_at;
static int epfd = -1;
static int use_poll;
static pthread_mutex_t jobs_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t jobs_cond = PTHREAD_COND_INITIALIZER;
static int jobs;

static void *helper(void *arg) {
    (void)arg;
    pthread_mutex_lock(&jobs_lock);
    for (;;) {
        while (!jobs) pthread_cond_wait(&jobs_cond, &jobs_lock);
        jobs--;
    }
    return NULL;
}

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static unsigned hash(const char *s) {
    unsigned h = 5381;
    while (*s) h = h * 33 + (unsigned char)*s++;
    return h % BUCKETS;
}

static struct entry *find(const char *k) {
    for (struct entry *e = table[hash(k)]; e; e = e->next)
        if (!strcmp(e->key, k)) return e;
    return NULL;
}

static void set(const char *k, const char *v) {
    struct entry *e = find(k);
    if (!e) {
        e = calloc(1, sizeof *e);
        e->key = strdup(k);
        unsigned h = hash(k);
        e->next = table[h];
        table[h] = e;
    } else {
        free(e->val);
    }
    e->val = strdup(v);
}

static int del(const char *k) {
    struct entry **p = &table[hash(k)];
    for (; *p; p = &(*p)->next) {
        if (!strcmp((*p)->key, k)) {
            struct entry *e = *p;
            *p = e->next;
            free(e->key);
            free(e->val);
            free(e);
            return 1;
        }
    }
    return 0;
}

static long count(void) {
    long n = 0;
    for (int i = 0; i < BUCKETS; i++)
        for (struct entry *e = table[i]; e; e = e->next) n++;
    return n;
}

static void want_write(struct conn *c, int on) {
    if (use_poll) return;
    struct epoll_event ev = {.events = EPOLLIN | (on ? EPOLLOUT : 0), .data.fd = c->fd};
    epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &ev);
}

static void reply(struct conn *c, const char *s) {
    size_t n = strlen(s);
    char *buf = malloc(n + 1);
    memcpy(buf, s, n);
    buf[n] = '\n';
    n++;
    if (!c->outlen) {
        ssize_t w = write(c->fd, buf, n);
        if (w == (ssize_t)n) {
            free(buf);
            return;
        }
        if (w < 0) w = 0;
        memmove(buf, buf + w, n - w);
        n -= w;
    }
    c->out = realloc(c->out, c->outlen + n);
    memcpy(c->out + c->outlen, buf, n);
    c->outlen += n;
    free(buf);
    want_write(c, 1);
}

static void say_hello(struct conn *c, const char *name) {
    char b[96];
    snprintf(b, sizeof b, "hello %s", name);
    reply(c, b);
}

static void close_conn(struct conn *c) {
    if (!use_poll) epoll_ctl(epfd, EPOLL_CTL_DEL, c->fd, NULL);
    close(c->fd);
    conns[c->fd] = NULL;
    free(c->out);
    free(c);
}

static void command(struct conn *c, char *line) {
    char *argv[4] = {0};
    int argc = 0;
    char *save = NULL;
    for (char *t = strtok_r(line, " ", &save); t && argc < 4; t = strtok_r(NULL, argc == 2 ? "" : " ", &save))
        argv[argc++] = t;
    if (!argc) return;
    char b[128];
    served++;
    if (!strcmp(argv[0], "PING")) {
        reply(c, "PONG");
    } else if (!strcmp(argv[0], "SET") && argc >= 3) {
        set(argv[1], argv[2]);
        reply(c, "OK");
    } else if (!strcmp(argv[0], "GET") && argc >= 2) {
        struct entry *e = find(argv[1]);
        reply(c, e ? e->val : "(nil)");
    } else if (!strcmp(argv[0], "INCR") && argc >= 2) {
        struct entry *e = find(argv[1]);
        long v = e ? atol(e->val) + 1 : 1;
        snprintf(b, sizeof b, "%ld", v);
        set(argv[1], b);
        reply(c, b);
    } else if (!strcmp(argv[0], "DEL") && argc >= 2) {
        reply(c, del(argv[1]) ? "1" : "0");
    } else if (!strcmp(argv[0], "COUNT")) {
        snprintf(b, sizeof b, "%ld", count());
        reply(c, b);
    } else if (!strcmp(argv[0], "SERVED")) {
        snprintf(b, sizeof b, "%ld", served);
        reply(c, b);
    } else if (!strcmp(argv[0], "PID")) {
        snprintf(b, sizeof b, "%d", getpid());
        reply(c, b);
    } else if (!strcmp(argv[0], "HELLO") && argc >= 2) {
        greeter.say = say_hello;
        strcpy(greeter.name, argv[1]);
        greeter.say(c, greeter.name);
    } else if (!strcmp(argv[0], "LEN") && argc >= 2) {
        struct entry *e = find(argv[1]);
        snprintf(b, sizeof b, "%zu", strlen(e->val));
        reply(c, b);
    } else if (!strcmp(argv[0], "DIV") && argc >= 3) {
        volatile int a = atoi(argv[1]), d = atoi(argv[2]);
        snprintf(b, sizeof b, "%d", a / d);
        reply(c, b);
    } else if (!strcmp(argv[0], "CHECK") && argc >= 2) {
        struct entry *e = find(argv[1]);
        assert(e != NULL);
        reply(c, "OK");
    } else if (!strcmp(argv[0], "TRAP")) {
        __builtin_trap();
    } else if (!strcmp(argv[0], "BUS")) {
        FILE *f = tmpfile();
        ftruncate(fileno(f), 4096);
        volatile char *m = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fileno(f), 0);
        ftruncate(fileno(f), 0);
        snprintf(b, sizeof b, "%d", m[0]);
        reply(c, b);
    } else if (!strcmp(argv[0], "BOMB") && argc >= 2) {
        bomb_at = now_ms() + atol(argv[1]);
        reply(c, "OK");
    } else {
        reply(c, "ERR unknown command");
    }
}

static void on_read(struct conn *c) {
    for (;;) {
        if (c->inlen == sizeof c->in) {
            close_conn(c);
            return;
        }
        ssize_t n = read(c->fd, c->in + c->inlen, sizeof c->in - c->inlen);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
            close_conn(c);
            return;
        }
        if (n < 0) return;
        c->inlen += n;
        char *start = c->in, *nl;
        while ((nl = memchr(start, '\n', c->in + c->inlen - start))) {
            *nl = 0;
            if (nl > start && nl[-1] == '\r') nl[-1] = 0;
            command(c, start);
            start = nl + 1;
        }
        c->inlen = c->in + c->inlen - start;
        memmove(c->in, start, c->inlen);
        if ((size_t)n < sizeof c->in - c->inlen) return;
    }
}

static void on_write(struct conn *c) {
    while (c->outlen) {
        ssize_t w = write(c->fd, c->out, c->outlen);
        if (w <= 0) {
            if (w < 0 && errno == EAGAIN) return;
            close_conn(c);
            return;
        }
        memmove(c->out, c->out + w, c->outlen - w);
        c->outlen -= w;
    }
    want_write(c, 0);
}

static void on_accept(int lfd) {
    for (;;) {
        int fd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) return;
        if (fd >= MAXCONN) {
            close(fd);
            continue;
        }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        struct conn *c = calloc(1, sizeof *c);
        c->fd = fd;
        conns[fd] = c;
        if (!use_poll) {
            struct epoll_event ev = {.events = EPOLLIN, .data.fd = fd};
            epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
        }
    }
}

static int timeout_ms(void) {
    if (!bomb_at) return -1;
    long long d = bomb_at - now_ms();
    return d < 0 ? 0 : (int)d;
}

static void check_bomb(void) {
    if (bomb_at && now_ms() >= bomb_at) {
        struct entry *e = find("__no_such_key__");
        printf("bomb %s\n", e->val);
    }
}

int main(int argc, char **argv) {
    int port = argc > 1 ? atoi(argv[1]) : 21000;
    use_poll = argc > 2 && !strcmp(argv[2], "poll");
    int helpers = argc > 3 ? atoi(argv[3]) : 0;
    for (int i = 0; i < helpers; i++) {
        pthread_t t;
        pthread_create(&t, NULL, helper, NULL);
    }
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (bind(lfd, (struct sockaddr *)&a, sizeof a) < 0 || listen(lfd, 512) < 0) {
        perror("bind");
        return 1;
    }
    printf("kvserver listening on 127.0.0.1:%d (%s) pid %d\n", port, use_poll ? "poll" : "epoll", getpid());
    if (use_poll) {
        static struct pollfd pfds[MAXCONN + 1];
        for (;;) {
            int n = 0;
            pfds[n++] = (struct pollfd){.fd = lfd, .events = POLLIN};
            for (int fd = 0; fd < MAXCONN; fd++)
                if (conns[fd]) pfds[n++] = (struct pollfd){.fd = fd, .events = POLLIN | (conns[fd]->outlen ? POLLOUT : 0)};
            int r = poll(pfds, n, timeout_ms());
            check_bomb();
            if (r <= 0) continue;
            for (int i = 0; i < n; i++) {
                if (!pfds[i].revents) continue;
                if (pfds[i].fd == lfd) {
                    on_accept(lfd);
                    continue;
                }
                struct conn *c = conns[pfds[i].fd];
                if (c && (pfds[i].revents & POLLOUT)) on_write(c);
                c = conns[pfds[i].fd];
                if (c && (pfds[i].revents & (POLLIN | POLLHUP | POLLERR))) on_read(c);
            }
        }
    }
    epfd = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = lfd};
    epoll_ctl(epfd, EPOLL_CTL_ADD, lfd, &ev);
    struct epoll_event evs[256];
    for (;;) {
        int n = epoll_wait(epfd, evs, 256, timeout_ms());
        check_bomb();
        for (int i = 0; i < n; i++) {
            int fd = evs[i].data.fd;
            if (fd == lfd) {
                on_accept(lfd);
                continue;
            }
            struct conn *c = conns[fd];
            if (c && (evs[i].events & EPOLLOUT)) on_write(c);
            c = conns[fd];
            if (c && (evs[i].events & (EPOLLIN | EPOLLHUP | EPOLLERR))) on_read(c);
        }
    }
}

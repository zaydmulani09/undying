# undying

![demo](docs/demo.gif)

undying runs an unmodified server so that a request which crashes it (segfault, abort, divide by zero, illegal instruction, bus error) does not take the server down. The process is rolled back to a copy-on-write snapshot taken just before that request was read, the connection that carried the request is reset, and the server keeps serving with everything it had in memory.

```
undying -- ./server args          # launch a server under undying
undying attach <pid>              # protect a server that is already running
undying rewind <pid> --age 500    # roll it back on purpose
undying status <pid>
```

It needs no source changes, no recompilation, no LD_PRELOAD and no kernel module. It uses ptrace, seccomp and fork. It needs x86_64 Linux 5.3 or newer for `PTRACE_GET_SYSCALL_INFO`; it was built and tested on 6.18.

In the recording above, four clients hammer a key-value server with SET/INCR/GET while a fifth client sends a request every 1.8 seconds that hits a planted bug. Nine crashes later the shared counter on the server equals the number of INCRs the clients got acknowledged (20624 = 20624), and no normal request failed. The second half does the same to redis with `DEBUG SEGFAULT`: 200001 keys before, 200001 keys after.

## Install

```
cargo install --path .
```

or `cargo build --release` and copy `target/release/undying` somewhere on your PATH. There are no runtime dependencies besides libc.

If Yama is enabled (`/proc/sys/kernel/yama/ptrace_scope` is 1), `undying attach` needs root or `sysctl kernel.yama.ptrace_scope=0`. Launch mode works as a normal user.

## Usage

### Launch mode

```
$ undying -- ./kvserver 21950
kvserver listening on 127.0.0.1:21950 (epoll) pid 14496
```

From another terminal (`kvload` is the test client in `examples/`):

```
$ kvload cmd --port 21950 "SET visits 41" "INCR visits"
OK
42
$ kvload poison --port 21950 --kind len
sent LEN no_such_key              -> connection closed
$ kvload poison --port 21950 --kind div
sent DIV 7 0                      -> connection closed
$ kvload cmd --port 21950 "GET visits"
42
```

What undying printed:

```
undying: rescue #1: pid 14496 died of SIGSEGV (SEGV_MAPERR) at addr 0x8, ip 0x561db02e0749 (kvserver+0x3749); dropped 127.0.0.1:58720 (fd 5); rolled back to snapshot #12 (186 us old); now pid 14512; recovered in 268 us
undying: rescue #2: pid 14512 died of SIGFPE (FPE_INTDIV) at addr 0x561db02e08f5, ip 0x561db02e08f5 (kvserver+0x38f5); dropped 127.0.0.1:58730 (fd 5); rolled back to snapshot #15 (186 us old); now pid 14516; recovered in 160 us
```

Each report has the signal, the faulting address, the instruction pointer as `binary+offset` (feed it to `addr2line -e kvserver 0x3749`), the peer whose connection was dropped, and how long recovery took. `--events FILE` writes the same thing as JSON lines.

Exit status and signals pass through: if the server exits with 7, undying exits with 7. SIGTERM, SIGHUP, SIGUSR1 and SIGUSR2 sent to undying are forwarded to the server.

### Status

```
$ undying status 14516
undying pid 14494 (launch mode, seccomp filter)
server pid 14516 (kvserver), rss 1008 kB
uptime 0.1 s
snapshots kept 4 of 4 (private dirty memory 56 kB)
  #24 pid 14529 taken 64.87 ms ago
  #23 pid 14527 taken 65.06 ms ago
  #22 pid 14526 taken 65.36 ms ago
  #21 pid 14525 taken 65.61 ms ago
snapshots taken 24 (avg 172 us each, last 24: avg 172 us)
rescues 2, rewinds 0, escalations 0, restarts from scratch 0
recovery time p50 160 us p99 160 us max 268 us
  SIGFPE: 1
  SIGSEGV: 1
dropped connections by peer:
  127.0.0.1: 2
```

The pid can be the server's or undying's own. The server pid changes after every rescue, so undying finds itself through `TracerPid` in `/proc/<pid>/status`.

### Attach mode

```
$ undying attach 14778
$ kvload cmd --port 21952 "SET n 1"
OK
$ kvload poison --port 21952 --kind trap
sent TRAP                         -> connection closed
$ kvload cmd --port 21952 "INCR n"
2
```

```
undying: rescue #1: pid 14778 died of SIGILL (ILL_ILLOPN) at addr 0x55c035c1e580, ip 0x55c035c1e580 (kvserver+0x2580); dropped 127.0.0.1:39608 (fd 5); rolled back to snapshot #7 (293 us old); now pid 14831; recovered in 226 us
```

Ctrl-C detaches and leaves the server running on its own:

```
undying: detached from pid 14831; it keeps running without undying
```

### Rewind on demand

Snapshots double as an undo history. Keep more of them with `--keep`:

```
$ undying --keep 32 -- ./kvserver 21954
$ kvload cmd --port 21954 "SET mood calm"
$ sleep 0.6
$ kvload cmd --port 21954 "SET mood panic"
$ undying rewind 15070 --age 500
ok: pid 15070 rolled back to snapshot #9 taken 689.94 ms ago; now pid 15080
$ kvload cmd --port 21954 "GET mood"
calm
```

`--steps N` picks the Nth newest snapshot instead.

### Redis

Redis starts four idle background threads, so it needs `--allow-threads` (see limits):

```
$ undying --allow-threads -- redis-server --port 21901 --save '' --enable-debug-command yes
$ redis-cli -p 21901 debug populate 200000
OK
$ redis-cli -p 21901 set greeting "still here"
OK
$ redis-cli -p 21901 debug segfault
Error: Server closed the connection
$ redis-cli -p 21901 dbsize; redis-cli -p 21901 get greeting
(integer) 200001
"still here"
```

### Options

```
--keep N          snapshots to keep (default 4)
--interval MS     minimum time between snapshots, 0 = before every input (default 0)
--allow-threads   accept servers with extra threads that are idle at snapshot time
--no-seccomp      trace every syscall instead of using a seccomp filter (launch mode)
--events FILE     append one JSON line per rescue, rewind and restart
--max-restarts N  give up after N restarts from scratch in a row (default 5)
--quiet           do not print rescue reports
```

## How it works

undying is the server's tracer, and in launch mode also its parent and a child subreaper.

**Finding the right moment.** A seccomp filter installed before `exec` sends the server back to undying whenever it is about to wait for input or consume it: `epoll_wait`, `epoll_pwait`, `epoll_pwait2`, `poll`, `ppoll`, `select`, `pselect6`, `accept`, `accept4`, and `read`, `readv`, `recvfrom`, `recvmsg`, `recvmmsg` when the descriptor is a socket. Every other syscall runs at full speed. In attach mode a seccomp filter cannot be removed again, so undying uses plain `PTRACE_SYSCALL` stops instead, which lets it detach cleanly.

At such a stop undying takes a snapshot only if the server has consumed input since the last one. That is the rule that makes the result exact: there is always a snapshot from before the most recent read, so a crash loses only the request that caused it. A connection's INCR that was already answered is never rolled back.

**Taking a snapshot.** undying rewrites the stopped syscall into `clone(CLONE_PARENT | SIGCHLD)`, lets it run, then rewinds the instruction pointer by two bytes and puts the original syscall number back, so the server re-executes the syscall it was about to make as if nothing happened. The child is the snapshot: a copy-on-write image of the whole address space, frozen in a ptrace stop. `CLONE_PARENT` makes it undying's child instead of the server's, so the server never sees a SIGCHLD or a stray child in `waitpid`. `CLONE_CHILD_SETTID` points at glibc's thread descriptor so `raise()` and `abort()` keep working in a restored process. Snapshots are moved into their own process group so a Ctrl-C meant for the server does not queue up inside them. In attach mode the snapshots are children of the server with exit signal 0, and undying reaps retired ones by injecting `wait4` into the server, so they never turn into zombies under some other process.

At snapshot time undying also copies the server's epoll interest lists from `/proc/<pid>/fdinfo`.

**When the server crashes.** The fatal signal shows up as a ptrace signal-delivery stop before any handler runs. undying reads the faulting address and instruction pointer, kills the process, and restores the newest snapshot:

1. File descriptors are shared between the dead process and the snapshot. The kernel buffers of every socket the dead process read from after the snapshot are already drained, so those connections can never be served correctly. undying sets `SO_LINGER {1, 0}` on each of them and shuts it down. The server sees EOF, closes it, and the client gets a reset. Connections accepted after the snapshot simply die with the crashed process.
2. The epoll instance is shared too, and the crashed process may have changed it (added a descriptor, armed `EPOLLOUT`, consumed an edge-triggered event). If it could have, undying builds a fresh epoll instance from the saved interest list, `dup3`s it over the old descriptor number and closes the spare. Without this, a restored server can spin on stale `EPOLLOUT` events or miss edge-triggered ones; one of the tests checks that a restored server sits at zero CPU.
3. The snapshot's registers are set to re-execute the syscall it was frozen in, and it continues as the server.

These injected syscalls are batched: undying keeps one 16 KB `r-x` page in the server, writes straight-line machine code for all of them into it through `/proc/<pid>/mem`, runs it once to an `int3`, and reads the results back. That turned eight to ten ptrace round trips into one or two and took median recovery from 680 us to about 250 us.

**When the snapshot itself is poisoned.** Some crashes are not caused by the last read: a timer that fires on corrupted state, or a request that was buffered and processed later. undying takes one extra snapshot right after each rescue. If the server crashes again before it has read anything new, that snapshot and the one it came from are known bad, so undying goes one snapshot further back and drops every connection read since then. When no usable snapshot is left, it restarts the program from scratch (in attach mode, from the command line, environment and working directory recorded at attach time) and says so.

## Measured results

All numbers come from `bench/run.sh` on a shared 4-core x86_64 VM (kernel 6.18), with other jobs running on the same machine. A plain `fork()` + exit + `waitpid()` of a tiny process costs 170 to 300 us on this machine, which is high compared to bare metal and dominates the per-snapshot cost below. Full output is in `bench/results.txt`.

Test server: `tests/servers/kvserver.c`, a single-threaded epoll key-value server with planted bugs (a `strcpy` overflow in a global struct that overwrites a function pointer, NULL dereference, divide by zero, failed assert, `__builtin_trap`, read from a truncated mmap). Load: 8 clients on persistent connections doing INCR/SET/GET and checking every reply.

| setup, 8 clients, 10 s | requests/s | failed | wrong value |
|---|---|---|---|
| plain kvserver | 105952 | 0 | 0 |
| undying, snapshot before every input | 3423 | 0 | 0 |
| undying `--no-seccomp` | 3232 | 0 | 0 |
| undying `--interval 10` | 16208 | 0 | 0 |
| undying `--interval 100` | 16621 | 0 | 0 |

With a poison request every 25 ms on top of the same load (295 crashes in 10 s):

| | normal requests ok | failed | wrong value | final counter matches acks |
|---|---|---|---|---|
| undying | 27479 | 0 | 0 | yes |
| restart loop (like systemd `Restart=always`, `RestartSec=100ms`) | 123023 | 770 | 624 | no |

The restart loop serves more requests per second because nothing is snapshotted, but every crash kills the in-flight requests of all other clients and throws away the data, so clients read counters that went back to 1.

Recovery time measured inside undying, from the fatal signal to the restored process running again: p50 244 us, p99 667 us, max 2.08 ms over those 295 crashes.

Client-visible downtime, from sending a poison request until a new connection gets PONG back:

| | p50 | p99 |
|---|---|---|
| undying | 2.30 ms | 5.15 ms |
| restart loop, 100 ms delay | 104.28 ms | 105.73 ms |
| restart loop, no delay | 4.13 ms | 5.72 ms |

A restart with no delay comes back about as fast here because kvserver starts in a few milliseconds, but it starts empty.

redis-benchmark, SET and GET, 8 clients, 20000 requests:

| | SET/s | GET/s |
|---|---|---|
| plain redis 7.0.15 | 118343 | 113636 |
| undying, every input | 2373 | 2493 |
| undying `--interval 10` | 19194 | 16407 |

Snapshot cost grows with the page tables fork has to copy:

| redis keys | server RSS | average snapshot |
|---|---|---|
| 0 | 5.9 MB | 287 us |
| 100000 | 15.1 MB | 402 us |
| 1000000 | 94.8 MB | 1094 us |

In every case `DBSIZE` was unchanged after `DEBUG SEGFAULT`.

What these numbers mean in practice: exact mode costs one fork per request and suits servers that do real work per request, or low traffic where losing nothing matters more than throughput. `--interval` makes the overhead a fixed cost per syscall stop, about 6x on this tiny server, but then a crash rolls back to a snapshot up to that many milliseconds old. Requests acknowledged in that window are lost, and every connection read in it is reset.

## Tests

```
cargo test --release
```

Integration tests start real processes (no mocks):

- 8 clients and a poison request every 25 ms for 6 seconds, over epoll, poll, and the ptrace-only engine; asserts zero failed and zero wrong replies, exact counters, and that every poison connection was closed or reset
- each of SIGSEGV, SIGFPE, SIGABRT, SIGILL and SIGBUS rescued, with the reported addresses
- poison sent on a connection that existed long before the snapshot; the other connection keeps working
- 20 idle connections survive five rescues, and the restored server uses no CPU while idle
- a time bomb armed by one request fires from a timer; undying escalates to the snapshot before that request and drops it
- a poisoned history longer than `--keep` falls back to a restart from scratch
- rewind by age, attach and detach (no leftover children), refusal of a threaded server, `--allow-threads`, exit codes and SIGTERM forwarding, `--interval`
- redis 7: 5002 keys after five `DEBUG SEGFAULT`s; four clients doing exact INCR sequences under a segfault every 40 ms
- nginx 1.24 with a small module (`tests/nginx/`) whose `/crash` handler passes a NULL string to `ngx_sprintf`; four keep-alive clients reading a counter that must never go backwards or skip, under a crash every 30 ms. `tests/nginx/build-module.sh` builds the module against the distro nginx; the nginx tests skip if it is missing.

CI runs the whole suite three times on ubuntu-latest.

## Limits

- **One thread.** fork copies only the thread that calls it. undying refuses servers that start a second thread. With `--allow-threads` it snapshots only while every other thread is blocked in futex wait or sleep, and the restored process has just the event loop thread. That works for redis, whose background threads only close files and free memory lazily, but jobs queued for the missing threads are never run. It does not work for thread-pool servers.
- **Files are not rolled back.** Anything written to disk, a pipe, or a shared memory segment after the snapshot stays written. A request whose crash happened after it wrote to a log, published to subscribers or replied on another connection leaves that output behind.
- **The poison read is dropped whole.** If a client pipelines several requests in one write and one of them crashes the server, the others in the same read are dropped too.
- **Some kernel state is shared, not copied.** timerfd, eventfd and signalfd settings, file offsets, and POSIX record locks (which fork does not inherit) are not restored. io_uring is not supported.
- **The pid changes on every rescue.** Pid files go stale. In attach mode a service manager watching the original pid will see it die; run undying in launch mode as the service's main process instead.
- **Overhead.** One fork per input in exact mode, and fork gets slower as RSS grows (1.1 ms per snapshot at 95 MB). Snapshots are kept as stopped processes that show up in `ps` with the server's name; `pkill <name>` kills them too (harmless, they are dropped from the list).
- **Crashes that state corruption causes later** can only be fixed by going back far enough. With `--keep 4` that is four inputs; after that undying restarts the program.
- **x86_64 only.** Tested with glibc. On other libcs the thread descriptor offset used for `CLONE_CHILD_SETTID` is a guess, and undying skips it if the guess does not check out. SIGKILL (including the OOM killer) is treated as a deliberate stop, not a crash.
- One 16 KB `r-x` anonymous page appears in the server's memory map after the first rescue.

## Comparison

- [Rx (SOSP 2005)](https://www.cs.purdue.edu/homes/xyzhang/spring07/Papers/Rx-SOSP05.pdf) rolls a server back to a checkpoint and re-executes with a changed environment (padding allocations, dropping requests). It needed a modified kernel and there is no public code. undying borrows the drop-the-request idea and uses plain fork.
- [ASSURE (ASPLOS 2009)](https://nsl.cs.columbia.edu/past_projects/assure/) uses rescue points found ahead of time with fuzzing and binary instrumentation. undying needs no analysis step; it treats "about to read input" as the rescue point.
- [Phoenix (SOSP 2025)](https://web.eecs.umich.edu/~ryanph/paper/phoenix-sosp25.pdf) restarts a crashed process while keeping selected state, which works for multithreaded programs but needs source annotations, a modified kernel and a modified libc.
- [Failure-oblivious computing (OSDI 2004)](https://www.usenix.org/legacy/events/osdi04/tech/rinard.html) and [FIRestarter (DSN 2021)](https://download.vusec.net/papers/firestarter_dsn21.pdf) keep a process alive by compiler instrumentation: invalid writes are discarded, or faults are turned into error returns at library call sites. Both need a rebuild.
- Crash reporters such as [DeathHandler](https://github.com/vmarkovtsev/DeathHandler) print a backtrace and let the process die.
- [systemd `Restart=`](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html#Restart=) and similar supervisors restart the program. Everything in memory is lost and other clients' requests fail; the table above shows the difference.
- [CRIU](https://criu.org) checkpoints whole process trees to disk. It is built for migration and takes much longer than a fork, so it is not something you can do before every request.

## License

MIT, see [LICENSE](LICENSE).

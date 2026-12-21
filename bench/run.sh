#!/bin/sh
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
U=$root/target/release/undying
K=$root/target/release/examples/kvload
S=$root/target/test-servers/kvserver
out=$root/bench/out
dur=${DUR:-10}
port=21500
mkdir -p "$out"
cd "$root"
cargo build --release --examples -q
cc -O2 -g -U_FORTIFY_SOURCE -pthread -o "$S" tests/servers/kvserver.c

start() {
    port=$((port + 1))
    "$@" >"$out/server.log" 2>&1 &
    spid=$!
    "$K" wait --port $port
}

stop() {
    kill -TERM $spid 2>/dev/null
    wait $spid 2>/dev/null
    sleep 0.3
}

rps() {
    "$K" load --port $port --clients 8 --duration "$dur" "$@" 2>/dev/null
}

echo "== kvserver throughput, 8 clients, ${dur}s each"
for mode in plain exact exact-nosec interval10 interval100; do
    case $mode in
        plain) start "$S" $((port + 1)) ;;
        exact) start "$U" -- "$S" $((port + 1)) ;;
        exact-nosec) start "$U" --no-seccomp -- "$S" $((port + 1)) ;;
        interval10) start "$U" --interval 10 -- "$S" $((port + 1)) ;;
        interval100) start "$U" --interval 100 -- "$S" $((port + 1)) ;;
    esac
    printf '%-12s %s\n' "$mode" "$(rps)"
    stop
done

echo "== kvserver with a poison request every 25 ms, 8 clients, ${dur}s"
start "$U" --events "$out/events.jsonl" -- "$S" $((port + 1))
: >"$out/events.jsonl"
printf '%-12s %s\n' undying "$(rps --poison-ms 25)"
"$U" status $spid | grep -E 'recovery|rescues|snapshots taken'
stop
start "$root/bench/restart-loop.sh" "$S" $((port + 1))
printf '%-12s %s\n' restart-loop "$(rps --poison-ms 25)"
stop

echo "== client-visible downtime per crash (poison, then time until PING works on a new connection)"
start "$U" -- "$S" $((port + 1))
printf '%-12s %s\n' undying "$("$K" poison --port $port --kind random --count 60 --every-ms 50 --measure --quiet)"
stop
start "$root/bench/restart-loop.sh" "$S" $((port + 1))
printf '%-12s %s\n' restart-loop "$("$K" poison --port $port --kind random --count 30 --every-ms 300 --measure --quiet)"
stop
RESTART_SEC=0 start "$root/bench/restart-loop.sh" "$S" $((port + 1))
printf '%-12s %s\n' restart-0s "$("$K" poison --port $port --kind random --count 30 --every-ms 300 --measure --quiet)"
stop

if command -v redis-server >/dev/null; then
    rargs="--save '' --appendonly no --enable-debug-command yes --bind 127.0.0.1 --loglevel warning"
    echo "== redis-benchmark SET/GET, 8 clients, 20000 requests"
    for mode in plain exact interval10; do
        port=$((port + 1))
        case $mode in
            plain) redis-server --port $port --save '' --appendonly no --bind 127.0.0.1 >/dev/null 2>&1 & ;;
            exact) "$U" --allow-threads -- redis-server --port $port --save '' --appendonly no --bind 127.0.0.1 >/dev/null 2>&1 & ;;
            interval10) "$U" --allow-threads --interval 10 -- redis-server --port $port --save '' --appendonly no --bind 127.0.0.1 >/dev/null 2>&1 & ;;
        esac
        spid=$!
        sleep 0.7
        printf '%-12s %s\n' "$mode" "$(redis-benchmark -p $port -c 8 -n 20000 -t set,get -q 2>/dev/null | tr '\r' '\n' | grep -E '^(SET|GET):' | sed 's/ requests per second.*//' | tr '\n' ' ')"
        stop
    done
    echo "== snapshot cost against redis dataset size"
    for keys in 0 100000 1000000; do
        port=$((port + 1))
        "$U" --allow-threads -- redis-server --port $port --save '' --appendonly no --bind 127.0.0.1 --enable-debug-command yes >/dev/null 2>&1 &
        spid=$!
        sleep 0.7
        redis-cli -p $port debug populate $keys >/dev/null
        redis-benchmark -p $port -c 1 -n 300 -t set -q >/dev/null 2>&1
        t0=$(date +%s%N)
        redis-cli -p $port debug segfault >/dev/null 2>&1
        redis-cli -p $port ping >/dev/null
        t1=$(date +%s%N)
        printf 'keys %-8s dbsize after segfault %-8s %s, %s, segfault to next PING %s ms\n' "$keys" "$(redis-cli -p $port dbsize)" \
            "$("$U" status $spid | grep -o 'rss [0-9]* kB')" "$("$U" status $spid | grep -o 'last [0-9]*: avg [0-9]* us')" \
            "$(( (t1 - t0) / 1000000 ))"
        stop
    done
fi

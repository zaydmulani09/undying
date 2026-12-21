#!/bin/bash
root=$(cd "$(dirname "$0")/.." && pwd)
S=demo
T() {
    local pane=$1 text=$2 i
    for ((i = 0; i < ${#text}; i++)); do
        local c=${text:i:1}
        [ "$c" = ";" ] && c='\;'
        tmux send-keys -t "$S:0.$pane" -l "$c"
        sleep 0.025
    done
    sleep 0.3
    tmux send-keys -t "$S:0.$pane" Enter
}
tmux kill-session -t $S 2>/dev/null
tmux new-session -d -s $S -x 100 -y 30
tmux set -t $S status off
tmux set -t $S pane-border-status top
tmux set -t $S pane-border-format ' #{pane_title} '
tmux split-window -v -t $S:0.0 -l 17
tmux split-window -v -t $S:0.1 -l 12
tmux select-pane -t $S:0.0 -T 'server under undying'
tmux select-pane -t $S:0.1 -T 'normal clients'
tmux select-pane -t $S:0.2 -T 'poison requests'
for p in 0 1 2; do
    tmux send-keys -t $S:0.$p "cd $root/target/demo && export PATH=$root/target/release:$root/target/release/examples:\$PATH PS1='\$ ' && clear" Enter
done
sleep 1
tmux new-session -d -s rec -x 100 -y 30 "cd $root && TMUX= asciinema rec --overwrite -q -c 'tmux attach -t $S' docs/demo.cast"
tmux set -t rec status off
sleep 1.5
T 0 'undying -- ./kvserver 21900'
sleep 1.5
T 1 'kvload load --port 21900 --clients 4 --duration 24 --live'
sleep 3
T 2 'kvload poison --port 21900 --kind random --count 9 --every-ms 1800'
sleep 19
T 2 'kvload cmd --port 21900 "GET c_shared" PID'
sleep 2.5
T 2 'undying status $(kvload cmd --port 21900 PID) | head -8'
sleep 5
tmux send-keys -t $S:0.0 C-c
sleep 0.8
tmux kill-pane -t $S:0.1
tmux select-pane -t $S:0.1 -T 'redis-cli'
tmux send-keys -t $S:0.0 clear Enter
tmux send-keys -t $S:0.1 clear Enter
sleep 0.8
T 0 "undying --allow-threads -- redis-server --port 21901 --bind 127.0.0.1 --save '' --enable-debug-command yes > redis.log"
sleep 1.5
T 1 'redis-cli -p 21901 debug populate 200000'
sleep 0.8
T 1 'redis-cli -p 21901 set greeting "still here"'
sleep 0.8
T 1 'redis-cli -p 21901 dbsize'
sleep 1
T 1 'redis-cli -p 21901 debug segfault'
sleep 1.5
T 1 'redis-cli -p 21901 dbsize; redis-cli -p 21901 get greeting'
sleep 4
tmux send-keys -t $S:0.0 C-c
sleep 1
tmux kill-session -t $S
sleep 1
tmux kill-session -t rec 2>/dev/null
true

#!/bin/sh
trap 'kill $child 2>/dev/null; exit 0' TERM INT
while :; do
    "$@" &
    child=$!
    wait $child
    sleep "${RESTART_SEC:-0.1}"
done

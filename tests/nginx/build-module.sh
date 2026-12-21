#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
ver=$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9.]*\).*|\1|p')
work="$root/target/nginx-src"
mkdir -p "$work"
cd "$work"
if [ ! -f "nginx_$ver.orig.tar.gz" ]; then
    curl -sSfLO "http://archive.ubuntu.com/ubuntu/pool/main/n/nginx/nginx_$ver.orig.tar.gz"
fi
rm -rf "nginx-$ver"
tar xzf "nginx_$ver.orig.tar.gz"
cd "nginx-$ver"
./configure --with-compat --with-threads --add-dynamic-module="$here" >/dev/null
make -j2 modules >/dev/null
cp objs/ngx_http_crash_module.so "$work/"
echo "$work/ngx_http_crash_module.so"

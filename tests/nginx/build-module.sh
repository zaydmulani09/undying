#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
ver=${NGINX_VERSION:-$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9.]*\).*|\1|p')}
work="$root/target/nginx-src"
mkdir -p "$work"
cd "$work"
tarball="nginx-$ver.tar"
if [ ! -s "$tarball" ]; then
    rm -f "$tarball.part"
    for url in \
        "https://nginx.org/download/nginx-$ver.tar.gz" \
        "http://archive.ubuntu.com/ubuntu/pool/main/n/nginx/nginx_$ver.orig.tar.gz" \
        "http://archive.ubuntu.com/ubuntu/pool/main/n/nginx/nginx_$ver.orig.tar.xz" ; do
        if curl -sSfL --retry 3 -o "$tarball.part" "$url" 2>/dev/null; then
            echo "downloaded $url" >&2
            mv "$tarball.part" "$tarball"
            break
        fi
    done
fi
if [ ! -s "$tarball" ]; then
    echo "could not download nginx $ver source" >&2
    exit 1
fi
rm -rf "nginx-$ver"
tar xf "$tarball"
cd "nginx-$ver"
./configure --with-compat --with-threads --add-dynamic-module="$here" >/dev/null
make -j2 modules >/dev/null
cp objs/ngx_http_crash_module.so "$work/"
echo "$work/ngx_http_crash_module.so"

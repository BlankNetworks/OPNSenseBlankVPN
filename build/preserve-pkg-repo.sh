#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
    echo 'Usage: preserve-pkg-repo.sh SITE-DIRECTORY PUBLIC-BASE-URL VERSION' >&2
    exit 64
fi

site=$1
base_url=${2%/}
version=$3
case "$base_url" in
    'https://blanknetworks.github.io/OPNSenseBlankVPN') ;;
    *) echo 'Unexpected public repository URL.' >&2; exit 1 ;;
esac

old_version_file=$(mktemp)
trap 'rm -f -- "$old_version_file"' EXIT
trap 'exit 1' HUP INT TERM
for series in 25.7 26.1 26.7; do
    status=$(curl -sS --retry 3 --max-time 20 --output "$old_version_file" --write-out '%{http_code}' \
        "$base_url/pkg/$series/version.txt")
    case "$status" in
        404) continue ;; # this series has no previously published catalog
        200) ;;
        *) echo "Could not confirm the published $series package (HTTP $status)." >&2; exit 1 ;;
    esac

    previous=$(cat "$old_version_file")
    case "$previous" in
        ''|*[!0-9.]*) echo 'Unexpected published package version.' >&2; exit 1 ;;
    esac
    if [ "$version" = "$previous" ]; then
        continue
    fi
    if [ "$(printf '%s\n' "$version" "$previous" | sort -V | tail -1)" != "$version" ]; then
        echo "Refusing to replace published $series package $previous with an older version $version." >&2
        exit 1
    fi

    freebsd=14
    [ "$series" = 26.7 ] && freebsd=15
    for arch in amd64 aarch64; do
        abi=FreeBSD:$freebsd:$arch
        path=pkg/$series/$abi/All/os-blank-vpn-$previous.pkg
        curl -fsS --retry 3 --max-time 120 --max-filesize 104857600 "$base_url/$path" --output "$site/$path"
    done
done

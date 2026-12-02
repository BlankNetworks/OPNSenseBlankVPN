#!/bin/sh
set -eu

package=$1
arch=$2
series=$3
test "$(uname -s)" = FreeBSD
freebsd=14
[ "$series" = 26.7 ] && freebsd=15
test "$(pkg config ABI)" = "FreeBSD:$freebsd:$arch"
test "$(pkg query -F "$package" '%n %o %q')" = "os-blank-vpn opnsense/os-blank-vpn FreeBSD:$freebsd:$arch"
pkg info -F "$package"

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
tar -xf "$package" -C "$stage"
bin="$stage/usr/local/libexec/blankvpn"
python=3.13
[ "$series" = 25.7 ] && python=3.11
test "$(head -1 "$stage/usr/local/opnsense/scripts/OPNsense/BlankVpn/dns_matcher.py")" = "#!/usr/local/bin/python$python"

"$bin/mihomo" -v | grep -F '1.19.34'
"$bin/tun2socks" --version | grep -F '2.7.0'
"$bin/xray" version | grep -F '26.11.9'
"$bin/sing-box" version | grep -F '1.14.4'

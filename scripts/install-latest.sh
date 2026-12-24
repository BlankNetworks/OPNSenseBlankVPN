#!/bin/sh
# Install the newest package from the signed Blank Networks repository.
set -eu

version=
repository=https://blanknetworks.github.io/OPNSenseBlankVPN
signing_key_sha256=dad2499cd97e6c44f590daa89a62ef6a05527c328c6324d3908c3d6045dc1e88

fail() {
    echo "Blank VPN & Proxy: $*" >&2
    exit 1
}

[ "$(id -u)" = 0 ] || fail 'run this installer as root on OPNsense.'
[ "$(uname -s)" = FreeBSD ] || fail 'this installer runs only on OPNsense/FreeBSD.'
command -v opnsense-version >/dev/null 2>&1 || fail 'OPNsense was not found.'
[ "$(opnsense-version -n)" = opnsense ] || fail 'this router is not OPNsense.'
series=$(opnsense-version -a)
case "$series:$(pkg config ABI)" in
    25.7:FreeBSD:14:amd64|26.1:FreeBSD:14:amd64|26.7:FreeBSD:15:amd64) arch=amd64 ;;
    25.7:FreeBSD:14:aarch64|26.1:FreeBSD:14:aarch64|26.7:FreeBSD:15:aarch64) arch=aarch64 ;;
    *) fail 'this OPNsense series and FreeBSD package ABI combination is unsupported.' ;;
esac
case "$series" in
    25.7) dependencies='dnsmasq php83-curl python311 os-tor'; suffix="$series-$arch" ;;
    26.1) dependencies='dnsmasq php83-curl python313 os-tor'; suffix="$series-$arch" ;;
    26.7) dependencies='dnsmasq php85-curl python313 os-tor'; suffix=$arch ;;
esac

[ -f /conf/config.xml ] || fail 'the OPNsense configuration is unavailable.'
command -v fetch >/dev/null 2>&1 || fail 'FreeBSD fetch is unavailable.'
command -v sha256 >/dev/null 2>&1 || fail 'FreeBSD sha256 is unavailable.'

# A local pkg add cannot download missing dependencies. Resolve them from the
# router's signed OPNsense repository before installing the Blank VPN archive.
missing=''
for dependency in $dependencies; do
    if ! pkg query %v "$dependency" >/dev/null 2>&1; then
        missing="$missing $dependency"
    fi
done

if [ -n "$missing" ]; then
    echo "Checking required OPNsense packages:$missing"
    plan=$(pkg install -n -y -r OPNsense $missing 2>&1) ||
        fail 'required packages are unavailable from the signed OPNsense repository.'
    printf '%s\n' "$plan"
    operations=$(printf '%s\n' "$plan" | grep -c '^Number of ' || true)
    installs=$(printf '%s\n' "$plan" | grep -Ec '^Number of packages to be installed: [1-9][0-9]*$' || true)
    [ "$operations" = 1 ] && [ "$installs" = 1 ] ||
        fail 'installing dependencies would change existing router packages. Update OPNsense Firmware first.'
fi

stage=$(mktemp -d /tmp/blankvpn-install.XXXXXXXX) || fail 'cannot create a temporary install directory.'
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM

fetch -q -o "$stage/repo.pub" "$repository/pkg/repo.pub" || fail 'signing key download failed.'
[ "$(sha256 -q "$stage/repo.pub")" = "$signing_key_sha256" ] || fail 'the repository signing key changed.'
mkdir "$stage/repos" "$stage/fetched"
cat > "$stage/repos/BlankNetworks.conf" <<EOF
BlankNetworks: { url: "$repository/pkg/$series/\${ABI}", enabled: true, signature_type: "pubkey", pubkey: "$stage/repo.pub", priority: 0 }
EOF
pkg -R "$stage/repos" update -f -r BlankNetworks || fail 'the signed package catalog could not be verified.'
version=$(pkg -R "$stage/repos" rquery -U -r BlankNetworks '%v' os-blank-vpn) || fail 'the signed catalog has no Blank VPN package.'
case "$version" in
    ''|*[!0-9.]*) fail 'the signed catalog has an invalid package version.' ;;
esac
pkg -R "$stage/repos" fetch -Uy -r BlankNetworks -o "$stage/fetched" "os-blank-vpn-$version" ||
    fail 'the signed package could not be fetched.'
package="$stage/fetched/All/os-blank-vpn-$version.pkg"
[ -f "$package" ] || fail 'the signed package is missing.'
[ "$(pkg query -F "$package" '%n %v %o %q')" = "os-blank-vpn $version opnsense/os-blank-vpn $(pkg config ABI)" ] ||
    fail 'the signed package targets a different OPNsense system.'

backup="/conf/backup/config-blankvpn-preinstall-$(date -u +%Y%m%dT%H%M%SZ)-$$.xml"
install -m 600 /conf/config.xml "$backup" || fail 'could not save the protected configuration backup.'
echo "Protected configuration backup: $backup"

if [ -n "$missing" ]; then
    pkg install -y -U -r OPNsense $missing ||
        fail 'required OPNsense packages could not be installed; the configuration backup is retained.'
fi

for dependency in $dependencies; do
    origin=$(pkg query %o "$dependency") ||
        fail "required OPNsense package $dependency is missing; Blank VPN was not installed."
    case "$dependency:$origin" in
        dnsmasq:opnsense/dnsmasq|php85-curl:ftp/php85-curl|php83-curl:ftp/php83-curl|\
        python313:lang/python313|python311:lang/python311|os-tor:opnsense/os-tor) ;;
        *) fail "required package $dependency has an unexpected origin; Blank VPN was not installed." ;;
    esac
done

pkg add -f "$package" || fail 'package installation failed; the configuration backup is retained.'
installed=$(pkg query %v os-blank-vpn) || fail 'the installed package could not be verified.'
[ "$installed" = "$version" ] || fail "installed version $installed does not match $version."
echo "Blank VPN & Proxy $version installed. Open VPN → Blank VPN & Proxy → Dashboard."

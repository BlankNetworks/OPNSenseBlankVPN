#!/bin/sh
set -eu

stage=$(mktemp -d /tmp/blankvpn-pf-negation.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT
printf '192.0.2.0/24\n!192.0.2.5/32\n' > "$stage/addresses"
printf 'table <blankvpn_negation_test> persist file "%s/addresses"\npass in from any to <blankvpn_negation_test>\n' "$stage" > "$stage/pf.conf"
pfctl -nf "$stage/pf.conf"

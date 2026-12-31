#!/bin/sh
# Run once from a private, root-owned directory containing the target files.
set -eu
PATH=/bin:/usr/bin:/sbin:/usr/sbin:/usr/local/bin:/usr/local/sbin
export PATH
umask 077

log() {
    printf '%s %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"
}

case "$0" in
    /*) dir=${0%/*} ;;
    *) log 'Use an absolute script path.'; exit 64 ;;
esac
if [ "$(id -u)" != 0 ] || [ ! -f "$dir/mysterium-replace.php" ]; then
    log 'Run as root with the replacement helper installed.'
    exit 1
fi
lock="$dir/.mysterium-retry.lock"
if ! mkdir "$lock"; then
    log 'Could not acquire the retry lock.'
    exit 1
fi
trap 'rmdir "$lock"' EXIT
trap 'exit 1' HUP INT TERM

set -- "$dir"/target-*.json
if [ ! -f "$1" ]; then
    log 'No targets found.'
    exit 0
fi
deadline=$(( $(date +%s) + 21600 ))
round=0
failed=0
while [ "$#" -gt 0 ] && [ "$round" -lt 24 ]; do
    # The loop iterates over the current arguments. Requeue only temporary failures.
    for target do
        # A change already in progress must finish, even at the deadline.
        if [ "$(date +%s)" -ge "$deadline" ]; then
            break 2
        fi
        shift
        name=${target##*/}
        log "Round $round starting $name"
        status=0
        /usr/local/bin/php -d opcache.enable_cli=0 "$dir/mysterium-replace.php" \
            --apply "$target" "$round" || status=$?
        case "$status" in
            0) log "$name complete" ;;
            75) log "$name still pending"; set -- "$@" "$target" ;;
            *) log "$name stopped with status $status"; failed=1 ;;
        esac
    done
    round=$((round + 1))
    if [ "$#" -eq 0 ] || [ "$round" -ge 24 ] || [ "$(( $(date +%s) + 900 ))" -ge "$deadline" ]; then
        break
    fi
    sleep 900
done
if [ "$#" -gt 0 ]; then
    log "Retry window ended with $# target(s) pending."
    exit 75
fi
log 'No targets remain pending.'
exit "$failed"

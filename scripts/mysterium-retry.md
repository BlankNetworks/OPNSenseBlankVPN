# Replace a failed residential exit

These optional CLI tools run on OPNsense with the matching Blank VPN provider code. They use the root WebGUI user's existing Mysterium login. They only support an assigned residential WireGuard proxy managed by Mysterium, with one route per node.

Run as root in the directory containing these scripts. Choose the failed proxy slot and an ordered set of allowed region identifiers from Mysterium. The special value `any` lets the provider choose a region within the original country. Omit it when regional placement matters.

```sh
umask 077
job=$(mktemp -d /var/run/blankvpn-retry.XXXXXX) || exit 1
install -m 600 mysterium-retry.sh mysterium-replace.php "$job/"
php "$job/mysterium-replace.php" --plan "$slot" "$regions" > "$job/target-$slot.json"
php "$job/mysterium-replace.php" --check "$job/target-$slot.json" 0
```

Review the selected country and region before starting. Repeat the plan and check steps for any additional assigned slots. The check can refresh the location cache. It does not create a session.

Run the following command once to start a six-hour retry window. The job stops on reboot. Each round tries at most one candidate per pending route and waits 15 minutes before the next round. No new attempt starts after the deadline. An operation already underway can finish.

```sh
/usr/sbin/daemon -o "$job/retry.log" -m 3 -p "$job/worker.pid" -P "$job/supervisor.pid" /bin/sh "$job/mysterium-retry.sh"
tail "$job/retry.log"
```

The worker skips changed assignments. It tests DNS and repeated HTTPS through a temporary loopback proxy before switching the existing route. After switching, it checks the assigned tunnel again before retiring the old catalog entry. It restores the prior binding if that test fails and requests release of the failed trial session. A provider error before session creation leaves the routing configuration untouched. An old entry removed from the local catalog may still count as a remote session until the provider releases it.

Keep the job directory private. To stop further attempts, send TERM to the worker PID after confirming it belongs to the named shell script. Allow a transaction in progress to finish. Check the log before removing the job directory.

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

## Test an assigned YouTube destination

If a working internet connection still fails on YouTube, the operator can test one public watch page when choosing a replacement. Use a current plan for the slot assigned to the built-in YouTube list and the 11-character ID of a publicly playable video. This is a single run. The scheduled retry worker continues to use its standard checks.

```sh
php "$job/mysterium-replace.php" --apply-youtube "$job/target-$slot.json" 0 "$video_id"
```

The helper checks both the public watch page and the exit country reported by Cloudflare through the same proxy. A route can play video and still exit in a different country from the requested Mysterium location. If the country lookup fails on an otherwise working route, the helper leaves it in place. A confirmed mismatch or an unplayable watch page with a known country triggers a same-country trial. A candidate must pass both checks before and after switching. The helper drops unsuccessful trials and restores the prior binding if verification fails after the switch.

A redirect, error or missing player response fails the watch-page check. Verify playback from the intended client as well. These checks cover the time of the switch. They do not continuously monitor later country changes, confirm which connection an app reused or predict whether an ad will appear.

## Extend the local YouTube list

Run `php scripts/youtube-routing.php --check` on OPNsense to inspect the proposed local edits. Use `--apply` to save them. This adds two DoubleClick hosts, `ade.googlesyndication.com`, `pagead2.googlesyndication.com` and the embedded player API to YouTube for every Multi-Path device. Other sites using the same advertising hosts will also use the YouTube destination. The script preserves existing lists and copies the prior YouTube table's bounded, validated DNS snapshot to the new table. Test with fresh connections after applying.

The optional `--include-google` flag routes `www.google.com`, `www.google.tt`, `www.google.ca`, `suggestqueries.google.com` and `suggestqueries.l.google.com` with YouTube. It adds `fonts.gstatic.com` to YouTube unless another active tunnel list already contains that host. It removes the conflicting `www.google.com`, `google.tt`, `google.ca` and `fonts.gstatic.com` entries from Google Bypass. This also affects searches, suggestions and fonts loaded by other sites. Other subdomains of the two regional domains lose their blanket Google Bypass rule.

Explicitly including `www.google.com` in an assigned managed YouTube list gives its DNS-learned addresses priority over addresses learned by Bypass for the same Multi-Path sources. Other Google products sharing those addresses can follow YouTube. Explicit static Bypass entries keep their priority. The exception does not apply to the broad YouTube network ranges alone. Check the active rules and a new client connection, since a previous connection can retain its old route.

During playback from Canada through a Trinidad and Tobago exit, a browser reused the same HTTP/3 connection for Google and YouTube. A cached regional Google address also matched a Google Fonts address in Bypass. PF preferred that single address over the broader YouTube prefix. After applying, check fresh connections and any cached destinations against both the active Bypass and YouTube tables. Review the reported additions and exclusions in the built-in lists to undo them.

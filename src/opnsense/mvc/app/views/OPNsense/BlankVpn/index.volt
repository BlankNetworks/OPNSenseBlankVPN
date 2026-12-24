<link href="{{ cache_safe('/ui/css/blankvpn.css') }}&blankvpn=0.8.194" rel="stylesheet">
<link href="{{ cache_safe('/ui/css/blankvpn-lookout.css') }}&blankvpn=0.8.188" rel="stylesheet">
<script src="{{ cache_safe('/ui/js/blankvpn.js') }}&blankvpn=0.8.194" defer></script>

<div id="blankvpn" class="blankvpn">
    <header class="bv-heading bv-hero">
        <h1>Blank VPN &amp; Proxy <span id="bv-router-address" class="bv-router-address" hidden></span><span id="bv-router-dns" class="bv-router-dns" role="status" aria-live="polite" hidden></span></h1>
        <button id="bv-theme-shortcut" type="button" class="btn btn-default" hidden>Refresh</button>
    </header>

    <dialog id="bv-ping-dialog" class="bv-panel bv-ping-dialog" aria-labelledby="bv-ping-dialog-title">
        <h2 id="bv-ping-dialog-title">Test details</h2>
        <p id="bv-ping-dialog-detail"></p>
        <button id="bv-close-ping-dialog" type="button" class="btn btn-default">Close</button>
    </dialog>
    <dialog id="bv-mode-help-dialog" class="bv-panel bv-ping-dialog" aria-labelledby="bv-mode-help-title">
        <h2 id="bv-mode-help-title"></h2>
        <p id="bv-mode-help-detail"></p>
        <button id="bv-close-mode-help" type="button" class="btn btn-default">Close</button>
    </dialog>

    <div class="bv-workspace">
    <nav class="bv-navigation" aria-label="Blank VPN &amp; Proxy pages">
        <button type="button" data-bv-section="vpns" aria-controls="bv-tunnels" aria-pressed="true">VPN Login</button>
        <button type="button" data-bv-section="proxies" aria-controls="bv-proxies" aria-pressed="false" data-manage-only>Proxy Login</button>
        <button type="button" data-bv-section="tor" aria-controls="bv-tor-page" aria-pressed="false">TOR Login</button>
        <button type="button" data-bv-section="groups" aria-controls="bv-groups-page" aria-pressed="false" data-manage-only>Group Lists</button>
        <button type="button" data-bv-section="smart" aria-controls="bv-smart-page" aria-pressed="false">Multi-Path Settings</button>
        <button type="button" data-bv-section="network" aria-controls="bv-network-page" aria-pressed="false">Local Network</button>
        <button type="button" data-bv-section="tailscale" aria-controls="bv-network-page bv-tailscale-page" aria-pressed="false">Tailscale Network</button>
        <button type="button" data-bv-section="system" aria-controls="bv-system-page" aria-pressed="false">System Settings</button>
    </nav>
    <div class="bv-content">

    <div id="bv-message" hidden>
        <div role="status" aria-live="polite" aria-atomic="true">
            <strong id="bv-message-title" hidden>Action failed</strong>
            <span id="bv-message-detail"></span>
            <details id="bv-message-more" hidden>
                <summary>Details</summary>
                <ul id="bv-message-overlap"></ul>
                <p id="bv-message-overlap-more" hidden>Showing the first 12 conflicts. Fix these entries and save again to check for more.</p>
            </details>
        </div>
        <button id="bv-message-dismiss" type="button" aria-label="Dismiss error" hidden>×</button>
    </div>
    <div id="bv-dashboard-status" class="alert alert-warning" hidden>
        <span id="bv-dashboard-detail" role="status"></span>
        <button id="bv-dashboard-retry" type="button" class="btn btn-default" hidden>Retry</button>
    </div>
    <ul id="bv-warnings" class="alert alert-warning bv-warnings" hidden></ul>

    <section id="bv-tunnels" data-bv-panel="vpns" aria-label="VPN Login" hidden>
        <section class="bv-panel" aria-labelledby="bv-vpn-page-title" data-manage-only>
            <h2 id="bv-vpn-page-title">VPN Service <button type="button" class="bv-route-link" data-bv-choose-routing>(Choose routing)</button></h2>
            <form id="bv-provider-picker" class="bv-inline-form">
                <label for="bv-provider" class="sr-only">VPN service</label>
                <select id="bv-provider" class="form-control" required>
                    <option value="mullvad">Mullvad</option>
                </select>
                <button type="submit" class="btn btn-primary">Apply</button>
            </form>
            <div class="bv-vpn-provider" id="bv-mullvad-provider">
                <div class="bv-heading">
                    <h3 id="bv-vpn-title">Mullvad VPN</h3>
                    <div class="bv-actions">
                        <button id="bv-restore-login" type="button" class="btn btn-default" data-bv-i18n="Use saved login" hidden>Use saved login</button>
                        <button id="bv-sign-out" type="button" class="btn btn-default" hidden>Sign out</button>
                    </div>
                </div>
                <p id="bv-login-http" class="bv-callout" hidden>
                    Mullvad sign-in requires an HTTPS connection to OPNsense.
                    <a id="bv-secure-link">Open this page over HTTPS</a>, or enable HTTPS under
                    System → Settings → Administration if the router uses HTTP.
                </p>
                <form id="bv-login-form">
                    <label for="bv-account" data-bv-i18n="Mullvad account number">Mullvad account number</label>
                    <div class="bv-inline-form">
                        <input id="bv-account" type="password" class="form-control" inputmode="numeric" autocomplete="off"
                            maxlength="23" placeholder="16-digit account number" required>
                        <button id="bv-inspect-account" type="button" class="btn btn-primary" data-bv-i18n="Sign in">Sign in</button>
                    </div>
                    <label class="bv-check bv-save-login"><input id="bv-save-login" type="checkbox" checked> <span data-bv-i18n="Save login on this router">Save login on this router</span></label>
                </form>
                <div id="bv-account-status" class="bv-account-status" role="status" aria-live="polite"></div>
                <p class="text-muted">Mullvad sign-in obtains a short-lived API token. Review your Mullvad account and remove unused tokens or device registrations if shown. Keep registrations used by saved tunnels. If a saved device was removed, open Edit beside that server and select Restore device.</p>

                <form id="bv-register-form" hidden>
                    <div class="bv-heading bv-relay-heading">
                        <h4>Choose a server</h4>
                        <button id="bv-refresh-relays" type="button" class="btn btn-default" data-bv-i18n="Refresh servers">Refresh servers</button>
                    </div>
                    <p id="bv-relay-status" class="text-muted" aria-live="polite"></p>
                    <div class="bv-fields">
                        <label>Country <select id="bv-country" class="form-control"><option value="">All countries</option></select></label>
                        <label>City <select id="bv-city" class="form-control"><option value="">All cities</option></select></label>
                        <label>Server <select id="bv-relay" class="form-control" required><option value="">Select a server</option></select></label>
                    </div>
                    <div class="bv-actions">
                        <p id="bv-relay-choice" class="text-muted" aria-live="polite"></p>
                        <button id="bv-test-relay" type="button" class="btn btn-default" disabled>Test</button>
                        <small id="bv-relay-test" class="bv-test-result" role="status"></small>
                    </div>
                    <div class="bv-fields">
                        <label>Tunnel name <input id="bv-register-name" type="text" class="form-control" maxlength="64"
                            placeholder="Defaults to server name"></label>
                        <label>WireGuard port (UDP)
                            <select id="bv-register-port" class="form-control">
                                <option value="51820">51820 (default)</option>
                                <option value="53">53</option>
                            </select>
                        </label>
                    </div>
                    <div class="bv-actions">
                        <button id="bv-register" type="submit" class="btn btn-primary" disabled>Add server</button>
                        <small id="bv-register-status" class="bv-test-result" role="status" aria-live="polite"></small>
                        <p class="text-muted">Each saved Mullvad server has its own tunnel. Assign it in Local Network or Tailscale Network.</p>
                    </div>
                </form>
            </div>
            <div id="bv-provider-panel" class="bv-vpn-provider" hidden>
                <div class="bv-heading">
                    <h3 id="bv-provider-title"></h3>
                    <button id="bv-provider-logout" type="button" class="btn btn-default" hidden>Sign out</button>
                </div>
                <p><a id="bv-provider-guide" target="_blank" rel="noopener noreferrer">Provider setup guide</a></p>
                <p id="bv-provider-status" role="status"></p>
                <div id="bv-myst-walkthrough" hidden>
                    <h4>Mysterium sign-in steps</h4>
                    <ol>
                        <li><a href="https://app.mysteriumvpn.com/login" target="_blank" rel="noopener noreferrer">Sign in to your Mysterium account</a> in a browser that displays its website, such as Chrome. If you use email, request one link and open the newest email link in that same browser on the same device. Confirm your Mysterium account page opens before continuing.</li>
                        <li>Return here and select <strong>Start router approval</strong>. This creates a router request that lasts five minutes.</li>
                        <li>Open <strong>Approve router access</strong> in the browser where your Mysterium account is signed in. If this OPNsense page is open in another browser, right-click the approval link, copy its address, and paste it into the signed-in browser.</li>
                        <li>Mysterium calls this request <strong>Mysterium VPN Linux CLI</strong>. Select <strong>Allow</strong> on its “Allow access?” page to authorize the router.</li>
                        <li>Return here. Blank VPN checks automatically; you can also select <strong>Check approval</strong>. Look for <strong>Login saved on this router</strong>. Choose <strong>Hosting servers</strong> or <strong>Residential IP servers</strong> in Server type, then select <strong>Load servers</strong>.</li>
                    </ol>
                    <p class="text-muted">If the five-minute router request expires while you are signing in to Mysterium, finish the website sign-in first, then start a new router approval. Your saved router login remains until you select Sign out. A Mysterium subscription may be required to create or use a tunnel. The first server uses OPNsense WireGuard. Additional servers use isolated WireGuard sessions in Mihomo; install the Mihomo and tun2socks cores first. Each added server counts toward your Mysterium connection limit.</p>
                </div>
                <div id="bv-urnetwork-walkthrough" hidden>
                    <h4>URnetwork router setup</h4>
                    <p>Save your API key, choose a location and connection, then add it to VPN Servers or Proxies. Hosted connections share your account's limit. URnetwork's free app VPN is separate from hosted WireGuard.</p>
                    <p class="text-muted">The router uses URnetwork's hosted WireGuard, HTTPS, or SOCKS5 connection. These do not include the native app's post-quantum encryption. Keep downloaded configurations and proxy URLs private.</p>
                    <p class="text-muted">Blank VPN &amp; Proxy is an independent project. URnetwork did not make or support this integration.</p>
                    <section class="bv-panel" id="bv-urnetwork-proxy">
                        <h4>Account and connections</h4>
                        <p id="bv-ur-status" role="status">Checking saved URnetwork key…</p>
                        <form id="bv-ur-login"><div class="bv-fields"><label>URnetwork API key <input id="bv-ur-key" class="form-control" type="password" autocomplete="off" spellcheck="false" required></label></div><button type="submit" class="btn btn-primary">Save API key</button></form>
                        <div class="bv-actions"><button id="bv-ur-sign-out" type="button" class="btn btn-default" hidden>Remove saved API key</button><a href="https://ur.io/app/proxies" target="_blank" rel="noopener noreferrer">Manage URnetwork connections</a></div>
                        <div id="bv-ur-account" class="bv-ur-flow" hidden>
                            <label id="bv-ur-name-field">New connection name <input id="bv-ur-name" class="form-control" maxlength="64" value="Best Available" required></label>
                            <div class="bv-ur-search-row"><label>Enter country or city <input id="bv-ur-query" class="form-control" maxlength="64" placeholder="City or country"></label><button id="bv-ur-search" type="button" class="btn btn-default">Find locations</button></div>
                            <label>Location <select id="bv-ur-location" class="form-control"><option value="best">Best Available</option></select></label>
                            <label id="bv-ur-existing-field">Use connection <select id="bv-ur-existing" class="form-control"><option value="new">Create new connection</option></select></label>
                            <label id="bv-ur-mode-field">Connection mode <select id="bv-ur-mode" class="form-control"><option value="auto">Auto</option><option value="quality">Web</option><option value="speed">Streaming</option></select></label>
                            <button id="bv-ur-refresh" type="button" class="btn btn-link bv-ur-refresh">Refresh connections</button>
                            <p id="bv-ur-capability" class="text-muted">Loading account connections…</p>
                            <div class="bv-actions"><button id="bv-ur-create-vpn" type="button" class="btn btn-primary">Add to VPN Servers</button><button id="bv-ur-create-proxy" type="button" class="btn btn-primary">Add to Proxies</button></div>
                            <div id="bv-ur-proxy-choice" hidden>
                                <div class="bv-fields">
                                    <label>Proxy type <select id="bv-ur-protocol" class="form-control"><option value="https">HTTPS</option><option value="socks5">SOCKS5</option></select></label>
                                    <label>Client DNS <select id="bv-ur-dns-mode" class="form-control"><option value="auto">Automatic (provided DNS or Quad9 + Google)</option><option value="quad9">Quad9</option><option value="google">Google</option><option value="alibaba">Alibaba (China)</option><option value="custom">Custom DNS-over-HTTPS</option></select></label>
                                    <label id="bv-ur-dns-custom-field" hidden>Custom DNS-over-HTTPS URL <input id="bv-ur-dns-custom" class="form-control" maxlength="256" placeholder="https://1.1.1.1/dns-query" spellcheck="false" autocomplete="off"></label>
                                </div>
                                <p id="bv-ur-dns-custom-help" class="text-muted" hidden>Enter a DNS-over-HTTPS URL or an IPv4 address whose server supports DNS-over-HTTPS.</p>
                                <button id="bv-ur-import" type="button" class="btn btn-primary">Save proxy</button>
                            </div>
                            <p class="text-muted">Best Available chooses a nearby provider. Hosted connections use Strong Anonymization. WireGuard and proxy connections do not include the native app's post-quantum encryption.</p>
                        </div>
                        <div id="bv-ur-connection-preview" hidden>
                            <p>Save your API key to add a hosted VPN tunnel or proxy.</p>
                        </div>
                    </section>
                    <details class="bv-panel"><summary class="bv-disclosure-link">Host a URnetwork node</summary><p>URnetwork publishes Linux x86-64 and ARM64 provider builds, but no verified FreeBSD provider build for OPNsense. Hosting is available in Blank VPN on supported iStoreOS routers; this OPNsense router cannot host a URnetwork node through Blank VPN.</p></details>
                </div>
                <div id="bv-proton-downloads" hidden>
                    <h4>Router Config key</h4>
                    <ol>
                        <li><a href="https://account.protonvpn.com/" target="_blank" rel="noopener noreferrer">Sign in to Proton VPN</a> in your browser.</li>
                        <li>Open Downloads → WireGuard configuration. Create a router configuration and download its .conf file. The file contains your private WireGuard key; keep it private.</li>
                        <li>Open Upload router config below, choose the file, name the tunnel, and add it to Blank VPN. The tunnel uses the server specified in the file.</li>
                        <li>To change location or renew a revoked configuration, generate a new config for that server and upload it as a replacement for the selected tunnel. You can also remove the tunnel manually.</li>
                    </ol>
                    <p class="text-muted">Free: use one active Proton connection; replace its router config when needed. Paid: keep valid tunnels and add a separate router config for each simultaneous connection. Proton router keys are tied to their downloaded configuration, so a new location requires a new file. Your website sign-in is separate from the saved router config. Blank VPN keeps saved credentials if an account expires or a server is offline, until you replace or remove them. If you use OpenVPN, configure it in OPNsense and attach its gateway below.</p>
                    <p class="text-muted">A Proton file with an IPv4 Address and both <code>0.0.0.0/0</code> and <code>::/0</code> imports as an IPv4-only tunnel. It does not carry IPv6 traffic. Enable the Kill Switch on assigned routes to prevent IPv6 from using another connection.</p>
                </div>
                <div id="bv-proton-manage" hidden>
                    <div class="bv-fields">
                        <label>Saved Proton WireGuard tunnel
                            <select id="bv-proton-profile" class="form-control"></select>
                        </label>
                    </div>
                    <div class="bv-actions">
                        <button id="bv-proton-remove" type="button" class="btn btn-default">Remove selected tunnel</button>
                    </div>
                </div>
                <div id="bv-proton-form" hidden>
                    <div class="bv-actions">
                        <p id="bv-proton-current" class="text-muted"></p>
                        <button id="bv-proton-restore" type="button" class="btn btn-default" hidden>Restore imported gateway</button>
                    </div>
                </div>
                <details id="bv-proton-credentials" hidden>
                    <summary>Upload replacement router config</summary>
                    <form id="bv-proton-replace">
                        <p id="bv-proton-replace-target"></p>
                        <p class="text-muted">Download a new WireGuard configuration for the desired server from Proton. Replacing this tunnel keeps its name and routing assignments while using the new file’s key and server.</p>
                        <label>New WireGuard file
                            <input id="bv-proton-replace-file" type="file" accept=".conf,.txt" class="form-control">
                        </label>
                        <p id="bv-proton-replace-file-status" class="text-muted" role="status"></p>
                        <label>New WireGuard configuration
                            <textarea id="bv-proton-replace-config" maxlength="16384" rows="5" spellcheck="false" autocomplete="off" class="form-control bv-config-text"></textarea>
                        </label>
                        <label class="bv-check"><input id="bv-proton-replace-ipv4" type="checkbox"> Use IPv4 only for this tunnel</label>
                        <button id="bv-proton-replace-save" type="submit" class="btn btn-primary">Upload replacement config</button>
                        <p id="bv-proton-replace-error" class="text-danger" role="alert"></p>
                    </form>
                </details>
                <div id="bv-myst-login" class="bv-actions" hidden>
                    <button id="bv-myst-begin" type="button" class="btn btn-primary">Start router approval</button>
                    <a id="bv-myst-approve" class="btn btn-default" target="_blank" rel="noopener noreferrer" hidden>Approve router access</a>
                    <button id="bv-myst-poll" type="button" class="btn btn-default" data-bv-i18n="Check approval" hidden>Check approval</button>
                </div>
                <form id="bv-ivpn-login" hidden>
                    <div class="bv-fields">
                        <label>IVPN account ID
                            <input id="bv-ivpn-account" type="password" maxlength="64" autocomplete="off" class="form-control" required>
                        </label>
                        <label id="bv-ivpn-confirmation-field" hidden><span data-bv-i18n="Authenticator code">Authenticator code</span>
                            <input id="bv-ivpn-confirmation" type="text" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" class="form-control">
                        </label>
                    </div>
                    <button id="bv-ivpn-sign-in" type="button" class="btn btn-primary" data-bv-i18n="Sign in and save">Sign in and save</button>
                    <p class="text-muted">IVPN account sign-in adds one WireGuard tunnel. IVPN rotates app WireGuard keys; Blank VPN does not yet renew this account key automatically. For a long-running router connection, use IVPN's OpenVPN profile in the OpenVPN client section below. Download the profile from IVPN, select IVPN as the VPN service, enter your case-sensitive IVPN Account ID as the VPN username, and enter any nonempty VPN password.</p>
                </form>
                <form id="bv-provider-login" hidden>
                    <div class="bv-fields">
                        <label id="bv-provider-user-field">PIA username
                            <input id="bv-provider-user" type="text" maxlength="32" autocomplete="off" class="form-control">
                        </label>
                        <label><span id="bv-provider-secret-label">Access token</span>
                            <input id="bv-provider-secret" type="password" maxlength="512" autocomplete="off" class="form-control" required>
                        </label>
                    </div>
                    <button id="bv-provider-sign-in" type="button" class="btn btn-primary" data-bv-i18n="Sign in and save">Sign in and save</button>
                </form>
                <form id="bv-provider-server-form" hidden>
                    <div class="bv-fields">
                        <label id="bv-myst-type-field" hidden>Server type
                            <select id="bv-myst-type" class="form-control">
                                <option value="hosting">Hosting servers</option>
                                <option value="residential">Residential IP servers</option>
                            </select>
                        </label>
                        <label id="bv-provider-country-field">Country code
                            <input id="bv-provider-country" type="text" maxlength="2" pattern="[A-Za-z]{2}" placeholder="Optional, e.g. JP" class="form-control">
                        </label>
                        <label>Server
                            <select id="bv-provider-server" class="form-control" required></select>
                        </label>
                        <label>Tunnel name
                            <input id="bv-provider-name" type="text" maxlength="64" placeholder="Defaults to server name" class="form-control">
                        </label>
                    </div>
                    <label id="bv-myst-dns-field" hidden>IPv4 DNS override
                        <input id="bv-myst-dns" type="text" maxlength="64" class="form-control">
                    </label>
                    <div class="bv-actions">
                        <button id="bv-provider-reload" type="button" class="btn btn-default">Load servers</button>
                        <button id="bv-provider-save" type="submit" class="btn btn-primary" disabled>Add server</button>
                    </div>
                    <p id="bv-provider-server-status" class="text-muted" role="status"></p>
                </form>
                <div id="bv-openvpn-setup" hidden>
                    <h4>OpenVPN client</h4>
                    <p class="text-muted">Upload a provider profile to add a selectable VPN server. Use the manual form below if you do not have a .ovpn file.</p>
                    <p class="text-muted">IVPN: download a current .ovpn profile from IVPN's OpenVPN configuration generator. Select IVPN below. Use your case-sensitive IVPN Account ID as the VPN username and any nonempty password. IVPN's regular OpenVPN DNS (10.0.254.1) is used if the profile has no DNS and you leave the DNS field empty.</p>
                    <form id="bv-openvpn-upload">
                        <h5>Upload a profile</h5>
                        <div class="bv-fields bv-openvpn-fields">
                            <label>VPN service<select id="bv-ovpn-upload-provider" class="form-control"></select></label>
                            <label>Tunnel name<input id="bv-ovpn-upload-name" type="text" maxlength="64" class="form-control" required></label>
                            <label class="bv-openvpn-wide">OpenVPN profile (.ovpn)<input id="bv-ovpn-upload-file" type="file" accept=".ovpn,.conf,.txt" class="form-control" required></label>
                            <label>VPN username<input id="bv-ovpn-upload-username" type="text" maxlength="256" autocomplete="username" class="form-control"></label>
                            <label>VPN password<input id="bv-ovpn-upload-password" type="password" maxlength="1024" autocomplete="new-password" class="form-control"></label>
                            <label>Tunnel IPv4 DNS<input id="bv-ovpn-upload-dns" type="text" maxlength="64" placeholder="Provider DNS, if absent from file" class="form-control"></label>
                            <label>Server port override<input id="bv-ovpn-upload-port" type="number" min="1" max="65535" class="form-control" placeholder="Use profile port"></label>
                        </div>
                        <p id="bv-ovpn-upload-status" class="text-muted" role="status"></p>
                        <button type="submit" class="btn btn-primary">Upload OpenVPN profile</button>
                    </form>
                    <details id="bv-openvpn-manual">
                        <summary class="bv-disclosure-link">Configure OpenVPN manually</summary>
                        <form id="bv-openvpn-manual-form">
                            <h5>Connection</h5>
                            <div class="bv-fields bv-openvpn-fields">
                                <label>VPN service<select id="bv-ovpn-provider" class="form-control"></select></label>
                                <label>Tunnel name<input id="bv-ovpn-name" type="text" maxlength="64" class="form-control" required></label>
                                <label>Server hostname or IPv4<input id="bv-ovpn-host" type="text" maxlength="253" class="form-control" required></label>
                                <label>Server port<input id="bv-ovpn-port" type="number" min="1" max="65535" value="1194" class="form-control" required></label>
                                <label>Transport<select id="bv-ovpn-proto" class="form-control"><option value="udp4">UDP IPv4</option><option value="tcp4">TCP IPv4</option></select></label>
                                <label>Tunnel IPv4 DNS<input id="bv-ovpn-dns" type="text" maxlength="64" class="form-control" required></label>
                            </div>
                            <h5>Authentication</h5>
                            <div class="bv-fields bv-openvpn-fields">
                                <label>VPN username<input id="bv-ovpn-username" type="text" maxlength="256" autocomplete="username" class="form-control"></label>
                                <label>VPN password<input id="bv-ovpn-password" type="password" maxlength="1024" autocomplete="new-password" class="form-control"></label>
                            </div>
                            <h5>Advanced connection options</h5>
                            <div class="bv-fields bv-openvpn-fields">
                                <label>TLS key mode<select id="bv-ovpn-tls-mode" class="form-control"><option value="">None</option><option value="crypt">tls-crypt</option><option value="auth">tls-auth (client direction 1)</option><option value="crypt-v2">tls-crypt-v2</option></select></label>
                                <label>Server certificate name (optional)<input id="bv-ovpn-verify" type="text" maxlength="255" class="form-control"></label>
                                <label>Authentication digest (optional)<input id="bv-ovpn-auth" type="text" maxlength="64" placeholder="SHA256" class="form-control"></label>
                                <label>Fallback cipher (optional)<input id="bv-ovpn-cipher" type="text" maxlength="64" placeholder="AES-256-GCM" class="form-control"></label>
                                <label>Negotiated ciphers (optional)<input id="bv-ovpn-data-ciphers" type="text" maxlength="128" placeholder="AES-256-GCM:AES-128-GCM" class="form-control"></label>
                                <label>TUN MTU (optional)<input id="bv-ovpn-mtu" type="number" min="60" max="65535" class="form-control"></label>
                                <label>Renegotiate seconds (optional)<input id="bv-ovpn-reneg" type="number" min="0" max="86400" class="form-control"></label>
                                <label>Keepalive interval (seconds)<input id="bv-ovpn-keepalive-interval" type="number" min="1" max="3600" value="10" class="form-control" required></label>
                                <label>Keepalive timeout (seconds)<input id="bv-ovpn-keepalive-timeout" type="number" min="2" max="7200" value="60" class="form-control" required></label>
                            </div>
                            <h5>Certificates and keys</h5>
                            <div class="bv-openvpn-keys">
                                <label>CA certificate (PEM)<textarea id="bv-ovpn-ca" maxlength="32768" rows="5" spellcheck="false" class="form-control bv-config-text" required></textarea></label>
                                <label>Client certificate (PEM, if required)<textarea id="bv-ovpn-cert" maxlength="32768" rows="4" spellcheck="false" class="form-control bv-config-text"></textarea></label>
                                <label>Client private key (PEM, if required)<textarea id="bv-ovpn-key" maxlength="32768" rows="4" spellcheck="false" class="form-control bv-config-text"></textarea></label>
                                <label>TLS key (if required)<textarea id="bv-ovpn-tls-key" maxlength="32768" rows="4" spellcheck="false" class="form-control bv-config-text"></textarea></label>
                            </div>
                            <p class="text-muted">Use the VPN service's OpenVPN credentials, not its website password unless the service says they are the same. Server certificate verification is always enabled. Routing stays under Blank VPN control.</p>
                            <button type="submit" class="btn btn-primary">Save OpenVPN client</button>
                        </form>
                    </details>
                </div>
                <details id="bv-provider-manual">
                    <summary id="bv-provider-manual-label" class="bv-disclosure-link">Add from a VPN configuration</summary>
                    <form id="bv-provider-import">
                        <p id="bv-proton-add-help" class="text-muted" hidden>Give the new tunnel its own name and upload a freshly generated Proton configuration for its server. Assign each tunnel in Local Network or Tailscale Network.</p>
                        <div class="bv-fields">
                            <label>Tunnel name
                                <input id="bv-import-name" type="text" maxlength="64" class="form-control" required>
                            </label>
                            <label>WireGuard file
                                <input id="bv-import-file" type="file" accept=".conf,.txt" class="form-control">
                            </label>
                            <label>IPv4 DNS override
                                <input id="bv-import-dns" type="text" maxlength="128" class="form-control">
                            </label>
                        </div>
                        <p id="bv-import-file-status" class="text-muted" role="status"></p>
                        <label>WireGuard configuration
                            <textarea id="bv-import-config" maxlength="16384" rows="5" spellcheck="false" class="form-control bv-config-text"></textarea>
                        </label>
                        <p class="text-muted">Paste the entire .conf, including its PrivateKey and PublicKey lines, or choose the downloaded file above. Keep the keys private.</p>
                        <div id="bv-proton-import-options" hidden>
                            <label class="bv-check"><input id="bv-proton-import-ipv4" type="checkbox"> Use IPv4 only for this tunnel</label>
                        </div>
                        <button id="bv-import-save" type="submit" class="btn btn-primary">Import WireGuard</button>
                    </form>
                    <form id="bv-provider-native">
                        <h4>Attach existing OPNsense VPN gateway</h4>
                        <p class="text-muted">For OpenVPN or an existing WireGuard tunnel, configure it in OPNsense, assign it an IPv4 gateway, then attach it here. Change its server using the provider's configuration and OPNsense.</p>
                        <div class="bv-fields">
                            <label>Tunnel name
                                <input id="bv-native-name" type="text" maxlength="64" class="form-control" required>
                            </label>
                            <label>OPNsense VPN gateway
                                <select id="bv-native-gateway" class="form-control" required></select>
                            </label>
                            <label>Tunnel IPv4 DNS
                                <input id="bv-native-dns" type="text" maxlength="64" class="form-control" required>
                            </label>
                        </div>
                        <button type="submit" class="btn btn-primary">Add tunnel</button>
                    </form>
                </details>
            </div>
        </section>
        <section class="bv-panel" aria-labelledby="bv-saved-vpn-title">
            <h2 id="bv-saved-vpn-title">Saved VPN servers</h2>
            <p class="text-muted">Use Local Network or Tailscale Network to assign a saved server to devices or a whole network.</p>
            <p class="text-muted">Saved VPN tests measure HTTPS through the tunnel. Mullvad’s pre-add server test measures ICMP to its public relay, so the values are not directly comparable.</p>
            <div class="bv-actions bv-bulk-actions" data-manage-only>
                <button id="bv-vpn-ping-all" type="button" class="btn btn-default">Test All</button>
                <button id="bv-vpn-ping-sort" type="button" class="btn btn-default">Test &amp; Sort</button>
                <span id="bv-vpn-ping-status" class="text-muted" role="status"></span>
                <button id="bv-vpn-remove-selected" type="button" class="btn btn-default" disabled>Remove selected</button>
                <span id="bv-vpn-selected-count" class="text-muted" role="status">0 selected</span>
            </div>
            <div class="bv-scroll bv-server-scroll">
                <table class="table bv-table bv-server-table" role="table">
                    <colgroup>
                        <col class="bv-server-selection-column">
                        <col>
                        <col>
                        <col class="bv-server-status-column">
                        <col class="bv-server-port-column">
                        <col class="bv-server-ping-column">
                        <col class="bv-server-actions-column">
                    </colgroup>
                    <thead role="rowgroup">
                        <tr role="row">
                            <th scope="col" role="columnheader" class="bv-server-selection-cell"><label class="bv-select-all"><input id="bv-vpn-select-all" type="checkbox" aria-label="Select all removable VPN servers" title="Select all removable VPN servers"><span>Select all</span></label></th>
                            <th scope="col" role="columnheader">Profile</th>
                            <th scope="col" role="columnheader">VPN service and server</th>
                            <th scope="col" role="columnheader">Status</th>
                            <th scope="col" role="columnheader">Port</th>
                            <th scope="col" role="columnheader">Test result</th>
                            <th scope="col" role="columnheader" class="bv-server-actions-cell">Actions</th>
                        </tr>
                    </thead>
                    <tbody id="bv-profile-list" role="rowgroup"></tbody>
                </table>
            </div>
        </section>
    </section>

    <section class="bv-panel" id="bv-proxies" data-bv-panel="proxies" data-manage-only hidden>
        <h2>Proxies <button type="button" class="bv-route-link" data-bv-choose-routing>(Choose routing)</button></h2>
        <p id="bv-proxy-http" class="bv-callout" hidden>Open the WebGUI over HTTPS before submitting proxy credentials or subscription links.</p>
        <p id="bv-proxy-cores" class="text-muted"></p>
        <details id="bv-core-manager" class="bv-panel" hidden>
            <summary class="bv-disclosure-link">Core updates and storage</summary>
            <div class="bv-heading">
                <p id="bv-core-storage" class="text-muted" aria-live="polite">Core status loads when this section opens.</p>
                <p id="bv-core-update-status" role="status" aria-live="polite">Check installed cores for updates.</p>
                <div class="bv-actions">
                    <button id="bv-core-reload" type="button" class="btn btn-default">Reload status</button>
                    <button id="bv-core-check" type="button" class="btn btn-default">Check for update</button>
                </div>
            </div>
            <div class="bv-scroll">
                <table class="table bv-table">
                    <thead><tr><th scope="col">Core</th><th scope="col">Current version</th><th id="bv-core-available-heading" scope="col">Available version</th><th scope="col">Saved servers using core</th><th scope="col">Actions</th></tr></thead>
                    <tbody id="bv-core-list"><tr><td colspan="5" class="bv-empty text-muted">Core versions load when this section opens.</td></tr></tbody>
                </table>
            </div>
            <form id="bv-core-upload">
                <div class="bv-fields">
                    <label>Core <select id="bv-core-upload-id" class="form-control" required></select></label>
                    <label>Approved archive <input id="bv-core-archive" class="form-control" type="file" accept=".gz,.zip,application/gzip,application/zip" required></label>
                </div>
                <button type="submit" class="btn btn-default">Verify and install archive</button>
            </form>
            <p class="text-muted">Blank release builds can update one core at a time. In OPNsense package builds, install or update each core through System → Firmware. Changing a core briefly interrupts tunnels that use it.</p>
        </details>
        <div class="bv-grid">
            <form id="bv-proxy-import">
                <label>Server name <span class="text-muted">(optional for a single proxy)</span>
                    <input id="bv-proxy-import-name" class="form-control" type="text" maxlength="64">
                </label>
                <label>Proxy links or configuration
                    <textarea id="bv-proxy-body" class="form-control bv-config-text" rows="4"
                        placeholder="Proxy links, Clash YAML, Xray JSON or sing-box JSON" autocomplete="off" spellcheck="false" required></textarea>
                </label>
                <button type="submit" class="btn btn-primary">Import servers</button>
            </form>
            <form id="bv-subscription-form">
                <label>Subscription name
                    <input id="bv-subscription-name" class="form-control" type="text" maxlength="96" required>
                </label>
                <label>HTTPS subscription URL
                    <input id="bv-subscription-url" class="form-control" type="password" maxlength="8192" autocomplete="off" required>
                </label>
                <label class="bv-check"><input type="checkbox" id="bv-subscription-auto" checked> Refresh automatically every six hours</label>
                <p class="text-muted">Saved subscriptions also refresh once after the router starts. Existing assigned servers remain available while a refresh is pending.</p>
                <button type="submit" class="btn btn-primary">Add subscription</button>
            </form>
            <form id="bv-subscription-tunnel-form">
                <label>Subscribe through tunnel
                    <select id="bv-subscription-tunnel" class="form-control"></select>
                </label>
                <label class="bv-check"><input type="checkbox" id="bv-subscription-tunnel-enabled"> Enable</label>
                <p class="text-muted">Applies only to subscription downloads, including automatic refresh. If the selected tunnel is unavailable, the refresh fails and saved servers stay available. Device routing is unchanged.</p>
                <button type="submit" class="btn btn-primary">Save</button>
            </form>
        </div>
        <details class="bv-panel">
            <summary class="bv-disclosure-link">Add a proxy manually</summary>
            <form id="bv-proxy-manual">
                <div class="bv-fields">
                    <label>Server name <input id="bv-manual-name" class="form-control" maxlength="64" required></label>
                    <label>Protocol
                        <select id="bv-manual-protocol" class="form-control">
                            <option value="socks5">SOCKS5</option><option value="http">HTTP</option><option value="https">HTTPS</option>
                            <option value="ss">Shadowsocks</option><option value="vmess">VMess</option><option value="vless">VLESS / REALITY</option>
                            <option value="trojan">Trojan</option><option value="hysteria">Hysteria</option><option value="hysteria2">Hysteria2</option>
                            <option value="tuic">TUIC</option><option value="anytls">AnyTLS</option><option value="snell">Snell</option>
                        </select>
                    </label>
                    <label>Hostname or IP <input id="bv-manual-host" class="form-control" maxlength="255" spellcheck="false" required></label>
                    <label>Port <input id="bv-manual-port" class="form-control" type="number" min="1" max="65535" required></label>
                    <label id="bv-manual-user-field"><span id="bv-manual-user-label">Username</span>
                        <input id="bv-manual-username" class="form-control" maxlength="255" autocomplete="off" spellcheck="false">
                    </label>
                    <label id="bv-manual-secret-field">Password or key
                        <input id="bv-manual-secret" class="form-control" type="password" maxlength="2048" autocomplete="off">
                    </label>
                    <label id="bv-manual-cipher-field" hidden>Cipher
                        <input id="bv-manual-cipher" class="form-control" maxlength="80" placeholder="aes-256-gcm">
                    </label>
                    <label id="bv-manual-params-field" hidden>Advanced link parameters
                        <input id="bv-manual-parameters" class="form-control" maxlength="4096" autocomplete="off" spellcheck="false" placeholder="sni=example.com">
                    </label>
                </div>
                <p id="bv-manual-note" class="text-muted" hidden></p>
                <button type="submit" class="btn btn-primary">Save server</button>
            </form>
        </details>
        <div class="bv-scroll">
            <table class="table bv-table">
                <thead><tr><th scope="col">Subscription</th><th scope="col">Servers</th><th scope="col">Data and expiry</th><th scope="col">Last refresh</th><th scope="col">Actions</th></tr></thead>
                <tbody id="bv-subscription-list"></tbody>
            </table>
        </div>
        <p id="bv-proxy-count" class="text-muted" role="status"></p>
        <p class="text-muted">Proxy tests measure HTTPS through the router’s local SOCKS listener. They do not verify client TUN forwarding; cold starts and network conditions can change the timing.</p>
        <div class="bv-actions bv-bulk-actions">
            <button id="bv-proxy-ping-all" type="button" class="btn btn-default">Test All</button>
            <button id="bv-proxy-ping-sort" type="button" class="btn btn-default">Test &amp; Sort</button>
            <span id="bv-proxy-ping-status" class="text-muted" role="status"></span>
            <button id="bv-proxy-remove-selected" type="button" class="btn btn-default" disabled>Remove selected</button>
            <span id="bv-proxy-selected-count" class="text-muted" role="status">0 selected</span>
        </div>
        <div class="bv-scroll bv-server-scroll">
            <table class="table bv-table bv-server-table bv-proxy-server-table" role="table">
                <colgroup>
                    <col class="bv-server-selection-column">
                    <col>
                    <col>
                    <col class="bv-server-protocol-column">
                    <col class="bv-server-core-column">
                    <col class="bv-server-dns-column">
                    <col class="bv-server-ping-column">
                    <col class="bv-server-actions-column bv-proxy-actions-column">
                </colgroup>
                <thead role="rowgroup">
                    <tr role="row">
                        <th scope="col" role="columnheader" class="bv-server-selection-cell"><label class="bv-select-all"><input id="bv-proxy-select-all" type="checkbox" aria-label="Select all removable proxy servers on every page" title="Select all removable proxy servers on every page"><span>Select all</span></label></th>
                        <th scope="col" role="columnheader">Name / Group</th>
                        <th scope="col" role="columnheader">Server</th>
                        <th scope="col" role="columnheader">Protocol</th>
                        <th scope="col" role="columnheader">Core</th>
                        <th scope="col" role="columnheader">Client DNS</th>
                        <th scope="col" role="columnheader">Test result</th>
                        <th scope="col" role="columnheader" class="bv-server-actions-cell">Action</th>
                    </tr>
                </thead>
                <tbody id="bv-proxy-list" role="rowgroup"></tbody>
            </table>
        </div>
        <dialog id="bv-proxy-dns-dialog" class="bv-dns-dialog" aria-labelledby="bv-proxy-dns-title">
            <form id="bv-proxy-dns-form">
                <div class="bv-dns-dialog-head"><div><h3 id="bv-proxy-dns-title">Client DNS</h3><p id="bv-proxy-dns-name" class="text-muted"></p></div><button id="bv-proxy-dns-close" type="button" class="bv-dns-close" aria-label="Close DNS settings">×</button></div>
                <label>Resolver <select id="bv-proxy-dns-mode" class="form-control"><option value="auto">Automatic (provided DNS or Quad9 + Google)</option><option value="quad9">Quad9</option><option value="google">Google</option><option value="alibaba">Alibaba (China)</option><option value="custom">Custom DNS-over-HTTPS</option></select></label>
                <p id="bv-proxy-dns-source" class="text-muted">Automatic uses DNS supplied by the proxy or subscription when available. Otherwise it uses Quad9 and Google. Client lookups stay on the selected proxy path.</p>
                <label id="bv-proxy-dns-custom-field" hidden>Custom DNS-over-HTTPS URL <input id="bv-proxy-dns-custom" class="form-control" maxlength="256" placeholder="https://1.1.1.1/dns-query" spellcheck="false" autocomplete="off"></label>
                <p id="bv-proxy-dns-custom-help" class="text-muted" hidden>Use a DNS-over-HTTPS URL, or an IPv4 address with DNS-over-HTTPS support.</p>
                <div class="bv-dns-actions"><button type="submit" class="btn btn-primary">Save DNS</button><button id="bv-proxy-dns-cancel" type="button" class="btn btn-default">Cancel</button></div>
            </form>
        </dialog>
        <div class="bv-actions" id="bv-proxy-pages" hidden>
            <button id="bv-proxy-prev" type="button" class="btn btn-default">Previous</button>
            <button id="bv-proxy-next" type="button" class="btn btn-default">Next</button>
        </div>
        <p class="text-muted">Imported servers are ready to assign. A proxy tunnel starts when a routing rule uses it.</p>
    </section>

    <div id="bv-tor-page" data-bv-panel="tor" hidden>
        <section class="bv-panel" aria-labelledby="bv-tor-title">
            <h2 id="bv-tor-title">TOR Login</h2>
            <p id="bv-tor-status" role="status" aria-live="polite"></p>
            <label class="bv-check" data-manage-only><input id="bv-tor-client" type="checkbox"> Enable TOR</label>
            <p class="text-muted">One switch controls Tor routes and SOCKS5 access on this router's LAN and Tailscale network. Disabling it closes both SOCKS5 paths.</p>
            <label data-manage-only>Exit country preference
                <select id="bv-tor-exit-country" class="form-control">
                    <option value="">Automatic (recommended)</option>
                    <option value="at">Austria</option><option value="be">Belgium</option>
                    <option value="ca">Canada</option><option value="ch">Switzerland</option>
                    <option value="de">Germany</option><option value="dk">Denmark</option>
                    <option value="fi">Finland</option><option value="fr">France</option>
                    <option value="gb">United Kingdom</option><option value="ie">Ireland</option>
                    <option value="is">Iceland</option><option value="it">Italy</option>
                    <option value="jp">Japan</option><option value="nl">Netherlands</option>
                    <option value="no">Norway</option><option value="se">Sweden</option>
                    <option value="sg">Singapore</option><option value="us">United States</option>
                </select>
            </label>
            <div class="bv-actions" data-manage-only>
                <button id="bv-tor-save" type="button" class="btn btn-primary">Save</button>
                <button id="bv-tor-check" type="button" class="btn btn-default">Check Connection</button>
                <button id="bv-tor-refresh" type="button" class="btn btn-default">Refresh status</button>
            </div>
            <p id="bv-tor-check-status" role="status" aria-live="polite"></p>
            <p class="text-muted">Automatic lets Tor choose each circuit. Tor replaces failed circuits; Check Connection retries once through a separate circuit when needed. A country narrows exit selection for new connections and may reduce reliability and anonymity. This choice applies to all Blank VPN Tor routes. Check Connection confirms the current router exit IP when the Tor Project responds. Tor routes TCP only; UDP is blocked.</p>
            <p class="text-muted">Tor's IP check confirms an ordinary website exits through Tor. To test an onion site, select one of the SOCKS5 profiles below in a browser that supports onion addresses.</p>
        </section>
        <section class="bv-panel" aria-labelledby="bv-tor-browser-title">
            <h2 id="bv-tor-browser-title">Tor SOCKS5 access</h2>
            <p>Enter the host and port for your current network in a SOCKS5-capable app. Send hostname lookups through the proxy for onion sites. No username or password is required. In Blank Browser, select this SOCKS5 profile and leave <strong>Allow direct fallback if proxy fails</strong> off.</p>
            <div class="bv-grid bv-tor-widgets">
                <section class="bv-panel bv-tor-widget" aria-labelledby="bv-tor-lan-title">
                    <h3 id="bv-tor-lan-title">Local Wi-Fi</h3>
                    <p id="bv-tor-lan-status" role="status" aria-live="polite"></p>
                    <div class="bv-fields bv-tor-endpoint-fields">
                        <label>SOCKS5 host <input id="bv-tor-lan-host" class="form-control" readonly aria-label="Local Wi-Fi SOCKS5 host"></label>
                        <label>Port <input id="bv-tor-lan-port" class="form-control" readonly aria-label="Local Wi-Fi SOCKS5 port"></label>
                    </div>
                    <p>Credentials: None. Use on this router's LAN Wi-Fi. Turn Tailscale off when testing this path.</p>
                    <p id="bv-tor-lan-network" class="text-muted"></p>
                </section>
                <section class="bv-panel bv-tor-widget" aria-labelledby="bv-tor-tailnet-title">
                    <h3 id="bv-tor-tailnet-title">Tailscale</h3>
                    <p id="bv-tor-tailnet-status" role="status" aria-live="polite"></p>
                    <div class="bv-fields bv-tor-endpoint-fields">
                        <label>SOCKS5 host <input id="bv-tor-tailnet-host" class="form-control" readonly aria-label="Tailscale SOCKS5 host"></label>
                        <label>Port <input id="bv-tor-tailnet-port" class="form-control" readonly aria-label="Tailscale SOCKS5 port"></label>
                    </div>
                    <p>Credentials: None. Use from an authorized Tailscale device, including over cellular. Access stays within your tailnet.</p>
                    <p id="bv-tor-tailnet-guide" class="text-muted"></p>
                </section>
            </div>
            <p class="text-muted"><strong>Apps running on this OPNsense router only:</strong> use SOCKS5 <code id="bv-tor-internal-endpoint">127.0.0.1:9050</code>. Phones and computers must use the Local Wi-Fi or Tailscale address shown above. To check onion access, open <a href="https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/" target="_blank" rel="noopener noreferrer">DuckDuckGo's HTTPS onion</a> with the SOCKS5 profile selected.</p>
        </section>
        <section class="bv-panel" aria-labelledby="bv-tor-host-title">
            <h2 id="bv-tor-host-title">Host Exit Node</h2>
            <p class="text-muted">The Tor Project advises against running an exit relay at home. Exit traffic and abuse reports use your public IP. Use a public address and forward the relay port from any upstream modem. This page limits exit traffic to TCP ports 80 and 443 and shows Tor's relay-port reachability result. <a href="https://community.torproject.org/relay/setup/exit/" target="_blank" rel="noopener noreferrer">Tor exit guide</a></p>
            <p id="bv-tor-host-activity" role="status" aria-live="polite"></p>
            <p class="text-muted">Tor does not report a reliable number of people using an exit relay. One person can open many connections, so this page does not show a misleading user count.</p>
            <label class="bv-check" data-manage-only><input id="bv-tor-host" type="checkbox"> Host Exit Node</label>
            <div id="bv-tor-host-fields" class="bv-fields" data-manage-only hidden>
                <label>Relay nickname <input id="bv-tor-nickname" class="form-control" maxlength="19" autocomplete="off"></label>
                <label>Contact email <input id="bv-tor-contact" class="form-control" type="email" maxlength="255" autocomplete="email"></label>
                <label>Public IPv4 address <input id="bv-tor-address" class="form-control" inputmode="decimal" autocomplete="off"></label>
                <label>Relay port <input id="bv-tor-port" class="form-control" type="number" min="1" max="65535" value="9001"></label>
                <label>Bandwidth limit (KB/s) <input id="bv-tor-bandwidth" class="form-control" type="number" min="1250" max="1000000" value="2048"></label>
                <label class="bv-check"><input id="bv-tor-acknowledged" type="checkbox"> I understand that exit traffic and abuse reports will be associated with my public IP.</label>
            </div>
            <div class="bv-actions" data-manage-only><button id="bv-tor-host-save" type="button" class="btn btn-primary">Save hosting</button></div>
            <p id="bv-tor-host-status" role="status" aria-live="polite"></p>
        </section>
        <section class="bv-panel" aria-labelledby="bv-tor-update-title">
            <h2 id="bv-tor-update-title">Tor updates</h2>
            <p id="bv-tor-update-versions" class="text-muted" aria-live="polite">Reading installed Tor components…</p>
            <p id="bv-tor-update-status" role="status" aria-live="polite"></p>
            <div class="bv-actions" data-manage-only>
                <button id="bv-tor-update-check" type="button" class="btn btn-default">Check for updates</button>
                <button id="bv-tor-update-apply" type="button" class="btn btn-primary" disabled>Install Tor update</button>
            </div>
            <p class="text-muted">Checks the configured OPNsense repository for the <code>os-tor</code> plugin and <code>tor</code> daemon. Installation is offered only when those are the only packages in the update plan. Updating briefly interrupts Tor routes and SOCKS access; other VPN and proxy packages are left alone.</p>
        </section>
    </div>

    <section id="bv-groups-page" class="bv-panel" data-bv-panel="groups" aria-labelledby="bv-groups-title" data-manage-only hidden>
        <h2 id="bv-groups-title">Group Lists</h2>
        <p class="text-muted">Save servers in failover order. A working server stays selected. If it fails, the group tries the next server, wrapping from the last back to the first. When all fail, checks revisit them in order. With Kill Switch enabled, public traffic stays blocked during the switch and while no server works; it resumes through a recovered server without using the ISP connection.</p>
        <p id="bv-group-catalog-status" class="text-muted" role="status" aria-live="polite"></p>
        <form id="bv-group-form">
            <div class="bv-group-columns">
                <section aria-labelledby="bv-group-vpn-title"><h3 id="bv-group-vpn-title">VPN Servers</h3><div id="bv-group-vpn-list"></div></section>
                <section aria-labelledby="bv-group-proxy-title"><h3 id="bv-group-proxy-title">Proxy Servers</h3><div id="bv-group-proxy-list"></div></section>
                <section aria-labelledby="bv-group-editor-title"><h3 id="bv-group-editor-title">Group</h3>
                    <label>Group name <input id="bv-group-name" class="form-control" maxlength="80" required></label>
                    <button id="bv-group-add" type="button" class="btn btn-default">Add selected servers</button>
                    <ol id="bv-group-members"></ol>
                    <div class="bv-actions"><button type="submit" id="bv-group-save" class="btn btn-primary">Save Group</button>
                        <button type="button" id="bv-group-cancel" class="btn btn-default">Cancel</button></div>
                    <p id="bv-group-save-status" class="text-muted" role="status" aria-live="polite"></p>
                </section>
            </div>
        </form>
        <section aria-labelledby="bv-saved-groups-title"><h3 id="bv-saved-groups-title">Saved server lists</h3><div id="bv-saved-groups"></div></section>
    </section>

    <div id="bv-tailscale-page" data-bv-panel="tailscale" hidden>
        <section class="bv-panel" aria-labelledby="bv-tailscale-title">
            <h2 id="bv-tailscale-title">Tailscale Network</h2>
            <p id="bv-tailscale-status" class="text-muted" role="status"></p>
            <p id="bv-tailnet-address-row" hidden>Dashboard: <a id="bv-tailnet-address-link"></a></p>
            <p id="bv-tailnet-magic-row" hidden>MagicDNS: <a id="bv-tailnet-magic-link"></a></p>
            <div class="bv-actions" data-manage-only><button id="bv-tailnet-allow-hostname" type="button" class="btn btn-default" hidden>Allow MagicDNS name in WebGUI</button></div>
            <div class="bv-actions">
                <a id="bv-native-tailscale" class="btn btn-default" href="/ui/tailscale/settings" hidden>Open OPNsense Tailscale settings</a>
            </div>
            <details class="bv-advanced">
                <summary class="bv-disclosure-link">Tailscale setup guide — click to view</summary>
                <p><a href="https://tailscale.com/docs/install/opnsense" target="_blank" rel="noopener noreferrer">Official Tailscale setup guide</a></p>
                <ol>
                    <li>In OPNsense Tailscale settings, enable <strong>Advertise Exit Node</strong> and advanced <strong>Disable SNAT</strong>. Turn off <strong>Accept DNS</strong>, then Apply. Applying restarts Tailscale.</li>
                    <li>Approve the exit node in Tailscale admin. Add this router's Tailscale IP as a global nameserver and enable <strong>Use with exit node</strong> and <strong>Override DNS servers</strong>. This sends DNS from every tailnet device to the router.</li>
                    <li>On the client, select this router as its exit node and keep <strong>Use Tailscale DNS settings</strong> on. In Blank VPN <strong>Tailscale Network</strong>, assign a server.</li>
                    <li>From the client, check both its public IP and DNS resolver. Both should use the chosen VPN or proxy path.</li>
                </ol>
                <p>If Blank VPN reports that Tailscale still source-NATs peers, run <code>tailscale set --snat-subnet-routes=false</code> in the router shell, then check again after service restarts. To reach home subnets while away, advertise and approve those routes separately.</p>
            </details>
        </section>
    </div>
    <div id="bv-network-page" data-bv-panel="network" hidden>
        <select id="bv-routing-scope" hidden aria-hidden="true" tabindex="-1">
            <option value="local">Local</option>
            <option value="tailscale">Tailscale</option>
        </select>
        <section class="bv-panel" id="bv-local-routing" aria-labelledby="bv-local-routing-title" data-manage-only>
            <div class="bv-heading">
                <h2 id="bv-local-routing-title">Local routing</h2>
            </div>
            <p id="bv-current-routing" class="bv-callout" aria-live="polite"></p>
            <form id="bv-settings-form">
                <label class="bv-coverage-choice">Who should use these routing rules?
                    <select id="bv-coverage" class="form-control">
                        <option value="device">Only Devices I choose</option>
                        <option value="network">Whole-Network coverage</option>
                    </select>
                </label>
                <fieldset class="bv-interface-group">
                    <legend>Interface</legend>
                    <div id="bv-managed" class="bv-interface-list"></div>
                </fieldset>
                <label class="bv-check" id="bv-network-kill-field" hidden>
                    <input type="checkbox" id="bv-network-kill" aria-describedby="bv-coverage-note" checked> Kill Switch
                </label>
                <div id="bv-network-fields" class="bv-fields" hidden>
                    <label>How should their internet traffic be routed?
                        <select id="bv-network-mode" class="form-control">
                            <option value="full">Use one VPN or proxy</option>
                            <option value="multi">Use domain lists (Multi-Path)</option>
                            <option value="full_multi">Whole-Network + Multi-Path</option>
                            <option value="blocked">Block internet</option>
                            <option value="disabled">No VPN or Proxy · use regular internet</option>
                        </select>
                    </label>
                    <label id="bv-network-profile-field" hidden><span id="bv-network-profile-label">Saved server</span>
                        <select id="bv-network-profile" class="form-control"></select>
                    </label>
                    <label id="bv-network-backup-field" hidden>Backup server (optional)
                        <select id="bv-network-backup-profile" class="form-control"></select>
                    </label>
                </div>
                <p id="bv-coverage-note" class="text-muted" aria-live="polite"></p>

                <details class="bv-advanced" id="bv-advanced">
                    <summary>More routing options</summary>
                    <div id="bv-device-options">
                        <div id="bv-interface-rules" class="bv-interface-rules"></div>
                        <label class="bv-check">
                            <input id="bv-smart-assigned" type="checkbox">
                            Use domain lists only for devices with Multi-Path enabled
                        </label>
                    </div>
                    <label>Additional networks that should stay local
                        <input id="bv-local" type="text" class="form-control" placeholder="Example: 192.168.3.0/24"
                            autocomplete="off">
                    </label>
                </details>
                <div class="bv-actions">
                    <button type="submit" id="bv-save-routing" class="btn btn-primary">Save</button>
                    <button type="submit" id="bv-toggle-routing" class="btn bv-routing-toggle">Enable VPN</button>
                    <span id="bv-routing-enabled" role="status" hidden>VPN routing enabled</span>
                </div>
            </form>
        </section>
        <section class="bv-panel" id="bv-default-connection" aria-labelledby="bv-default-connection-title" data-manage-only>
            <div class="bv-heading"><h2 id="bv-default-connection-title">Default Connection</h2></div>
            <p class="text-muted">New and other unassigned Local devices use this connection. Saved device rules take priority.</p>
            <form id="bv-default-connection-form">
                <div class="bv-fields">
                    <label>Connection
                        <select id="bv-default-mode" class="form-control">
                            <option value="disabled">Local ISP (No VPN or Proxy)</option>
                            <option value="blocked">Block internet</option>
                            <option value="full">One VPN or proxy</option>
                            <option value="multi">Multi-Path, Local ISP base</option>
                            <option value="full_multi">Multi-Path with VPN or proxy base</option>
                        </select>
                    </label>
                    <label id="bv-default-profile-field" hidden>Base server
                        <select id="bv-default-profile" class="form-control"></select>
                    </label>
                    <label id="bv-default-backup-field" hidden>Backup server (optional)
                        <select id="bv-default-backup" class="form-control"></select>
                    </label>
                </div>
                <label id="bv-default-kill-field" class="bv-check" hidden>
                    <input type="checkbox" id="bv-default-kill"> Kill Switch
                </label>
                <p id="bv-default-connection-note" class="text-muted" role="status"></p>
                <div class="bv-actions"><button type="submit" id="bv-default-save" class="btn btn-primary">Save</button></div>
            </form>
        </section>
        <section class="bv-panel" id="bv-tailnet-coverage-panel" aria-labelledby="bv-tailnet-coverage-title" data-manage-only hidden>
            <div class="bv-heading">
                <h2 id="bv-tailnet-coverage-title">Tailscale routing</h2>
            </div>
            <p id="bv-current-tailnet-routing" class="bv-callout" aria-live="polite"></p>
            <div id="bv-tailnet-base-test" class="bv-actions" hidden></div>
            <form id="bv-tailnet-coverage-form">
                <label class="bv-coverage-choice">Who should use these routing rules?
                    <select id="bv-tailnet-coverage" class="form-control">
                        <option value="device">Only Devices I choose</option>
                        <option value="network">Whole-Network coverage</option>
                    </select>
                </label>
                <div id="bv-tailnet-network-fields" class="bv-fields" hidden>
                    <label>How should their internet traffic be routed?
                        <select id="bv-tailnet-network-mode" class="form-control">
                            <option value="full">Use one VPN or proxy</option>
                            <option value="multi">Use domain lists (Multi-Path)</option>
                            <option value="full_multi">Whole-Network + Multi-Path</option>
                            <option value="blocked">Block internet</option>
                            <option value="disabled">No VPN or Proxy · use regular internet</option>
                        </select>
                    </label>
                    <label id="bv-tailnet-network-profile-field" hidden><span id="bv-tailnet-network-profile-label">Saved server</span>
                        <select id="bv-tailnet-network-profile" class="form-control"></select>
                    </label>
                    <label id="bv-tailnet-network-backup-field" hidden>Backup server (optional)
                        <select id="bv-tailnet-network-backup-profile" class="form-control"></select>
                    </label>
                </div>
                <label class="bv-check" id="bv-tailnet-network-kill-field" hidden>
                    <input type="checkbox" id="bv-tailnet-network-kill" aria-describedby="bv-tailnet-coverage-note" checked> Kill Switch
                </label>
                <p id="bv-tailnet-coverage-note" class="text-muted" aria-live="polite"></p>
                <div class="bv-actions">
                    <button type="submit" id="bv-save-tailnet-routing" class="btn btn-primary">Save</button>
                    <button type="submit" id="bv-toggle-tailnet-routing" class="btn bv-routing-toggle">Enable VPN</button>
                    <span id="bv-tailnet-routing-enabled" role="status" hidden>VPN routing enabled</span>
                </div>
            </form>
        </section>
        <section id="bv-devices" class="bv-panel" aria-labelledby="bv-devices-title">
            <div class="bv-heading">
                <div>
                    <h2 id="bv-devices-title">Devices and routing rules</h2>
                    <p id="bv-observed" class="text-muted" role="status">Loading devices…</p>
                </div>
                <div class="bv-actions">
                    <button id="bv-refresh" type="button" class="btn btn-default">Refresh</button>
                    <button id="bv-add-device" data-manage-only type="button" class="btn btn-primary">Add device rule</button>
                </div>
            </div>
            <div id="bv-lan-devices">
                <p id="bv-device-guide" class="text-muted">Choose a server and press Save to apply an individual device rule. Edit opens advanced routing options.</p>
                <div class="bv-scroll">
                <table class="table bv-table bv-devices" role="table">
                    <thead role="rowgroup">
                        <tr role="row">
                            <th scope="col" role="columnheader"><button type="button" class="bv-sort-heading" data-bv-device-sort="name">Device</button></th>
                            <th scope="col" role="columnheader" aria-sort="ascending"><button type="button" class="bv-sort-heading" data-bv-device-sort="address">Address ↑</button></th>
                            <th scope="col" role="columnheader">Availability</th>
                            <th scope="col" role="columnheader">Server</th>
                            <th scope="col" role="columnheader">Routing</th>
                            <th scope="col" role="columnheader"><button type="button" class="bv-mode-help-link" data-bv-mode-help="torrent">Torrent Mode</button></th>
                            <th scope="col" role="columnheader"><button type="button" class="bv-mode-help-link" data-bv-mode-help="kill">Kill Switch</button></th>
                            <th scope="col" role="columnheader"><span class="bv-device-settings-head"><span>Settings</span></span></th>
                        </tr>
                    </thead>
                    <tbody id="bv-device-list" role="rowgroup"></tbody>
                </table>
                </div>
            </div>
            <section id="bv-tailnet-devices" hidden aria-label="Tailscale devices">
                <p id="bv-tailnet-snat-note" class="text-muted">Exit-node clients need <strong>Disable SNAT</strong> enabled in OPNsense Tailscale settings.
                    To route their DNS through the assigned VPN or proxy, add the OPNsense Tailscale IP as a nameserver in the Tailscale admin console, enable <strong>Use with exit node</strong>, and enable <strong>Override DNS servers</strong>. The override affects every tailnet device. Without it, Tailscale may send DNS through the router's WAN connection.</p>
                <p id="bv-tailnet-routing-hint" class="text-muted"></p>
                <button type="button" id="bv-add-tailnet-peer" class="btn btn-default" data-manage-only hidden>Add by Tailscale IP</button>
                <div class="bv-scroll">
                    <table class="table bv-table bv-devices" role="table">
                        <thead><tr><th scope="col"><button type="button" class="bv-sort-heading" data-bv-device-sort="name">Device</button></th><th scope="col" aria-sort="ascending"><button type="button" class="bv-sort-heading" data-bv-device-sort="address">Address ↑</button></th><th scope="col">Availability</th>
                            <th scope="col">Server</th><th scope="col">Routing</th><th scope="col"><button type="button" class="bv-mode-help-link" data-bv-mode-help="torrent">Torrent Mode</button></th><th scope="col"><button type="button" class="bv-mode-help-link" data-bv-mode-help="kill">Kill Switch</button></th>
                            <th scope="col"><span class="bv-device-settings-head"><span>Settings</span></span></th></tr></thead>
                        <tbody id="bv-tailnet-device-list" role="rowgroup"></tbody>
                    </table>
                </div>
            </section>
        </section>

        <section id="bv-network-device" class="bv-panel" aria-labelledby="bv-network-device-title" hidden>
            <div class="bv-heading">
                <h2 id="bv-network-device-title">Edit device</h2>
                <button id="bv-close-network-device" type="button" class="btn btn-default">Close</button>
            </div>
            <form id="bv-network-device-form">
                <div class="bv-fields">
                    <label>Device name <input id="bv-network-device-name" type="text" class="form-control" maxlength="80" required></label>
                </div>
                <label id="bv-network-device-bypass-field" class="bv-check" hidden>
                    <input id="bv-network-device-bypass" type="checkbox"> Bypass VPN for this device
                </label>
                <p id="bv-network-device-note" class="text-muted"></p>
                <div class="bv-actions">
                    <button id="bv-save-network-device" type="submit" class="btn btn-primary">Save device</button>
                </div>
            </form>
        </section>

        <section id="bv-assignment" class="bv-panel" aria-labelledby="bv-assignment-title" hidden>
            <div class="bv-heading">
                <h2 id="bv-assignment-title" tabindex="-1">Device assignment</h2>
                <button id="bv-close-assignment" type="button" class="btn btn-default">Close</button>
            </div>
            <form id="bv-assign-form">
                <div class="bv-fields">
                    <label>Device label <input id="bv-device-label" type="text" class="form-control" maxlength="80"></label>
                    <label hidden>Address source
                        <select id="bv-device-kind" class="form-control">
                            <option value="lan">LAN device</option>
                            <option value="tailnet">Tailscale peer</option>
                        </select>
                    </label>
                    <label>IP address <input id="bv-ip" type="text" class="form-control" autocomplete="off" spellcheck="false" required></label>
                    <label id="bv-assignment-interface-field">Interface
                        <select id="bv-interface" class="form-control" required></select>
                    </label>
                    <label id="bv-mac-field">MAC address 1 <input id="bv-mac" type="text" class="form-control" autocomplete="off" spellcheck="false" required></label>
                    <label id="bv-alternate-mac-field">MAC address 2
                        <input id="bv-alternate-mac" type="text" class="form-control" maxlength="17" autocomplete="off" spellcheck="false" placeholder="Optional" list="bv-alternate-mac-choices">
                        <datalist id="bv-alternate-mac-choices"></datalist>
                    </label>
                    <label id="bv-ipv6-field">IPv6 address <input id="bv-ipv6" type="text" class="form-control" autocomplete="off" spellcheck="false"></label>
                    <label>Routing mode
                        <select id="bv-mode" class="form-control">
                            <option value="full">All traffic through one server</option>
                            <option value="multi">Multi-Path</option>
                            <option value="full_multi">Base VPN + Multi-Path</option>
                            <option value="disabled">Off</option>
                            <option value="blocked">Blocked</option>
                        </select>
                    </label>
                    <label id="bv-profile-field"><span id="bv-profile-label">Saved server</span>
                        <select id="bv-profile" class="form-control"></select>
                    </label>
                    <label id="bv-failure-field">If the server fails
                        <select id="bv-failure" class="form-control">
                            <option value="backup">Use a backup server</option>
                            <option value="wan">Use normal internet</option>
                        </select>
                    </label>
                    <label id="bv-backup-field" hidden>Backup server <select id="bv-backup" class="form-control"></select></label>
                </div>
                <label class="bv-check" id="bv-device-bind-mac-field" hidden>
                    <input type="checkbox" id="bv-device-bind-mac" aria-describedby="bv-identity" checked>
                    Follow DHCP reservation by MAC
                </label>
                <label class="bv-check" id="bv-device-on-demand-field">
                    <input type="checkbox" id="bv-device-on-demand" aria-describedby="bv-device-on-demand-note" checked> On Demand
                </label>
                <p id="bv-device-on-demand-note" class="text-muted">Automatically uses this rule when the device connects.</p>
                <label class="bv-check" id="bv-device-kill-field">
                    <input type="checkbox" id="bv-device-kill" aria-describedby="bv-route-note" checked> Kill Switch
                </label>
                <label class="bv-check" id="bv-device-torrent-field">
                    <input type="checkbox" id="bv-device-torrent" aria-describedby="bv-route-note bv-device-torrent-note"> Torrent Mode
                </label>
                <p id="bv-device-torrent-note" class="text-muted">IPv4 only. Public IPv6 is blocked; IPv6 torrent support is planned for a future update.</p>
                <p id="bv-identity" class="text-muted"></p>
                <p id="bv-route-note" class="text-muted"></p>
                <div class="bv-actions">
                    <button id="bv-save-device" type="submit" class="btn btn-primary">Save device rule</button>
                    <button id="bv-remove-assignment" type="button" class="btn btn-default" hidden>Remove assignment</button>
                </div>
            </form>
        </section>

    </div>

    <section id="bv-smart-page" class="bv-panel" data-bv-panel="smart" aria-labelledby="bv-smart-title" hidden>
        <div class="bv-heading">
            <div>
                <h2 id="bv-smart-title">Multi-Path Settings</h2>
                <p id="bv-smart-status" class="text-muted"></p>
            </div>
        </div>
        <form id="bv-service-form" class="bv-list-editor" data-manage-only>
            <div class="bv-fields">
                <label>Start from a preset
                    <select id="bv-service-preset" class="form-control"><option value="">Custom list</option></select>
                </label>
                <label>List name
                    <input id="bv-service-name" class="form-control" type="text" maxlength="64" required>
                </label>
                <label>Destination
                    <select id="bv-service-profile" class="form-control"></select>
                </label>
            </div>
            <label>Domains, IP addresses, and CIDRs
                <textarea id="bv-service-domains" class="form-control bv-config-text" rows="7" maxlength="8388608"
                    placeholder="example.com&#10;*.nflxvideo.net&#10;*.cn&#10;203.0.113.42&#10;198.51.100.0/24"
                    aria-describedby="bv-service-format" spellcheck="false" required></textarea>
            </label>
            <div class="bv-actions bv-file-actions">
                <label>Import or replace from file
                    <input id="bv-service-file" class="form-control" type="file" accept=".txt,.csv,text/plain,text/csv">
                </label>
                <button id="bv-download-domains" type="button" class="btn btn-default" disabled>Download list</button>
            </div>
            <p id="bv-domain-file-status" class="text-muted" role="status"></p>
            <p id="bv-service-format" class="text-muted">
                Custom lists can hold up to 50,000 entries or 8 MiB each, with 250,000 entries or 32 MiB across all custom lists.
                Large lists are stored compressed on the router and included in settings backups.
                Separate entries with new lines or commas. Both <code>example.com</code> and <code>*.example.com</code>
                include the domain and its subdomains. Use <code>*.cn</code> or <code>.cn</code> for all .cn domains.
                A trailing wildcard such as <code>*.example.*</code> is invalid.
                Enter one IP as <code>203.0.113.42</code> or <code>203.0.113.42/32</code>.
                For a range, use CIDR such as <code>198.51.100.0/24</code>. IP entries match without DNS.
                An IPv6 entry such as <code>2001:db8::/32</code> blocks matching traffic when assigned to a VPN or proxy.
            </p>
            <div class="bv-actions">
                <button id="bv-save-service" type="submit" class="btn btn-primary">Save list</button>
                <button id="bv-cancel-service" type="button" class="btn btn-default" hidden>Cancel edit</button>
            </div>
        </form>
        <form id="bv-managed-service-form" class="bv-list-editor" data-manage-only hidden>
            <h3 id="bv-managed-service-title">Edit built-in list</h3>
            <p class="text-muted">The repository list remains the base. Add entries or exclude exact entries from the downloaded list; edits stay in place after Update. Download shows the effective list.</p>
            <label>Add domains, IP addresses, or CIDRs
                <textarea id="bv-managed-service-include" class="form-control bv-config-text" rows="5" maxlength="131072" spellcheck="false"></textarea>
            </label>
            <label>Exclude exact repository entries
                <textarea id="bv-managed-service-exclude" class="form-control bv-config-text" rows="5" maxlength="131072" spellcheck="false"></textarea>
            </label>
            <div class="bv-actions">
                <button type="submit" class="btn btn-primary">Save edits</button>
                <button id="bv-managed-service-cancel" type="button" class="btn btn-default">Cancel edit</button>
            </div>
        </form>
        <div class="bv-scroll">
            <table class="table bv-table bv-services">
                <colgroup>
                    <col class="bv-service-name-column">
                    <col class="bv-service-server-column">
                    <col class="bv-service-routing-column">
                    <col class="bv-service-ping-column">
                    <col class="bv-service-actions-column">
                </colgroup>
                <thead>
                    <tr>
                        <th scope="col">Service</th>
                        <th scope="col">Server</th>
                        <th scope="col">Routing</th>
                        <th scope="col">Test result</th>
                        <th scope="col"><span class="sr-only">Actions</span></th>
                    </tr>
                </thead>
                <tbody id="bv-service-list"></tbody>
            </table>
        </div>
    </section>
    <section id="bv-system-page" data-bv-panel="system" aria-labelledby="bv-system-title" hidden>
        <section class="bv-panel">
            <h2 id="bv-system-title">System Settings</h2>
            <div class="bv-fields">
                <label for="bv-appearance">Theme
                    <select id="bv-appearance" class="form-control">
                        <option value="system">Original (system default)</option>
                        <option value="day">Original (light)</option>
                        <option value="night">Original (dark)</option>
                        <option value="lookout">Lookout</option>
                    </select>
                </label>
            </div>
            <p class="text-muted">Lookout changes the visual style of these same controls. Change the theme here at any time. The Lookout header's Refresh button updates the open page. Visual style inspired by <a href="https://github.com/TheRohit/lookout" target="_blank" rel="noopener noreferrer">lookout by Rohit Meshram</a>.</p>
        </section>
        <section id="bv-system-updates" class="bv-panel" aria-labelledby="bv-update-title" hidden>
            <h2 id="bv-update-title">Package updates</h2>
            <p class="text-muted">Check the signed Blank Networks repository and install an update over this package. Saved settings stay on the router.</p>
            <p id="bv-update-status" role="status"></p>
            <div class="bv-actions">
                <button type="button" id="bv-update-check" class="btn btn-default" disabled>Check for update</button>
                <button type="button" id="bv-update-apply" class="btn btn-primary" disabled>Update</button>
            </div>
        </section>
        <section id="bv-system-backups" class="bv-panel" aria-labelledby="bv-backup-title" hidden>
            <h2 id="bv-backup-title">Backup and restore</h2>
            <p class="text-muted">The settings file saves device names, paired MAC addresses, pins, routing rules and lists. Restore on this router using its existing tunnels.</p>
            <div class="bv-actions">
                <button type="button" id="bv-backup-download" class="btn btn-default">Download settings backup</button>
            </div>
            <div class="bv-fields">
                <label>Settings backup file
                    <input type="file" id="bv-backup-file" class="form-control" accept=".json,application/json">
                </label>
            </div>
            <p id="bv-backup-preview" role="status"></p>
            <button type="button" id="bv-backup-stop-tailnet" class="btn btn-link bv-disclosure-link" hidden>Turn off Tailscale routing for restore</button>
            <div class="bv-actions">
                <button type="button" id="bv-backup-check" class="btn btn-default" disabled>Preview restore</button>
                <button type="button" id="bv-backup-restore" class="btn btn-primary" disabled>Restore settings</button>
            </div>
            <div id="bv-private-backups" hidden>
                <h3>Saved logins and proxy servers</h3>
                <p class="text-muted">First download the OPNsense configuration under System → Configuration → Backups. It contains native VPN servers and keys. Download this password-protected private data file as well to preserve saved sign-ins, proxy subscriptions and server names. Keep both files and the password private.</p>
                <div class="bv-fields">
                    <label>Backup password (16 characters or more)
                        <input type="password" id="bv-private-password" class="form-control" minlength="16" maxlength="256" autocomplete="new-password">
                    </label>
                </div>
                <div class="bv-actions">
                    <button type="button" id="bv-private-download" class="btn btn-default">Download encrypted private data</button>
                </div>
                <div class="bv-fields">
                    <label>Encrypted private data file
                        <input type="file" id="bv-private-file" class="form-control" accept=".json,application/json">
                    </label>
                </div>
                <p id="bv-private-preview" role="status"></p>
                <div class="bv-actions">
                    <button type="button" id="bv-private-check" class="btn btn-default" disabled>Preview private restore</button>
                    <button type="button" id="bv-private-restore" class="btn btn-primary" disabled>Restore private data</button>
                </div>
            </div>
        </section>
    </section>
    </div>
    </div>
</div>

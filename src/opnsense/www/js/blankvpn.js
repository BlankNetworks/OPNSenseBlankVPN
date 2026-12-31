(() => {
    'use strict';

    function start() {
        const byId = (id) => document.getElementById('bv-' + id);
        const root = document.getElementById('blankvpn');
        if (!root) {
            return;
        }

        const modes = {
            full: 'Use one VPN or proxy', multi: 'Multi-Path', full_multi: 'Base VPN + Multi-Path',
            disabled: 'No VPN or Proxy · local ISP', blocked: 'Blocked'
        };
        const noRouteServer = '__blankvpn_no_route__';
        const blockServer = '__blankvpn_block__';

        function usesBaseServer(mode) {
            return mode === 'full' || mode === 'full_multi';
        }

        function requireKillSwitch(control, required) {
            if (required && control.dataset.previousChecked === undefined) {
                control.dataset.previousChecked = String(control.checked);
                control.checked = true;
            } else if (!required && control.dataset.previousChecked !== undefined) {
                control.checked = control.dataset.previousChecked === 'true';
                delete control.dataset.previousChecked;
            }
        }

        function limitKillSwitchToBase(control, allowed, required = false) {
            if (!allowed) {
                requireKillSwitch(control, false);
                if (control.dataset.basePreviousChecked === undefined) {
                    control.dataset.basePreviousChecked = String(control.checked);
                }
                control.checked = false;
            } else {
                if (control.dataset.basePreviousChecked !== undefined) {
                    control.checked = control.dataset.basePreviousChecked === 'true';
                    delete control.dataset.basePreviousChecked;
                }
                requireKillSwitch(control, required);
            }
            control.disabled = !allowed || required;
        }
        const insecureWebGui = window.location.protocol === 'http:';
        const bypassDestination = 'bypass';
        let serviceOrder = new Intl.Collator(undefined, {sensitivity: 'base', numeric: true});
        const maxDomainBytes = 8388608;
        const bulkVpnPingConcurrency = 6;
        const bulkProxyPingConcurrency = 2;
        const bulkManagedVpnProxyConcurrency = 2;
        const testDisplays = new WeakMap();
        let mystPollTimer = null;
        let mystPollRequest = null;
        let providerLoadBusy = false;
        let providerLoadQueued = false;
        let savedProvider = 'mullvad';
        let savedMystType = 'hosting';
        let savedDevicePins = [];
        let savedSection = 'vpns';
        let routerAddressCheckedAt = 0;
        let routerAddressRequest = null;
        let routerAddressPublic = false;
        let routerDnsCheckedAt = 0;
        let routerDnsRequest = null;
        try {
            savedProvider = localStorage.getItem('blankvpn-last-vpn-provider') || 'mullvad';
            const type = localStorage.getItem('blankvpn-mysterium-server-type');
            if (['hosting', 'residential'].includes(type)) savedMystType = type;
            const pins = JSON.parse(localStorage.getItem('blankvpn-device-pins') || '[]');
            if (Array.isArray(pins)) savedDevicePins = pins.filter((key) => typeof key === 'string' && key.length < 100);
            const section = sessionStorage.getItem('blankvpn-section-v1');
            if (['vpns', 'proxies', 'tor', 'groups', 'smart', 'network', 'tailscale', 'system'].includes(section)) {
                savedSection = section;
            }
        } catch {
            // Browser storage can be unavailable; the router remains the source of saved settings.
        }
        byId('myst-type').value = savedMystType;
        const state = {
            profiles: [],
            groups: [],
            groupDraft: {id: '', name: '', members: []},
            selectedVpns: new Set(),
            selectedProxies: new Set(),
            assignments: [],
            deviceServerDrafts: new Map(),
            deviceKillDrafts: new Map(),
            deviceTorrentDrafts: new Map(),
            devicePins: new Set(savedDevicePins),
            pinBusy: false,
            deviceSortBy: 'address',
            deviceSortDescending: false,
            devices: [],
            tailnetDevices: [],
            tailnetStatusAvailable: false,
            discoveryTruncated: false,
            proxyPage: 0,
            proxySortByPing: false,
            vpnSortByPing: false,
            vpnFixedOrder: null,
            proxyFixedOrder: null,
            bulkPing: {kind: '', sort: false, stop: false},
            proxyCatalogLoaded: false,
            proxyCatalogRequest: null,
            tor: null,
            torRequest: null,
            torUpdate: null,
            torUpdateTimer: null,
            services: [],
            pendingService: null,
            chinaRules: {available: false},
            youtubeRules: {available: false},
            appleRules: {available: false},
            googleRules: {available: false},
            netflixRules: {available: false},
            serviceTests: new Map(),
            groupTests: new Map(),
            proxyNodes: [],
            proxyFeeds: [],
            subscriptionTunnel: {enabled: false, id: ''},
            proxyCores: {},
            proxyCoreMode: 'blank-release',
            proxyCorePackages: {},
            canManageCores: false,
            coreStatusAttempted: false,
            coreStatusRequest: null,
            canManageUpdates: false,
            canWriteUpdates: false,
            canManageBackups: false,
            canManagePrivateBackups: false,
            update: null,
            updateTimer: null,
            updateAction: '',
            backup: null,
            privateBackup: null,
            section: savedSection,
            provider: savedProvider,
            vpnProviders: {},
            providerAccounts: {},
            mystAuth: {},
            ivpnAuth: {},
            ivpnConfirmationAccount: '',
            nativeGateways: [],
            providerLocations: new Map(),
            serviceDestinations: new Map(),
            mullvadSignedIn: false,
            presets: {},
            editingService: null,
            domainRead: 0,
            relays: [],
            tests: new Map(),
            proxyTestRunning: false,
            proxyTestsInFlight: 0,
            nameEditor: null,
            settings: null,
            availableInterfaces: [],
            canManage: true,
            editing: null,
            assignmentDevice: null,
            networkDevice: null,
            busy: false,
            dashboardRequest: null,
            dashboardReady: false,
            updateAccessRequest: null,
            deviceAvailabilityRequest: null,
            deviceAvailabilityRevision: 0,
            deviceRefreshRunning: false,
            deviceRulesRendered: false,
            settingsDirty: false,
            defaultConnectionDirty: false,
            tailnetRoutingDirty: false,
            catalogLoaded: false,
            signingIn: false,
            mullvadLoginSaved: false,
            restoreAttempted: false,
            loginRevision: 0,
            activeSmartInterfaces: [],
            language: {locale: 'en_US', translations: {}}
        };

        function translated(source) {
            return state.language.translations?.[source] || source;
        }

        function applyLanguage(language) {
            if (!language || typeof language.locale !== 'string') {
                return;
            }
            state.language = language;
            root.lang = language.locale.replace('_', '-');
            root.dir = language.locale === 'fa_IR' ? 'rtl' : 'ltr';
            serviceOrder = new Intl.Collator(root.lang, {sensitivity: 'base', numeric: true});
            for (const element of root.querySelectorAll('[data-bv-i18n]')) {
                element.textContent = translated(element.dataset.bvI18n);
            }
        }

        function array(value) {
            if (Array.isArray(value)) {
                return value;
            }
            return value && typeof value === 'object' ? Object.values(value) : [];
        }

        function list(value) {
            if (Array.isArray(value)) {
                return value.filter(Boolean);
            }
            return String(value || '').split(/[,\n]/).map((item) => item.trim()).filter(Boolean);
        }

        function shown(value, fallback = 'Unknown') {
            return value === null || value === undefined || value === '' ? fallback : String(value);
        }

        function date(value) {
            if (!value || value === '0') {
                return 'Unknown';
            }
            const isNumber = typeof value === 'number' || /^\d+$/.test(String(value));
            const timestamp = Number(value);
            const parsed = new Date(isNumber ? (timestamp < 1e12 ? timestamp * 1000 : timestamp) : value);
            return Number.isNaN(parsed.getTime()) ? shown(value) : parsed.toLocaleString(state.language.locale.replace('_', '-'));
        }

        function errorMessage(error, fallback) {
            return error instanceof Error ? error.message : fallback;
        }

        async function api(action, payload, path = '', controller = 'service', timeoutMs = null) {
            const method = payload === undefined ? 'GET' : 'POST';
            if (method === 'POST' && controller !== 'update' && !state.dashboardReady) {
                throw new Error('Reload the saved settings before making changes.');
            }
            if (insecureWebGui && ['addProxyNode', 'addSubscription', 'importProxies', 'providerLogin', 'ivpnLogin', 'importProfile', 'replaceProtonProfile', 'urnetworkLogin', 'urnetworkCreate', 'urnetworkTunnel', 'urnetworkImport'].includes(action)) {
                throw new Error('Open the OPNsense WebGUI over HTTPS before submitting credentials or configuration files.');
            }
            const request = {
                url: '/api/blankvpn/' + controller + '/' + action + path,
                method,
                dataType: 'json',
                cache: false,
                timeout: timeoutMs ?? (controller === 'core' ? 240000 : controller === 'backup' ? 180000
                    : ['assign', 'setNetworkDevice', 'saveService', 'setServiceDestination'].includes(action)
                    ? 120000 : action === 'addMystExit' ? 180000 : controller === 'update' ? 90000
                    : ['testProxyNode', 'testExit', 'testDeviceRoute', 'testTailnetBase'].includes(action) ? 65000 : 45000
                )
            };
            if (payload instanceof FormData) {
                request.contentType = false;
                request.processData = false;
                request.data = payload;
            } else if (method === 'POST') {
                request.contentType = 'application/json; charset=UTF-8';
                request.data = JSON.stringify(payload);
            }
            let response;
            try {
                response = await window.jQuery.ajax(request);
            } catch (xhr) {
                const message = xhr?.responseJSON?.error || xhr?.responseJSON?.message;
                if (typeof message === 'string' && message) {
                    const error = new Error(message);
                    if (Array.isArray(xhr?.responseJSON?.overlap)) error.overlap = xhr.responseJSON.overlap;
                    throw error;
                }
                if ([401, 403].includes(xhr?.status)) {
                    throw new Error('OPNsense denied this request. Check your session and privileges.');
                }
                if (method === 'POST' && (!xhr?.status || [502, 503, 504].includes(xhr.status))) {
                    const error = new Error('The router did not return a result. Refresh the dashboard to check what changed before retrying.');
                    error.ambiguous = true;
                    throw error;
                }
                throw new Error('The router did not return a readable result.');
            }
            const catalogWithCache = (['relays', 'refreshRelays'].includes(action) && Array.isArray(response?.relays))
                || (action === 'mystLocations' && Array.isArray(response?.locations) && response.stale === true);
            if (response?.ok === false || (response?.error && !catalogWithCache)) {
                const error = new Error(response.error || 'The operation failed.');
                if (Array.isArray(response.overlap)) error.overlap = response.overlap;
                throw error;
            }
            if (!response || (method === 'POST' && response.ok !== true && !catalogWithCache)) {
                throw new Error('The router returned an unrecognized response.');
            }
            return response;
        }

        function notice(text, type = 'info', overlap = null) {
            const status = byId('message');
            status.dataset.kind = type;
            byId('message-title').hidden = type !== 'danger';
            byId('message-detail').textContent = text;
            const more = byId('message-more');
            const list = byId('message-overlap');
            list.replaceChildren();
            more.open = false;
            more.hidden = !Array.isArray(overlap) || overlap.length === 0;
            if (!more.hidden) {
                for (const item of overlap) {
                    const entry = document.createElement('li');
                    entry.textContent = (item.list || 'This list') + ' entry ' + item.entry
                        + ' overlaps ' + (item.otherList || 'another list') + ' entry ' + item.otherEntry + '.';
                    list.append(entry);
                }
            }
            byId('message-overlap-more').hidden = !Array.isArray(overlap) || overlap.length < 12;
            byId('message-dismiss').hidden = !text;
            byId('message-dismiss').setAttribute('aria-label', type === 'danger' ? 'Dismiss error' : 'Dismiss message');
            status.hidden = !text;
        }

        function cell(row, text, label, detail) {
            row.setAttribute('role', 'row');
            const target = row.insertCell();
            target.setAttribute('role', 'cell');
            target.textContent = shown(text, '—');
            if (label) {
                target.dataset.label = label;
            }
            if (detail) {
                const sub = document.createElement('small');
                sub.className = 'text-muted';
                sub.textContent = detail;
                target.append(sub);
            }
            return target;
        }

        function empty(body, text, columns = 6) {
            body.replaceChildren();
            const target = cell(body.insertRow(), text);
            target.colSpan = columns;
            target.className = 'bv-empty text-muted';
        }

        function serverControls(row) {
            const target = row.insertCell();
            target.setAttribute('role', 'cell');
            target.className = 'bv-server-actions-cell';
            const controls = document.createElement('div');
            controls.className = 'bv-server-controls';
            target.append(controls);
            return controls;
        }

        function button(label, callback, accessibleLabel) {
            const element = document.createElement('button');
            element.type = 'button';
            element.className = 'btn btn-default btn-sm';
            element.textContent = label;
            element.addEventListener('click', callback);
            if (accessibleLabel) {
                element.setAttribute('aria-label', accessibleLabel);
            }
            return element;
        }

        function revealEditor(section, focusTarget) {
            focusTarget.focus({preventScroll: true});
            section.scrollIntoView?.({block: 'start'});
        }

        function nameEditor(row, name, id, action, render, onSave, renderDetails = null) {
            const edit = button('Edit', () => {
                state.nameEditor = {id, action, draft: name};
                render();
                root.querySelector('.bv-name-editor input')?.focus();
            }, 'Edit ' + (renderDetails ? 'name and WireGuard port' : 'name') + ' for ' + name);
            const current = state.nameEditor;
            if (current?.id !== id || current.action !== action) {
                return edit;
            }
            const form = document.createElement('form');
            form.className = 'bv-inline-form bv-name-editor';
            const input = document.createElement('input');
            input.className = 'form-control';
            input.required = true;
            input.maxLength = 64;
            input.value = current.draft;
            input.setAttribute('aria-label', 'Name for ' + name);
            input.addEventListener('input', () => { current.draft = input.value; });
            const save = document.createElement('button');
            save.type = 'submit';
            save.className = 'btn btn-primary btn-sm';
            save.textContent = 'Save name';
            const cancel = button('Cancel', () => {
                state.nameEditor = null;
                render();
            });
            form.append(input, save, cancel);
            form.addEventListener('submit', (event) => {
                event.preventDefault();
                const renamed = input.value.trim();
                if (!renamed) {
                    input.focus();
                    return;
                }
                void mutate(save, () => api(action, {id, name: renamed}), 'Server name saved.', () => {
                    if (state.nameEditor === current) {
                        state.nameEditor = null;
                    }
                    onSave(renamed);
                    render();
                }, null, true);
            });
            const nameCell = row.querySelector('[data-server-name]');
            nameCell.append(form);
            if (renderDetails) {
                nameCell.append(renderDetails(current));
            }
            return null;
        }

        function mullvadPortEditor(profile, editor) {
            const savedPort = Number(profile.port || 51820);
            const form = document.createElement('form');
            form.className = 'bv-inline-form bv-mullvad-port';
            const label = document.createElement('label');
            label.textContent = 'WireGuard port (UDP)';
            const select = document.createElement('select');
            select.className = 'form-control';
            select.append(new Option('51820 (default)', '51820'), new Option('53', '53'));
            select.value = String(editor.port ?? savedPort);
            label.append(select);
            const save = document.createElement('button');
            save.type = 'submit';
            save.className = 'btn btn-primary btn-sm';
            save.textContent = 'Save port';
            const updateSave = () => { save.disabled = Number(select.value) === savedPort; };
            select.addEventListener('change', () => {
                editor.port = Number(select.value);
                updateSave();
            });
            updateSave();
            const restore = button('Restore device', (event) =>
                void mutate(event.currentTarget, () => api('restoreMullvadDevice', {id: profile.id}),
                    'Mullvad device restored. Test this server again.', () => {
                        state.tests.delete('exit:' + profile.id);
                        state.nameEditor = null;
                    }),
            'Restore this saved WireGuard key in Mullvad if its registration was removed');
            form.append(label, save, restore);
            form.addEventListener('submit', (event) => {
                event.preventDefault();
                const port = Number(select.value);
                if (![51820, 53].includes(port) || port === savedPort) {
                    return;
                }
                void mutate(save, () => api('setMullvadPort', {id: profile.id, port}),
                    'Mullvad WireGuard port saved.', (result) => {
                        profile.port = result.port;
                        state.tests.delete('exit:' + profile.id);
                        state.tests.delete('tailnet-base:' + profile.id);
                        for (const assignment of state.assignments) {
                            if ([assignment.profile, assignment.backup].includes(profile.id)) {
                                state.tests.delete('device:' + assignment.id);
                            }
                        }
                        renderProfiles();
                    });
            });
            return form;
        }

        function options(select, choices, placeholder, previous = select.value) {
            select.replaceChildren();
            if (placeholder !== null) select.append(new Option(placeholder, ''));
            const groups = new Map();
            for (const choice of choices) {
                const option = new Option(choice.label, choice.value);
                if (!choice.group) {
                    select.append(option);
                    continue;
                }
                if (!groups.has(choice.group)) {
                    const group = document.createElement('optgroup');
                    group.label = choice.group;
                    select.append(group);
                    groups.set(choice.group, group);
                }
                groups.get(choice.group).append(option);
            }
            select.value = choices.some((choice) => choice.value === previous) ? previous
                : placeholder === null ? (choices[0]?.value || '') : '';
        }

        function providerName(profile) {
            if (profile.kind === 'group') return 'Server Groups';
            if (profile.provider === 'tor') return 'Tor';
            if (state.vpnProviders[profile.provider]) {
                return state.vpnProviders[profile.provider].name;
            }
            if (profile.kind === 'proxy') {
                const core = {mihomo: 'Mihomo', xray: 'Xray', 'sing-box': 'sing-box'}[profile.core];
                return core ? core + ' proxies' : 'Proxy servers';
            }
            return profile.relay ? 'Mullvad' : 'Other VPN';
        }

        function compareServers(a, b) {
            return serviceOrder.compare(providerName(a), providerName(b))
                || serviceOrder.compare(a.name || a.id, b.name || b.id);
        }

        function exitChoice(profile) {
            const name = profile.name || profile.relay || profile.id;
            const label = profile.kind === 'proxy' && profile.provider === 'urnetwork'
                ? name.replace(/^URnetwork\s*[·:]\s*/i, '') + ' (Proxy)' : name;
            return {value: profile.id, label: profile.kind === 'group' ? profile.name : label,
                group: providerName(profile)};
        }

        function protonProfiles() {
            return state.profiles.filter((profile) => profile.provider === 'proton' && !profile.kind);
        }

        function renderProton() {
            const profiles = protonProfiles();
            const form = byId('proton-form');
            form.hidden = insecureWebGui || !profiles.length;
            byId('proton-manage').hidden = form.hidden;
            byId('provider-status').textContent = insecureWebGui ? 'Open the OPNsense WebGUI over HTTPS to set up Proton VPN.'
                : profiles.length ? 'Choose a saved tunnel to replace its router config, or upload a new config for another server.'
                : 'Upload a Proton WireGuard router config, or attach an existing OPNsense OpenVPN gateway below.';
            if (form.hidden) {
                if (byId('proton-replace').dataset.profile) resetProtonReplacement();
                return;
            }
            const profileField = byId('proton-profile');
            options(profileField, profiles.map((profile) => ({value: profile.id, label: profile.name})),
                'Choose a saved tunnel', profiles.length === 1 ? profiles[0].id : profileField.value);
            const profile = profiles.find((item) => item.id === profileField.value);
            const replaceForm = byId('proton-replace');
            const replacement = byId('proton-credentials');
            replacement.hidden = !profile;
            if (replaceForm.dataset.profile !== profileField.value) {
                resetProtonReplacement();
                replaceForm.dataset.profile = profileField.value;
            }
            byId('proton-replace-target').textContent = profile ? 'Selected tunnel: ' + profile.name : '';
            byId('proton-current').textContent = profile ? 'Current gateway: ' + (profile.providerServer || 'from the imported configuration') : '';
            byId('proton-restore').hidden = profile?.protonCanRestore !== true;
            byId('proton-restore').disabled = state.busy;
            byId('proton-remove').disabled = state.busy || !profile;
        }

        function renderProvider() {
            const provider = state.provider;
            syncMystPolling();
            const details = state.vpnProviders[provider];
            const mullvad = provider === 'mullvad';
            const signedIn = state.providerAccounts[provider] === true && !insecureWebGui;
            const supportedLogin = Boolean(details?.login);
            const password = details?.login === 'password';
            const browserLogin = details?.login === 'browser';
            const proton = details?.login === 'profile' && provider === 'proton';
            const openvpn = provider === 'openvpn';
            const urnetwork = provider === 'urnetwork';
            const ivpn = provider === 'ivpn';
            const nodes = byId('provider-panel');
            byId('mullvad-provider').hidden = !mullvad;
            nodes.hidden = mullvad || !details;
            if (nodes.hidden) {
                return;
            }
            byId('provider-title').textContent = details.name;
            const guide = byId('provider-guide');
            guide.parentElement.hidden = !details.guide;
            guide.href = details.guide || '#';
            byId('provider-login').hidden = signedIn || insecureWebGui || !supportedLogin || browserLogin || ivpn || proton || urnetwork;
            byId('ivpn-login').hidden = !ivpn || signedIn || insecureWebGui;
            const totp = ivpn && state.ivpnAuth.challenge === 'totp';
            byId('ivpn-confirmation-field').hidden = !totp;
            byId('ivpn-confirmation').required = totp;
            byId('ivpn-account').required = !totp || !state.ivpnConfirmationAccount;
            byId('myst-login').hidden = signedIn || insecureWebGui || !browserLogin;
            byId('myst-walkthrough').hidden = !browserLogin;
            byId('urnetwork-walkthrough').hidden = !urnetwork;
            const approve = byId('myst-approve');
            const approvalUrl = state.mystAuth.approvalUrl;
            const pending = state.mystAuth.pending === true && typeof approvalUrl === 'string'
                && approvalUrl.startsWith('https://app.mysteriumvpn.com/oauth/authorize?');
            approve.hidden = !pending;
            approve.href = pending ? approvalUrl : '#';
            byId('myst-poll').hidden = !pending;
            byId('myst-begin').hidden = pending;
            byId('provider-user-field').hidden = !password;
            byId('provider-user').required = password;
            byId('provider-secret-label').textContent = password ? 'PIA password'
                : provider === 'azire' ? 'AzireVPN API token' : 'NordVPN router login token';
            byId('provider-status').textContent = urnetwork
                ? 'Manage your URnetwork API key, VPN tunnels, HTTPS proxies, and hosting below. URnetwork determines which connections your account can create.'
                : supportedLogin
                ? insecureWebGui ? translated('Open the OPNsense WebGUI over HTTPS to sign in.')
                    : signedIn ? (ivpn && state.ivpnAuth.message ? state.ivpnAuth.message : translated('Login saved on this router.'))
                    : browserLogin && pending ? translated('Open Approve router access in the browser where you signed in to Mysterium, then select Allow. Blank VPN checks automatically.')
                    : browserLogin && state.mystAuth.status === 'expired' ? translated('The router approval link expired. Start router approval again after signing in to Mysterium.')
                    : browserLogin ? translated('Follow the Mysterium sign-in steps below, then start router approval.')
                    : ivpn && state.ivpnAuth.message ? state.ivpnAuth.message
                    : translated('Sign in to load the provider’s WireGuard servers.')
                : openvpn ? 'Upload an .ovpn client profile or configure the OpenVPN client manually below.'
                    : 'Import a WireGuard profile or add a VPN tunnel already configured in OPNsense.';
            byId('provider-logout').hidden = !signedIn || proton;
            byId('provider-server-form').hidden = !signedIn || proton;
            byId('proton-form').hidden = !proton;
            byId('proton-downloads').hidden = !proton;
            byId('proton-manage').hidden = !proton;
            byId('proton-credentials').hidden = true;
            byId('proton-add-help').hidden = !proton;
            byId('proton-import-options').hidden = !proton;
            byId('provider-manual-label').textContent = proton ? 'Upload router config' : 'Add from a VPN configuration';
            byId('import-save').textContent = proton ? 'Upload router config' : 'Import WireGuard';
            if (proton) {
                if (byId('provider-manual').nextElementSibling !== byId('proton-manage')) {
                    nodes.insertBefore(byId('provider-manual'), byId('proton-manage'));
                }
                if (byId('proton-credentials').nextElementSibling !== byId('proton-form')) {
                    nodes.insertBefore(byId('proton-credentials'), byId('proton-form'));
                }
            } else if (nodes.lastElementChild !== byId('provider-manual')) {
                nodes.appendChild(byId('provider-manual'));
            }
            if (proton) renderProton();
            byId('myst-type-field').hidden = !browserLogin;
            byId('myst-dns-field').hidden = !browserLogin;
            byId('provider-country-field').hidden = provider !== 'nord' && !ivpn;
            byId('provider-country').disabled = provider !== 'nord' && !ivpn;
            byId('provider-import').hidden = insecureWebGui || ['express', 'vypr'].includes(provider);
            byId('openvpn-setup').hidden = insecureWebGui || !openvpn;
            byId('provider-manual').hidden = openvpn;
            if (openvpn) {
                const providers = Object.entries(state.vpnProviders).map(([value, item]) => ({value, label: item.name}));
                options(byId('ovpn-upload-provider'), providers, null, byId('ovpn-upload-provider').value || 'openvpn');
                options(byId('ovpn-provider'), providers, null, byId('ovpn-provider').value || 'openvpn');
            }
            const saved = new Set(state.profiles.filter((item) => item.provider === provider).map((item) => item.providerLocation));
            const current = state.providerLocations.get(provider);
            const country = browserLogin ? byId('myst-type').value
                : byId('provider-country').disabled ? '' : byId('provider-country').value.trim().toUpperCase();
            const choices = current?.country === country ? current.servers.map((server) => ({
                value: server.id, label: server.name + (saved.has(server.id) ? ' (saved)' : '')
            })) : [];
            const stale = browserLogin && current?.country === country && current.stale;
            const select = byId('provider-server');
            options(select, choices, stale && choices.length ? 'Last known locations' : choices.length ? 'Choose a server' : 'Load servers');
            if (stale) {
                select.value = '';
                for (const option of select.options) option.disabled = Boolean(option.value);
            }
            byId('provider-save').disabled = !select.value || saved.has(select.value);
            options(byId('native-gateway'), state.nativeGateways.map((item) => ({
                value: item.id, label: item.gateway + ' · ' + item.protocol
            })), 'Choose a tunnel gateway');
        }

        async function loadProviderServers(refresh = false) {
            const provider = state.provider;
            if (provider === 'mullvad' || !state.providerAccounts[provider] || insecureWebGui) {
                return;
            }
            const field = byId('provider-country');
            if (!field.reportValidity()) {
                return;
            }
            const myst = provider === 'mysterium';
            const country = myst ? byId('myst-type').value : field.disabled ? '' : field.value.trim().toUpperCase();
            const reload = byId('provider-reload');
            if (providerLoadBusy) {
                providerLoadQueued = true;
                return;
            }
            providerLoadBusy = true;
            const status = byId('provider-server-status');
            reload.disabled = true;
            status.textContent = myst ? 'Loading ' + (country === 'hosting' ? 'Hosting' : 'Residential') + ' locations…'
                : 'Loading servers…';
            try {
                const result = myst ? await api('mystLocations', {ipType: country, refresh})
                    : provider === 'ivpn' ? await api('ivpnServers', {country})
                    : await api('providerServers', {provider, country});
                const servers = array(myst ? result.locations : result.servers);
                const stale = myst && (result.stale === true || servers.length === 0);
                state.providerLocations.set(provider, {country, servers, stale});
                if (provider === state.provider && (!myst || byId('myst-type').value === country)) {
                    if (stale) {
                        status.textContent = (result.error || 'Mysterium returned no available ' + country + ' locations.')
                            + (servers.length ? ' The last known list is read-only.' : '')
                            + ' Select Load servers to retry.';
                    } else {
                        status.textContent = (myst ? (country === 'hosting' ? 'Hosting: ' : 'Residential: ') : '')
                            + servers.length + (myst ? ' locations available.' : ' servers available.')
                            + (result.stale ? ' Showing the last available list.' : '');
                    }
                    renderProvider();
                }
            } catch (error) {
                if (provider === state.provider && (!myst || byId('myst-type').value === country)) {
                    if (myst) {
                        state.providerLocations.set(provider, {country, servers: [], stale: true});
                        renderProvider();
                    }
                    status.textContent = '';
                    notice(errorMessage(error, 'The server list could not be loaded.'), 'danger');
                }
            } finally {
                providerLoadBusy = false;
                reload.disabled = false;
                if (providerLoadQueued) {
                    providerLoadQueued = false;
                    void loadProviderServers();
                }
            }
        }

        function updateMessage(value) {
            return String(value || '').replace(/Blank VPN (?:amp;?|&amp;) Proxy/g, 'Blank VPN & Proxy');
        }

        function renderUpdate(data) {
            state.update = {...data, pollUntil: data.pollUntil || state.update?.pollUntil ||
                (data.running ? Date.now() + 600000 : 0)};
            const status = byId('update-status');
            const message = state.updateAction === 'check' ? 'Checking for an update…'
                : state.updateAction === 'apply' ? 'Starting update…' : updateMessage(data.message);
            const summary = [data.installed ? 'Installed ' + data.installed : '',
                data.available ? 'Available ' + data.available : '', message];
            status.textContent = summary.filter(Boolean).join(' · ');
            byId('update-check').hidden = !state.canWriteUpdates;
            byId('update-apply').hidden = !state.canWriteUpdates;
            const disabled = !state.canWriteUpdates || !data.supported || data.running || !!state.updateAction;
            byId('update-check').disabled = disabled;
            byId('update-apply').disabled = disabled || !data.enabled || !data.available;
            clearTimeout(state.updateTimer);
            if (data.running) {
                state.updateTimer = window.setTimeout(() => void refreshUpdate(true), 4000);
            }
        }

        async function refreshUpdate(retry = false) {
            try {
                const result = await api('status', undefined, '', 'update');
                if (state.updateAction) {
                    return;
                }
                const previous = state.update;
                renderUpdate(result);
                if (previous?.running && !result.running) {
                    const installed = previous.installed && previous.installed !== result.installed;
                    notice(updateMessage(result.message || (installed ? 'Update installed.' : 'Update ended. Check package status.')),
                        result.phase === 'failed' ? 'danger' : 'success');
                }
            } catch (error) {
                if (retry && Date.now() < (state.update?.pollUntil || 0)) {
                    state.updateTimer = window.setTimeout(() => void refreshUpdate(true), 4000);
                    return;
                }
                notice(errorMessage(error, 'Could not read package update status.'), 'danger');
            }
        }

        function restoreAvailability() {
            const selected = Boolean(byId('backup-file').files[0]);
            const localEnabled = state.settings?.enabled === true;
            const tailnetEnabled = coverageSettings(true)?.enabled === true;
            const enabled = localEnabled || tailnetEnabled;
            byId('backup-check').disabled = !selected || enabled || state.busy;
            byId('backup-restore').disabled = !state.backup || enabled || state.busy;
            byId('backup-stop-tailnet').hidden = !tailnetEnabled;
            byId('private-check').disabled = !byId('private-file').files[0] || state.busy;
            byId('private-restore').disabled = !state.privateBackup || enabled || state.busy;
            if (enabled) {
                byId('backup-preview').textContent = localEnabled && tailnetEnabled
                    ? 'Turn off Local routing in Local Network and Tailscale routing below before restoring a backup.'
                    : localEnabled ? 'Turn off Local routing in Local Network before restoring a backup.'
                        : 'Turn off Tailscale routing below before restoring a backup.';
            } else if (!state.backup) {
                byId('backup-preview').textContent = '';
            }
            if (enabled) {
                byId('private-preview').textContent = 'Turn off Local and Tailscale Blank VPN routing before restoring private data.';
            } else if (!state.privateBackup) {
                byId('private-preview').textContent = '';
            }
        }

        function setUpdateAccess(data) {
            state.canManageUpdates = data.canManageUpdates === true && !insecureWebGui;
            state.canWriteUpdates = data.canWriteUpdates === true && state.canManageUpdates;
        }

        async function recoverUpdateAccess() {
            if (insecureWebGui || state.updateAccessRequest) return;
            state.updateAccessRequest = api('dashboardUpdateAccess');
            try {
                const access = await state.updateAccessRequest;
                if (state.dashboardReady) return;
                setUpdateAccess(access);
                renderSystem();
                if (state.section === 'system' && state.canManageUpdates) await refreshUpdate();
            } catch {
                if (!state.dashboardReady) {
                    setUpdateAccess({});
                    renderSystem();
                }
            } finally {
                state.updateAccessRequest = null;
            }
        }

        function renderSystem() {
            byId('system-updates').hidden = !state.canManageUpdates;
            byId('system-backups').hidden = !state.canManageBackups || !state.dashboardReady;
            byId('private-backups').hidden = !state.canManagePrivateBackups || !state.dashboardReady;
            restoreAvailability();
        }

        function renderPanels() {
            for (const panel of root.querySelectorAll('[data-bv-panel]')) {
                const system = panel.dataset.bvPanel === 'system';
                const selected = panel.dataset.bvPanel === state.section ||
                    (panel.id === 'bv-network-page' && state.section === 'tailscale');
                panel.hidden = !selected || (!system && !state.settings);
                panel.inert = !system && !state.dashboardReady;
            }
        }

        function showSection(section) {
            if (state.bulkPing.kind && section !== state.bulkPing.kind) {
                state.bulkPing.stop = true;
            }
            state.section = section;
            try { sessionStorage.setItem('blankvpn-section-v1', section); } catch { /* Browser storage is optional. */ }
            if (section === 'network' || section === 'tailscale') {
                selectRoutingScope(section === 'tailscale' ? 'tailscale' : 'local', false);
            }
            for (const button of root.querySelectorAll('[data-bv-section]')) {
                const active = button.dataset.bvSection === section;
                button.setAttribute('aria-pressed', String(active));
            }
            renderPanels();
            if (!state.dashboardReady && section !== 'system') return;
            if (section === 'proxies' && state.canManage && !state.proxyCatalogLoaded) {
                void refreshProxyCatalog();
            }
            if (section === 'tor') {
                void refreshTor();
                void refreshTorUpdate();
            }
            if (section === 'groups' && state.canManage && !state.proxyCatalogLoaded) {
                void refreshProxyCatalog();
            }
            if (section === 'proxies' && state.canManageCores && !state.coreStatusAttempted) {
                void refreshCores();
            }
            if (section === 'vpns') {
                renderProvider();
                renderProfiles();
                restoreSavedLogin();
            }
            if (section === 'proxies') {
                renderProxyCatalog();
            }
            if (section === 'smart') {
                renderServices();
            }
            if (section === 'groups') {
                renderGroups();
            }
            if (section === 'system') {
                renderSystem();
                if (!state.dashboardReady) {
                    void recoverUpdateAccess();
                } else if (state.canManageUpdates) {
                    void refreshUpdate();
                }
            }
            if (section === 'network' || section === 'tailscale') {
                renderSettings();
                if (section === 'tailscale') renderTailscale();
            } else {
                byId('assignment').hidden = true;
                state.editing = null;
                closeNetworkDevice();
            }
        }

        function renderTor() {
            const status = state.tor;
            if (!status) return;
            byId('tor-status').textContent = !status.installed ? status.message :
                !status.running ? 'Tor service is stopped or still starting.' :
                status.clientEnabled && status.exitCountryApplied === false ? 'Tor is running, but its saved exit country preference is not applied yet. Refresh status or save again.' :
                status.clientEnabled && status.circuitEstablished === false ? 'Tor is building a circuit. It will retry failed paths automatically.' :
                status.bootstrapProgress === 100 ? 'Tor is ready (100% bootstrapped). Check Connection to confirm the current exit IP.' :
                Number.isInteger(status.bootstrapProgress) ? 'Tor is connecting (' + status.bootstrapProgress + '% bootstrapped).' :
                'Tor service is running. Bootstrap status is unavailable.';
            byId('tor-host-activity').textContent = !status.installed || !status.hostEnabled ? 'Exit hosting is off.' :
                !status.running ? 'Exit hosting is configured, but Tor is stopped.' :
                status.orReachable === true ? 'Tor confirms the relay port is reachable.' :
                status.orReachable === false ? 'Tor has not confirmed the relay port is reachable. Check the upstream port forward.' :
                'Tor relay reachability is unavailable.';
            byId('tor-client').checked = status.clientEnabled === true;
            byId('tor-exit-country').value = status.exitCountry || '';
            byId('tor-exit-country').disabled = !status.installed || !state.canManage;
            byId('tor-lan-status').textContent = status.lanSocksEnabled ?
                (status.lanLinkUp === false ? 'Enabled · LAN port disconnected' : 'Enabled') :
                status.clientEnabled ? 'Tor is starting or LAN access is unavailable.' : 'Disabled';
            byId('tor-lan-host').value = status.lanSocksHost || '';
            byId('tor-lan-port').value = status.lanSocksPort || '';
            byId('tor-lan-network').textContent = status.lanSocksNetwork
                ? 'Access is limited to ' + status.lanSocksNetwork + '. The router LAN port and Wi-Fi access point must be connected.'
                : 'Configure a static LAN IPv4 address before enabling Tor.';
            byId('tor-tailnet-status').textContent = status.tailnetSocksEnabled ? 'Enabled · tailnet only' :
                status.tailnetSocksConflict ? 'Port 19050 is assigned to another Tailscale service.' :
                status.clientEnabled && status.tailnetSocksHost ? 'Connecting or unavailable.' :
                status.clientEnabled ? 'Tailscale is not connected.' : 'Disabled';
            byId('tor-tailnet-host').value = status.tailnetSocksHost || '';
            byId('tor-tailnet-port').value = status.tailnetSocksPort || 19050;
            byId('tor-tailnet-guide').textContent = status.tailnetSocksEnabled ?
                'The router forwards this tailnet port to its internal Tor SOCKS listener.' :
                status.tailnetSocksConflict ? 'Free port 19050 in Tailscale Serve, then refresh status.' :
                status.clientEnabled ? 'Blank VPN enables this path automatically when Tailscale connects.' :
                'Enable TOR to allow authorized tailnet devices to use this SOCKS5 endpoint.';
            byId('tor-internal-endpoint').textContent = '127.0.0.1:' + (status.socksPort || 9050);
            byId('tor-host').checked = status.hostEnabled === true;
            byId('tor-host-fields').hidden = !byId('tor-host').checked;
            byId('tor-nickname').value = status.nickname || '';
            byId('tor-contact').value = status.contact || '';
            byId('tor-address').value = status.address || '';
            byId('tor-port').value = status.orPort || 9001;
            byId('tor-bandwidth').value = status.bandwidth || 2048;
            byId('tor-client').disabled = !status.installed || !state.canManage;
            byId('tor-save').disabled = !status.installed || !state.canManage;
            byId('tor-host').disabled = !status.installed || !state.canManage;
            byId('tor-host-save').disabled = !status.installed || !state.canManage;
            byId('tor-check').disabled = !status.installed || !status.clientEnabled;
            byId('tor-refresh').disabled = !status.installed;
        }

        function refreshTor() {
            if (!state.torRequest) {
                state.torRequest = api('torStatus').then((status) => {
                    state.tor = status;
                    renderTor();
                }).catch((error) => {
                    byId('tor-status').textContent = error.message;
                }).finally(() => { state.torRequest = null; });
            }
            return state.torRequest;
        }

        function renderTorUpdate(data) {
            const wasRunning = state.torUpdate?.running;
            state.torUpdate = data;
            const installed = data.installed || {};
            const available = data.available || {};
            byId('tor-update-versions').textContent = 'Installed: os-tor ' + (installed['os-tor'] || 'unknown') +
                ' · Tor ' + (installed.tor || 'unknown') +
                (Object.keys(available).length ? ' · Available: ' + Object.entries(available)
                    .map(([name, version]) => name + ' ' + version).join(', ') : '');
            byId('tor-update-status').textContent = data.message || '';
            const writable = state.canManage && !insecureWebGui && !data.running;
            byId('tor-update-check').disabled = !writable;
            byId('tor-update-apply').disabled = !writable || !Object.keys(available).length;
            clearTimeout(state.torUpdateTimer);
            if (data.running) {
                state.torUpdateTimer = window.setTimeout(() => void refreshTorUpdate(), 4000);
            } else if (wasRunning && data.phase === 'succeeded') {
                void refreshTor();
            }
        }

        async function refreshTorUpdate() {
            try {
                renderTorUpdate(await api('torStatus', undefined, '', 'update'));
            } catch (error) {
                byId('tor-update-status').textContent = errorMessage(error, 'Tor update status is unavailable.');
            }
        }

        function profileName(id) {
            const profile = state.profiles.find((item) => item.id === id);
            const group = state.groups.find((item) => item.id === id);
            const proxy = typeof id === 'string' && id.startsWith('proxy-')
                ? state.proxyNodes.find((item) => 'proxy-' + item.id === id) : null;
            return id === bypassDestination ? 'Bypass (direct internet)'
                : group ? group.name : profile?.name || profile?.relay || proxy?.name || (id ? 'Unavailable server' : 'Normal internet');
        }

        function networkName(id) {
            if (id === 'tailscale0') {
                return 'Tailscale exit node';
            }
            const entry = state.availableInterfaces.find((item) => item.id === id);
            if (!entry) {
                return shown(id);
            }
            return entry.device && entry.name !== entry.device
                ? [entry.device, entry.name].filter(Boolean).join(' · ') : (entry.device || entry.name || id);
        }

        function networkRouteStatus(route, mode) {
            if (route.statusKnown === false) {
                return 'Firewall status unavailable';
            }
            const server = state.profiles.find((profile) => profile.interface === route.gateway);
            const status = route.wanFallback ? 'Direct internet fallback'
                : route.outage ? (mode === 'full_multi' ? 'Base server unavailable · Default traffic blocked'
                    : 'Kill Switch blocking internet')
                : server?.name || route.gateway || (route.blocked ? 'Internet blocked'
                    : usesBaseServer(mode) ? 'Base route unavailable' : mode === 'multi' ? 'Multi-Path' : 'Regular internet');
            const count = route.blockedServices || 0;
            return status + (count > 0 ? ' · ' + count + ' Multi-Path ' + (count === 1 ? 'list blocked' : 'lists blocked') : '');
        }

        function deviceServerPayload(assignment, discovered, kind, server, requestedKillSwitch, requestedTorrentMode) {
            const noRoute = server === noRouteServer;
            const blocked = server === blockServer;
            const multipath = ['multi', 'full_multi'].includes(assignment?.mode);
            const mode = blocked ? 'blocked' : multipath ? noRoute ? 'multi' : 'full_multi'
                : noRoute ? 'disabled' : 'full';
            const torrentMode = mode === 'full' && (typeof requestedTorrentMode === 'boolean'
                ? requestedTorrentMode : assignment?.torrentMode === true);
            const killSwitch = torrentMode || (mode === 'full_multi' || mode === 'full') &&
                (typeof requestedKillSwitch === 'boolean' ? requestedKillSwitch
                    : assignment ? (assignment.killSwitch ?? (assignment.failure === 'block')) === true
                        : true);
            const backup = !noRoute && !blocked && assignment?.backup && assignment.backup !== server ? assignment.backup : '';
            const failure = blocked || killSwitch ? 'block'
                : mode === 'full' && assignment?.failure === 'backup' && backup ? 'backup' : 'wan';
            const reserveIp = kind === 'lan' && discovered?.reserveIp && discovered.canUseInterface &&
                (!assignment || assignment.bindMac === true);
            return {
                ...(assignment ? {id: assignment.id} : {}),
                reserveIp: Boolean(reserveIp),
                ip: assignment?.ip || discovered?.ip || '',
                interface: assignment?.interface || discovered?.interface || '',
                mac: assignment?.mac || discovered?.mac || '',
                alternateMac: assignment?.alternateMac || '',
                ipv6: assignment?.ipv6 || discovered?.ipv6 || '',
                kind, mode, label: assignment?.label || discovered?.label || '',
                profile: noRoute || blocked ? '' : server, backup: failure === 'backup' ? backup : '',
                killSwitch, torrentMode, failure,
                onDemand: assignment?.onDemand !== false,
                ...(kind === 'lan' ? {bindMac: assignment ? assignment.bindMac === true
                    : discovered?.macBindingSupported === true} : {}),
                switchNow: true
            };
        }

        async function recoverAssignmentSave(payload, onSuccess) {
            const dashboard = await api('dashboard');
            const saved = list(dashboard.assignments).find((row) => payload.id ? row.id === payload.id
                : payload.kind === 'tailnet' ? row.kind === 'tailnet' && row.ip === payload.ip
                    : row.kind !== 'tailnet' && row.interface === payload.interface && row.mac === payload.mac);
            if (!saved || saved.mode !== payload.mode || (saved.profile || '') !== (payload.profile || '') ||
                (saved.alternateMac || '') !== (payload.alternateMac || '') ||
                saved.killSwitch !== payload.killSwitch || saved.torrentMode !== payload.torrentMode) {
                return false;
            }
            onSuccess?.({recovered: true});
            await refreshDashboard();
            return true;
        }

        function deviceAddressSort(address) {
            const parts = String(address || '').split('.').map(Number);
            return parts.length === 4 && parts.every((part) => Number.isInteger(part) && part >= 0 && part <= 255)
                ? parts.reduce((value, part) => value * 256 + part, 0) : Number.MAX_SAFE_INTEGER;
        }

        function sortDeviceRows(rows) {
            const offline = ({device, assignment, memberDevices = []}) => {
                if (memberDevices.some((item) => item.online === true)) return false;
                if (device) return device.online === false;
                return assignment?.kind === 'tailnet' ? state.tailnetStatusAvailable : !state.discoveryTruncated;
            };
            const name = ({device, assignment}) => assignment?.label || device?.name || device?.ipv4 || assignment?.ip || '';
            const address = ({device, assignment}) => device?.ipv4 || assignment?.effectiveIp || assignment?.ip || '';
            rows.sort((a, b) => {
                const availability = Number(offline(a)) - Number(offline(b));
                if (availability) return availability;
                const aKey = a.assignment ? deviceKey({interface: a.assignment.interface, mac: a.assignment.mac,
                    kind: a.assignment.kind, ipv4: a.assignment.ip}) : deviceKey(a.device);
                const bKey = b.assignment ? deviceKey({interface: b.assignment.interface, mac: b.assignment.mac,
                    kind: b.assignment.kind, ipv4: b.assignment.ip}) : deviceKey(b.device);
                const pin = Number(state.devicePins.has(bKey)) - Number(state.devicePins.has(aKey));
                if (pin) return pin;
                const difference = state.deviceSortBy === 'name'
                    ? name(a).localeCompare(name(b), undefined, {numeric: true, sensitivity: 'base'})
                    : deviceAddressSort(address(a)) - deviceAddressSort(address(b));
                return (state.deviceSortDescending ? -difference : difference) ||
                    name(a).localeCompare(name(b), undefined, {numeric: true, sensitivity: 'base'});
            });
        }

        function updateDeviceSortHeadings() {
            for (const control of root.querySelectorAll('[data-bv-device-sort]')) {
                const selected = control.dataset.bvDeviceSort === state.deviceSortBy;
                control.textContent = (control.dataset.bvDeviceSort === 'name' ? 'Device' : 'Address') +
                    (selected ? state.deviceSortDescending ? ' ↓' : ' ↑' : '');
                if (selected) control.parentElement.setAttribute('aria-sort', state.deviceSortDescending ? 'descending' : 'ascending');
                else control.parentElement.removeAttribute('aria-sort');
            }
        }

        function updateObservedCount() {
            const tailnetSelected = byId('routing-scope').value === 'tailscale';
            const body = byId(tailnetSelected ? 'tailnet-device-list' : 'device-list');
            const visibleRows = [...body.rows].filter(row => row.dataset.deviceKey);
            const count = visibleRows.length;
            const online = visibleRows.filter(row => row.cells[2]?.textContent === 'Online').length;
            const rules = state.assignments.filter(row => (row.kind === 'tailnet') === tailnetSelected).length;
            byId('observed').textContent = count + (count === 1 ? ' device found' : ' devices found') +
                ' · ' + rules + (rules === 1 ? ' saved rule' : ' saved rules') + ' · ' + online + ' online';
        }

        function updateAvailabilityDivider(body) {
            const rows = [...body.rows].filter(row => row.dataset.deviceKey);
            for (const row of rows) row.classList.remove('bv-offline-divider');
            const pinnedFirst = (group) => group.sort((a, b) =>
                Number(state.devicePins.has(b.dataset.deviceKey)) - Number(state.devicePins.has(a.dataset.deviceKey)));
            const available = pinnedFirst(rows.filter(row => row.cells[2]?.textContent !== 'Offline'));
            const offline = pinnedFirst(rows.filter(row => row.cells[2]?.textContent === 'Offline'));
            const ordered = [...available, ...offline];
            if (ordered.some((row, index) => row !== rows[index])) {
                const focused = body.contains(document.activeElement) ? document.activeElement : null;
                for (const row of ordered) body.append(row);
                focused?.focus({preventScroll: true});
            }
            if (available.length && offline.length) offline[0].classList.add('bv-offline-divider');
        }

        function renderDeviceRules() {
            const body = byId('device-list');
            const tailnetBody = byId('tailnet-device-list');
            const wholeNetwork = byId('coverage').value === 'network';
            const wholeTailnet = byId('tailnet-coverage').value === 'network';
            const tailnetPolicy = coverageSettings(true);
            const wholeNetworkApplies = wholeNetwork && state.settings?.enabled &&
                state.settings.coverage === 'network' && state.settings.networkMode !== 'disabled';
            const allowBypass = supportsNetworkDeviceBypass(byId('network-mode').value);
            const bypassApplies = wholeNetworkApplies && supportsNetworkDeviceBypass(state.settings.networkMode);
            const savedKillSwitch = bypassApplies && state.settings.networkKillSwitch === true;
            const allowNewBypass = allowBypass && !byId('network-kill').checked;
            byId('add-device').hidden = wholeNetwork;
            byId('device-guide').textContent = wholeNetwork
                ? 'Edit device names here. Device Bypass requires the Whole-Network Kill Switch to be off. To assign individual servers, choose Only Devices I choose.'
                : 'Devices without individual rules inherit Default Connection. Choose a server and press Save to override it. Edit opens advanced routing options.';
            const managed = list(state.settings?.interfaces);
            const transit = list(state.settings?.tailscaleInterfaces);
            const unboundInterfaces = list(state.settings?.killSwitchUnboundInterfaces);
            const nativeTailnet = state.settings?.tailscaleSetup?.ready === true;
            const routeChoices = routingServers().map(exitChoice);
            const lanAssignments = new Map();
            const tailnetByIPv4 = new Map();
            const tailnetByIPv6 = new Map();
            for (const assignment of state.assignments) {
                if (assignment.kind === 'tailnet') {
                    if (assignment.ip && !tailnetByIPv4.has(assignment.ip)) {
                        tailnetByIPv4.set(assignment.ip, assignment);
                    }
                    if (assignment.ipv6 && !tailnetByIPv6.has(assignment.ipv6)) {
                        tailnetByIPv6.set(assignment.ipv6, assignment);
                    }
                } else {
                    for (const mac of [assignment.mac, assignment.alternateMac].filter(Boolean)) {
                        const key = assignment.interface + '/' + mac;
                        if (!lanAssignments.has(key)) {
                            lanAssignments.set(key, assignment);
                        }
                    }
                }
            }
            const seen = new Set();
            const rows = [];
            const grouped = new Map();
            for (const device of [...state.devices, ...state.tailnetDevices]) {
                const tailnet = device.kind === 'tailnet';
                const assignment = tailnet
                    ? tailnetByIPv4.get(device.ipv4) || list(device.ipv6).map((ip) => tailnetByIPv6.get(ip)).find(Boolean)
                    : lanAssignments.get(device.interface + '/' + device.mac);
                if (assignment) {
                    seen.add(assignment.id);
                    if (grouped.has(assignment.id)) {
                        const row = grouped.get(assignment.id);
                        row.memberDevices.push(device);
                        if (row.device.online !== true && device.online === true) row.device = device;
                        continue;
                    }
                }
                const row = {device, assignment, memberDevices: [device]};
                rows.push(row);
                if (assignment) grouped.set(assignment.id, row);
            }
            for (const assignment of state.assignments) {
                if (!seen.has(assignment.id)) {
                    rows.push({device: null, assignment, memberDevices: []});
                }
            }
            sortDeviceRows(rows);
            updateDeviceSortHeadings();
            body.replaceChildren();
            tailnetBody.replaceChildren();
            for (const {device, assignment, memberDevices} of rows) {
                const tailnet = (device?.kind || assignment?.kind) === 'tailnet';
                const row = (tailnet ? tailnetBody : body).insertRow();
                row.dataset.deviceKey = assignment
                    ? deviceKey(assignment.kind === 'tailnet'
                        ? {kind: 'tailnet', ipv4: assignment.ip, ipv6: assignment.ipv6}
                        : {interface: assignment.interface, mac: assignment.mac}) : device ? deviceKey(device) : '';
                row.dataset.deviceMembers = JSON.stringify(memberDevices.map(deviceKey));
                const policy = tailnet ? tailnetPolicy : state.settings;
                const networkDraft = tailnet ? wholeTailnet : wholeNetwork;
                const networkApplies = networkDraft && policy?.enabled && policy.coverage === 'network' && policy.networkMode !== 'disabled';
                const name = assignment?.label || device?.name || device?.ipv4 || assignment?.ip || 'Unnamed device';
                const bindMac = assignment?.bindMac === true;
                const macBindingSupported = device?.macBindingSupported === true;
                const observedIp = device?.currentIpv4 || device?.ipv4 || '';
                const effectiveIp = assignment?.effectiveIp ?? observedIp;
                const reservationIp = assignment?.reservationIp || device?.reservationIpv4 || '';
                const reserveAddress = device?.stable === true ? device.reservationIpv4 || observedIp : observedIp;
                const ip = observedIp || effectiveIp || assignment?.ip || '';
                const online = memberDevices.some((item) => item.online === true);
                const offline = !online && (!tailnet
                    ? device ? device.online === false : Boolean(assignment && !state.discoveryTruncated)
                    : device ? device.online === false : Boolean(assignment && state.tailnetStatusAvailable));
                const ipv6 = list(device?.ipv6 || assignment?.ipv6);
                const routableV6 = ipv6.filter(address => !address.toLowerCase().startsWith('fe80:'));
                const interfaceId = assignment?.interface || device?.interface ||
                    (tailnet && nativeTailnet ? 'tailscale0' : (tailnet && transit.length === 1 ? transit[0] : ''));
                const reserved = tailnet ? Boolean(ip && (nativeTailnet || ipv6.length)) : device?.stable === true;
                const reserveIp = !tailnet && !reserved && Boolean(device?.leaseProvider);
                const canUseInterface = tailnet ? nativeTailnet || transit.length > 0 : managed.includes(interfaceId) && !transit.includes(interfaceId);
                const defaultApplies = !tailnet && (!assignment || assignment.mode === 'default') && canUseInterface && policy?.enabled &&
                    policy.coverage === 'device' && policy.defaultMode && policy.defaultMode !== 'disabled';
                const blocked = assignment?.killSwitchActive === true;
                const paused = assignment?.paused === true;
                const bypass = assignment?.networkBypass === true;
                const networkRoute = networkApplies ? policy.networkRouting?.[interfaceId] : null;
                const waitingForAddress = bindMac && !effectiveIp;
                const staleReservation = !!(observedIp && device?.reservationIpv4 && device.reservationIpv4 !== observedIp);
                const pairedAddress = !tailnet && assignment?.alternateMac && assignment.effectiveIp === ip &&
                    reservationIp === ip && memberDevices.length >= 1 && memberDevices.length <= 2 &&
                    state.devices.filter((item) => item.interface === interfaceId && item.ipv4 === ip).length === memberDevices.length &&
                    memberDevices.every((item) => [assignment.mac, assignment.alternateMac]
                        .some((mac) => mac.toLowerCase() === item.mac?.toLowerCase()) &&
                        item.ipv4 === ip && item.interface === interfaceId &&
                        (!item.ipv4Addresses || item.ipv4Addresses.every((address) => address === ip)) &&
                        (!item.reservationIpv4 || item.reservationIpv4 === ip));
                let status;
                if (networkRoute?.outage) {
                    status = networkRouteStatus(networkRoute, policy.networkMode);
                } else if (wholeNetwork && !tailnet && bypass) {
                    status = 'Bypass saved';
                    if (bypassApplies && canUseInterface) {
                        if (savedKillSwitch || assignment.networkBypassStatus === 'kill-switch') {
                            status = 'Bypass paused by Kill Switch';
                        } else if (assignment.networkBypassStatus === 'direct') {
                            status = 'Direct internet';
                        } else if (assignment.networkBypassStatus === 'guard') {
                            status = 'Direct internet unavailable';
                        } else if (waitingForAddress) {
                            status = 'Waiting for device address';
                        } else if (assignment.networkBypassStatus === 'pending') {
                            status = 'Bypass pending';
                        }
                    }
                } else if (networkApplies && canUseInterface) {
                    status = networkRoute ? networkRouteStatus(networkRoute, policy.networkMode) : 'Covered by network rule';
                } else if (!tailnet && device?.addressConflict && !pairedAddress) {
                    status = 'DHCP address conflict';
                } else if (defaultApplies) {
                    status = 'Default Connection';
                } else if (assignment) {
                    status = assignment.mode === 'default' ? 'No individual rule' : paused ? 'Disabled'
                        : networkDraft ? 'Individual rule paused' : !policy?.enabled
                        ? 'Saved · Routing off' : waitingForAddress ? 'Waiting for DHCP' : assignment.appliedRoute || 'Rule saved';
                } else if (!canUseInterface) {
                    status = tailnet ? 'Exit node setup needed' : 'Interface outside coverage';
                } else if (tailnet && !wholeTailnet) {
                    status = 'No VPN or Proxy · local ISP';
                } else if (macBindingSupported && reserved) {
                    status = 'Ready to follow MAC';
                } else if (!reserved && !reserveIp) {
                    status = tailnet ? 'Both Tailscale addresses needed' : 'DHCP reservation needed';
                } else {
                    status = reserveIp ? 'Current lease can be reserved' : 'Ready to assign';
                }
                const addresses = [...new Set([(bindMac ? effectiveIp || observedIp || reservationIp || assignment.ip : ip),
                    ...list(device?.ipv4Addresses), ...ipv6].filter(Boolean))];
                const identity = [assignment?.mac || device?.mac, assignment?.alternateMac || '',
                    device?.arpConfirmed === false ? 'DHCP lease' : ''];
                const deviceCell = cell(row, name, 'Device', tailnet ? 'Tailscale' : identity.filter(Boolean).join(' · '));
                const deviceTitle = document.createElement('span');
                deviceTitle.className = 'bv-device-card-title';
                deviceTitle.textContent = name;
                deviceCell.firstChild.replaceWith(deviceTitle);
                if (!tailnet) deviceCell.title = identity.filter(Boolean).join(' · ');
                setOfflineBadge(deviceCell, offline, tailnet);
                if (state.canManage) {
                    const pinned = state.devicePins.has(row.dataset.deviceKey);
                    const pin = button(pinned ? 'Unpin' : 'Pin', async () => {
                        if (state.pinBusy) return;
                        state.pinBusy = true;
                        const priorPins = [...state.devicePins];
                        if (pinned) state.devicePins.delete(row.dataset.deviceKey);
                        else state.devicePins.add(row.dataset.deviceKey);
                        const pins = [...state.devicePins];
                        try {
                            localStorage.setItem('blankvpn-device-pins', JSON.stringify(pins));
                        } catch {
                            // Router configuration remains the saved source of pins.
                        }
                        renderDeviceRules();
                        try {
                            await api('setDevicePins', {pins});
                            state.settings.devicePins = pins;
                            state.settings.devicePinsSaved = true;
                        } catch (error) {
                            state.devicePins = new Set(priorPins);
                            try {
                                localStorage.setItem('blankvpn-device-pins', JSON.stringify(priorPins));
                            } catch {}
                            notice(errorMessage(error, 'Could not save pinned devices.'), 'error');
                        } finally {
                            state.pinBusy = false;
                            renderDeviceRules();
                        }
                    }, (pinned ? 'Unpin ' : 'Pin ') + name);
                    pin.disabled = state.pinBusy;
                    pin.classList.add('bv-device-pin');
                    deviceCell.append(pin);
                }
                const addressDetail = addresses.slice(1);
                if (waitingForAddress) {
                    if (observedIp) {
                        addressDetail.push(device.online === false ? 'Last reported lease' : 'Discovered IP');
                    }
                    const addAddressDetail = (label, address) => {
                        if (address && address !== observedIp) {
                            addressDetail.push(addresses[0] === address ? label : label + ' ' + address);
                        }
                    };
                    addAddressDetail('DHCP reservation', reservationIp !== assignment.ip ? reservationIp : '');
                    addAddressDetail('Saved IP', assignment.ip);
                }
                cell(row, addresses[0], 'Address', addressDetail.join(' · '));
                cell(row, online ? 'Online' : offline ? 'Offline' : 'Unknown', 'Availability');
                const discovered = device ? {
                    ip: waitingForAddress ? assignment.ip : ip, reserveAddress, effectiveIp,
                    ipv6: tailnet || routableV6.length === 1 ? routableV6[0] : '',
                    interface: interfaceId, mac: device.mac, label: (device.name || '').replace(/[<>]/g, '').slice(0, 80),
                    reserved, reserveIp: reserveIp && !offline, canUseInterface, macBindingSupported,
                    addressConflict: device.addressConflict === true
                } : null;
                const keepReady = assignment && (tailnet || assignment.mode === 'full_multi');
                const onDemand = assignment?.mode === 'full' && assignment.onDemand !== false && !keepReady;
                const ruleDetail = pairedAddress ? [] : [assignment?.profile ? profileName(assignment.profile) : '',
                    onDemand ? 'On Demand' : keepReady && usesBaseServer(assignment.mode) ? 'Always on' : ''];
                if (bindMac && !pairedAddress) {
                    ruleDetail.push('Follows MAC address');
                }
                const networkRule = networkApplies && canUseInterface;
                const bypassActive = networkRule && !tailnet && bypassApplies && assignment?.networkBypassStatus === 'direct' && !savedKillSwitch;
                const rule = networkRule ? (bypassActive ? 'Bypass VPN' : (modes[policy.networkMode] || 'Whole-Network coverage'))
                    : networkDraft ? (assignment && assignment.mode !== 'default' ? 'Individual rule saved' : 'No rule')
                        : defaultApplies ? modes[policy.defaultMode] || 'Default Connection'
                            : assignment ? modes[assignment.mode] || 'No rule' : 'No rule';
                const ruleNote = networkRule && !bypassActive && usesBaseServer(policy.networkMode)
                    ? 'Configured server · ' + profileName(policy.networkProfile)
                    : networkDraft ? '' : defaultApplies ? 'Default Connection' : ruleDetail.filter(Boolean).join(' · ');
                const serverCell = cell(row, '', 'Server');
                serverCell.replaceChildren();
                const server = document.createElement('select');
                server.className = 'form-control bv-device-server';
                server.setAttribute('aria-label', 'Server for ' + name);
                const currentServer = networkDraft ? (usesBaseServer(policy?.networkMode) ? policy.networkProfile
                    : policy?.networkMode === 'blocked' ? blockServer : noRouteServer)
                    : assignment && usesBaseServer(assignment.mode) ? assignment.profile
                        : assignment?.mode === 'blocked' ? blockServer
                            : defaultApplies && usesBaseServer(policy.defaultMode) ? policy.defaultProfile
                                : defaultApplies && policy.defaultMode === 'blocked' ? blockServer
                            : noRouteServer;
                const choices = [{value: noRouteServer, label: defaultApplies && policy.defaultMode === 'multi'
                    ? 'Default Multi-Path' : 'Local ISP (No VPN or Proxy)'},
                    {value: blockServer, label: 'Block internet'}, ...routeChoices];
                if (currentServer && !choices.some((choice) => choice.value === currentServer)) {
                    choices.push({value: currentServer, label: 'Unavailable · ' + profileName(currentServer)});
                }
                const drafted = state.deviceServerDrafts.get(row.dataset.deviceKey);
                const selectedServer = drafted && choices.some((choice) => choice.value === drafted) ? drafted : currentServer;
                if (drafted && selectedServer !== drafted) {
                    state.deviceServerDrafts.delete(row.dataset.deviceKey);
                }
                options(server, choices, null, selectedServer);
                const serverEditable = state.canManage && !networkDraft && !paused && canUseInterface &&
                    (!assignment || ['full', 'multi', 'full_multi', 'default', 'disabled', 'blocked'].includes(assignment.mode)) &&
                    (assignment || (device && ip && !device.addressConflict &&
                        (tailnet ? reserved : device.mac && (reserved || (reserveIp && !offline)))));
                server.disabled = !serverEditable;
                serverCell.append(server);
                const statusDetail = [];
                if (!tailnet && !canUseInterface) {
                    statusDetail.push('Select this interface in Routing coverage and save.');
                }
                if (staleReservation) {
                    statusDetail.push('DHCP reservation is ' + device.reservationIpv4 + '. Update it to match the current address.');
                } else if (!tailnet && device?.addressConflict && !pairedAddress) {
                    statusDetail.push('IP conflict');
                }
                if (!networkDraft && !paused && assignment?.killSwitch && (!pairedAddress || blocked)) {
                    statusDetail.push(blocked ? 'Kill Switch blocking internet' : 'Kill Switch on');
                }
                if (!networkDraft && !tailnet && unboundInterfaces.includes(interfaceId)) {
                    statusDetail.push('Internet is blocked on this interface until the protected device has a confirmed IPv4 address.');
                }
                const displayedStatus = pairedAddress && status === profileName(assignment.profile)
                    ? 'Tunnel active' : status;
                cell(row, rule, 'Routing', [ruleNote, displayedStatus, ...statusDetail].filter(Boolean).join(' · '));
                const torrentCell = row.insertCell();
                torrentCell.setAttribute('role', 'cell');
                torrentCell.dataset.label = 'Torrent Mode';
                const torrent = document.createElement('input');
                torrent.type = 'checkbox';
                torrent.setAttribute('aria-label', 'Torrent Mode for ' + name);
                const savedTorrent = !networkRule && assignment?.torrentMode === true;
                const torrentDraft = state.deviceTorrentDrafts.get(row.dataset.deviceKey);
                torrent.checked = typeof torrentDraft === 'boolean' ? torrentDraft : savedTorrent;
                const killCell = row.insertCell();
                killCell.setAttribute('role', 'cell');
                killCell.dataset.label = 'Kill Switch';
                const kill = document.createElement('input');
                kill.type = 'checkbox';
                kill.setAttribute('aria-label', 'Kill Switch for ' + name);
                const savedKill = networkRule ? policy.networkKillSwitch === true
                    : defaultApplies ? policy.defaultKillSwitch === true : assignment?.killSwitch === true;
                const killDraft = state.deviceKillDrafts.get(row.dataset.deviceKey);
                kill.checked = typeof killDraft === 'boolean' ? killDraft : savedKill;
                const updateKillAvailability = () => {
                    const selectedMode = server.value === blockServer ? 'blocked'
                        : server.value === noRouteServer ? (['multi', 'full_multi'].includes(assignment?.mode) ? 'multi' : 'disabled')
                            : ['multi', 'full_multi'].includes(assignment?.mode) ? 'full_multi' : 'full';
                    const available = selectedMode === 'full' || selectedMode === 'full_multi';
                    kill.disabled = !serverEditable || !available;
                    torrent.disabled = !serverEditable || selectedMode !== 'full';
                    if (torrent.disabled) torrent.checked = false;
                    else if (typeof state.deviceTorrentDrafts.get(row.dataset.deviceKey) === 'boolean') {
                        torrent.checked = state.deviceTorrentDrafts.get(row.dataset.deviceKey);
                    } else {
                        torrent.checked = savedTorrent;
                    }
                    if (!available) kill.checked = selectedMode === 'multi' &&
                        assignment?.mode === 'multi' && savedKill && server.value === currentServer;
                    else if (typeof state.deviceKillDrafts.get(row.dataset.deviceKey) === 'boolean') {
                        kill.checked = state.deviceKillDrafts.get(row.dataset.deviceKey);
                    } else if (selectedMode === 'full' && !assignment) {
                        kill.checked = true;
                    } else {
                        kill.checked = savedKill;
                    }
                    if (torrent.checked) {
                        kill.checked = true;
                        kill.disabled = true;
                    }
                };
                updateKillAvailability();
                torrentCell.append(torrent);
                killCell.append(kill);
                const actionsCell = row.insertCell();
                actionsCell.setAttribute('role', 'cell');
                actionsCell.dataset.label = 'Settings';
                const actions = document.createElement('div');
                actions.className = 'bv-device-actions';
                const testSlot = document.createElement('div');
                testSlot.className = 'bv-device-test-slot';
                const editActions = document.createElement('div');
                editActions.className = 'bv-device-edit-actions';
                actions.append(testSlot, editActions);
                actionsCell.append(actions);
                if (state.canManage) {
                    const editIndividual = () => {
                        openAssignment(assignment, tailnet ? 'tailnet' : 'lan', discovered);
                        if (server.value && server.value !== currentServer) {
                            byId('profile').value = server.value;
                            byId('profile').dispatchEvent(new Event('change'));
                        }
                    };
                    const save = button('Save', (event) => {
                        const selected = server.value;
                        if (!selected || (selected === currentServer && kill.checked === savedKill &&
                            torrent.checked === savedTorrent)) {
                            return;
                        }
                        const payload = deviceServerPayload(assignment, discovered, tailnet ? 'tailnet' : 'lan',
                            selected, kill.checked, torrent.checked);
                        if (payload.reserveIp && !window.confirm('Reserve this IP address and save the rule? OPNsense will reload the DHCP service.')) {
                            return;
                        }
                        const savedDraft = () => {
                            state.deviceServerDrafts.delete(row.dataset.deviceKey);
                            state.deviceKillDrafts.delete(row.dataset.deviceKey);
                            state.deviceTorrentDrafts.delete(row.dataset.deviceKey);
                            if (assignment) {
                                state.tests.delete('device:' + assignment.id);
                            }
                        };
                        void mutate(event.currentTarget, async () => {
                            const result = await api('assign', payload);
                            return {...result, message: result.applied ? 'Device routing applied.'
                                : result.message || 'Device routing saved. Enable device routing to apply it.'};
                        }, 'Device routing saved.', savedDraft,
                        () => recoverAssignmentSave(payload, savedDraft), true);
                    }, 'Save routing for ' + name);
                    save.classList.replace('btn-default', 'btn-primary');
                    const cancel = button('Cancel', () => {
                        state.deviceServerDrafts.delete(row.dataset.deviceKey);
                        state.deviceKillDrafts.delete(row.dataset.deviceKey);
                        state.deviceTorrentDrafts.delete(row.dataset.deviceKey);
                        server.value = currentServer;
                        updateKillAvailability();
                        save.disabled = true;
                        cancel.disabled = true;
                        server.focus();
                    }, 'Cancel routing change for ' + name);
                    const updateDraft = () => {
                        updateKillAvailability();
                        const serverChanged = serverEditable && server.value !== '' && server.value !== currentServer;
                        const killChanged = serverEditable && kill.checked !== savedKill;
                        const torrentChanged = serverEditable && torrent.checked !== savedTorrent;
                        if (serverChanged) {
                            state.deviceServerDrafts.set(row.dataset.deviceKey, server.value);
                        } else {
                            state.deviceServerDrafts.delete(row.dataset.deviceKey);
                        }
                        if (killChanged) state.deviceKillDrafts.set(row.dataset.deviceKey, kill.checked);
                        else state.deviceKillDrafts.delete(row.dataset.deviceKey);
                        if (torrentChanged) state.deviceTorrentDrafts.set(row.dataset.deviceKey, torrent.checked);
                        else state.deviceTorrentDrafts.delete(row.dataset.deviceKey);
                        save.disabled = !serverChanged && !killChanged && !torrentChanged;
                        cancel.disabled = !serverChanged && !killChanged && !torrentChanged;
                    };
                    server.addEventListener('change', updateDraft);
                    kill.addEventListener('change', () => {
                        state.deviceKillDrafts.set(row.dataset.deviceKey, kill.checked);
                        updateDraft();
                    });
                    torrent.addEventListener('change', () => {
                        state.deviceTorrentDrafts.set(row.dataset.deviceKey, torrent.checked);
                        updateDraft();
                    });
                    updateDraft();
                    if (!networkDraft && assignment && policy?.enabled && !paused &&
                        usesBaseServer(assignment.mode) && assignment.profile) {
                        const ping = document.createElement('span');
                        ping.className = 'bv-device-ping';
                        testSlot.append(ping);
                        appendConnectionTest(testSlot, 'pingDeviceRoute', assignment.id, name, {ping});
                    }
                    editActions.append(save);
                    let tailnetToggle = null;
                    let extraAction = null;
                    if (networkDraft && !tailnet) {
                        const eligible = !tailnet && !transit.includes(interfaceId) && canUseInterface && (assignment ||
                            (!device?.addressConflict && device?.mac && ip && (reserved || (reserveIp && !offline))));
                        const showBypass = bypass || (eligible && allowNewBypass);
                        if (assignment || eligible) {
                            editActions.append(button('Edit', () => openNetworkDevice(assignment, discovered, showBypass),
                                'Edit ' + name));
                        }
                        if (showBypass) {
                            const action = bypass ? 'Use network rule' : 'Bypass VPN';
                            extraAction = button(action, (event) => {
                                if (assignment) {
                                    void mutate(event.currentTarget,
                                        () => api('setNetworkDevice', {id: assignment.id, networkBypass: !bypass}),
                                        bypass ? 'Device bypass removed.' : 'Device bypass saved.', closeNetworkDevice);
                                } else {
                                    openNetworkDevice(null, discovered, true, true);
                                }
                            }, action + ' for ' + name);
                        }
                    } else if (networkDraft && tailnet && assignment) {
                        editActions.append(button('Edit', () => openNetworkDevice(assignment, discovered, false), 'Edit ' + name));
                    } else if (!networkDraft && assignment) {
                        editActions.append(button('Edit', editIndividual, 'Edit ' + name));
                        if (tailnet && paused) {
                            tailnetToggle = button('Enable', (event) => {
                                void mutate(event.currentTarget,
                                    () => api('setTailnetRuleEnabled', {id: assignment.id, enabled: true}),
                                    'Tailscale rule enabled.',
                                    () => state.tests.delete('device:' + assignment.id));
                            }, 'Enable ' + name);
                        }
                    } else if ((tailnet || canUseInterface) && device && ip) {
                        editActions.append(button('Edit', editIndividual, 'Edit ' + name));
                    }
                    editActions.append(cancel);
                    if (tailnetToggle) testSlot.prepend(tailnetToggle);
                    if (extraAction) testSlot.prepend(extraAction);
                }
            }
            if (!body.rows.length) {
                empty(body, 'No LAN devices or DHCP leases found. Press Refresh.', 8);
            }
            byId('add-tailnet-peer').hidden = wholeTailnet || (!nativeTailnet && !transit.length);
            if (!tailnetBody.rows.length) {
                empty(tailnetBody, nativeTailnet && !wholeTailnet
                    ? 'No Tailscale peers listed. Add a device by its Tailscale IP.'
                    : 'No Tailscale peers listed.', 8);
            }
            updateAvailabilityDivider(body);
            updateAvailabilityDivider(tailnetBody);
            byId('tailnet-routing-hint').textContent = nativeTailnet || transit.length ? ''
                : state.settings?.tailscaleSetup?.reason || 'Open OPNsense Tailscale settings to finish exit node setup.';
            updateObservedCount();
            state.deviceRulesRendered = true;
        }

        function deviceKey(device) {
            return device.kind === 'tailnet' ? 'tailnet/' + (device.ipv4 || list(device.ipv6)[0] || '')
                : device.interface + '/' + device.mac;
        }

        function setOfflineBadge(deviceCell, offline, tailnet) {
            const existing = deviceCell.querySelector('.bv-offline');
            if (!offline) {
                existing?.remove();
                return;
            }
            const badge = existing || document.createElement('span');
            badge.className = 'bv-offline';
            badge.textContent = 'Offline';
            badge.title = tailnet ? 'Tailscale reports this peer offline' : 'No recent LAN activity detected';
            if (!existing) {
                deviceCell.insertBefore(badge, deviceCell.firstElementChild);
            }
        }

        async function refreshDeviceAvailability() {
            if (state.dashboardRequest || state.deviceAvailabilityRequest) {
                return;
            }
            const revision = state.deviceAvailabilityRevision;
            state.deviceAvailabilityRequest = (async () => {
                const data = await api('deviceAvailability');
                if (revision !== state.deviceAvailabilityRevision) {
                    return;
                }
                const lan = new Map(array(data.devices).map(device => [deviceKey(device), device]));
                const tailnet = new Map(array(data.tailnetDevices).map(device =>
                    [deviceKey({...device, kind: 'tailnet'}), device]));
                state.discoveryTruncated = data.truncated === true;
                state.tailnetStatusAvailable = data.tailnetStatusAvailable === true;
                for (const device of state.devices) {
                    const current = lan.get(deviceKey(device));
                    device.online = data.lanStatusAvailable !== true ? null
                        : current ? current.online === true : state.discoveryTruncated ? null : false;
                }
                for (const device of state.tailnetDevices) {
                    const current = tailnet.get(deviceKey(device));
                    device.online = !state.tailnetStatusAvailable ? null : current ? current.online === true : false;
                }
                const observed = new Map([...state.devices, ...state.tailnetDevices]
                    .map(device => [deviceKey(device), device]));
                for (const [body, isTailnet] of [[byId('device-list'), false], [byId('tailnet-device-list'), true]]) {
                    for (const row of body.rows) {
                        const device = observed.get(row.dataset.deviceKey);
                        const current = isTailnet ? tailnet.get(row.dataset.deviceKey) : lan.get(row.dataset.deviceKey);
                        if (!row.dataset.deviceKey) {
                            continue;
                        }
                        const members = JSON.parse(row.dataset.deviceMembers || '[]')
                            .map(key => observed.get(key)?.online).filter(value => value !== undefined);
                        const memberOnline = members.includes(true) ? true
                            : members.includes(null) ? null : members.length ? false : undefined;
                        const online = memberOnline !== undefined ? memberOnline : device?.online ?? (isTailnet ? !state.tailnetStatusAvailable ? null
                            : current ? current.online === true : false
                            : data.lanStatusAvailable !== true || state.discoveryTruncated ? null
                                : current ? current.online === true : false);
                        setOfflineBadge(row.cells[0], online === false, isTailnet);
                        row.cells[2].textContent = online === true ? 'Online'
                            : online === false ? 'Offline' : 'Unknown';
                    }
                    updateAvailabilityDivider(body);
                }
                updateObservedCount();
            })().catch(() => {
                if (revision !== state.deviceAvailabilityRevision) {
                    return;
                }
                for (const device of [...state.devices, ...state.tailnetDevices]) {
                    device.online = null;
                }
                for (const row of byId('tailnet-device-list').rows) {
                    if (row.dataset.deviceKey) {
                        setOfflineBadge(row.cells[0], false, true);
                        row.cells[2].textContent = 'Unknown';
                    }
                }
                for (const row of byId('device-list').rows) {
                    if (row.dataset.deviceKey) {
                        setOfflineBadge(row.cells[0], false, false);
                        row.cells[2].textContent = 'Unknown';
                    }
                }
                updateAvailabilityDivider(byId('device-list'));
                updateAvailabilityDivider(byId('tailnet-device-list'));
                updateObservedCount();
            }).finally(() => {
                state.deviceAvailabilityRequest = null;
            });
            return state.deviceAvailabilityRequest;
        }

        function profileTestKey(profile) {
            return profile.node ? 'proxy:' + profile.node : 'exit:' + profile.id;
        }

        function updateProfileTests(profiles) {
            // A saved Mysterium node keeps its node ID when moving from a temporary
            // test listener to an assigned tunnel. Results belong to the old path.
            const currentById = new Map(profiles.map((profile) => [profile.id, profile]));
            for (const previous of state.profiles) {
                if (previous.provider !== 'mysterium') continue;
                const current = currentById.get(previous.id);
                if (!current || current.node !== previous.node || current.disabled || previous.disabled) {
                    state.tests.delete(profileTestKey(previous));
                }
            }
            for (const profile of profiles) {
                if (!['mullvad', 'mysterium'].includes(profile.provider) || profile.disabled) continue;
                const key = profileTestKey(profile);
                const test = state.tests.get(key);
                if (!test || test.kind === 'pending' || !(Number(profile.checkedAt) > Number(test.checkedAt || 0))) continue;
                const recovered = ['router probe succeeded', 'proxy probe succeeded'].includes(profile.reachability);
                const failed = ['router probe failed', 'proxy probe failed'].includes(profile.reachability);
                if ((recovered && test.kind !== 'pass') ||
                    (profile.provider === 'mysterium' && failed && test.kind === 'pass')) {
                    state.tests.delete(key);
                }
            }
        }

        function vpnStatus(profile) {
            if (profile.disabled) {
                return 'Disabled';
            }
            const test = state.tests.get(profileTestKey(profile));
            if (test?.kind === 'fail') {
                return 'Error';
            }
            if (test?.kind === 'unverified') {
                return test.unstable ? 'Unstable' : 'Standby';
            }
            if (test?.kind === 'pass' || ['router probe succeeded', 'proxy probe succeeded'].includes(profile.reachability)) {
                return 'Ready';
            }
            if (profile.provider === 'mysterium' && ['router probe failed', 'proxy probe failed'].includes(profile.reachability)) {
                return 'Error';
            }
            return 'Standby';
        }

        function vpnServers() {
            const servers = state.profiles.filter((profile) => profile.kind !== 'proxy' ||
                ['nord', 'mysterium'].includes(profile.provider));
            if (state.vpnFixedOrder) {
                return servers.sort((a, b) => fixedPosition(state.vpnFixedOrder, a.id)
                    - fixedPosition(state.vpnFixedOrder, b.id) || compareServers(a, b));
            }
            if (!state.vpnSortByPing) {
                return servers.sort(compareServers);
            }
            return servers.sort((a, b) =>
                testLatency(a.node ? 'proxy:' + a.node : 'exit:' + a.id)
                - testLatency(b.node ? 'proxy:' + b.node : 'exit:' + b.id) || compareServers(a, b));
        }

        function testLatency(key) {
            const test = state.tests.get(key);
            return test?.kind === 'pass' && Number.isFinite(test.milliseconds) ? test.milliseconds : Infinity;
        }

        function fixedPosition(order, id) {
            const position = order.indexOf(id);
            return position < 0 ? Infinity : position;
        }

        function proxyServers() {
            const nodes = state.proxyNodes.filter((node) => !['nord', 'mysterium', 'tor'].includes(node.provider));
            if (state.proxyFixedOrder) {
                return nodes.sort((a, b) => fixedPosition(state.proxyFixedOrder, a.id)
                    - fixedPosition(state.proxyFixedOrder, b.id));
            }
            if (!state.proxySortByPing) {
                return nodes;
            }
            return nodes.sort((a, b) => {
                const left = testLatency('proxy:' + a.id);
                const right = testLatency('proxy:' + b.id);
                return left === right ? 0 : left - right;
            });
        }

        function profileInUse(id) {
            return state.settings?.networkProfile === id || state.settings?.tailnetNetworkProfile === id
                || state.assignments.some((assignment) => [assignment.profile, assignment.backup].includes(id))
                || state.services.some((service) => service.profile === id);
        }

        function removalReason(kind, item) {
            if (!state.canManage) {
                return 'You do not have permission to remove servers.';
            }
            if (kind === 'vpn') {
                return profileInUse(item.id) ? 'Remove this server from routing policies first.' : '';
            }
            const exit = state.profiles.find((profile) => profile.node === item.id);
            return exit && profileInUse(exit.id) ? 'Remove this server from routing policies first.' : '';
        }

        function serverSelection(kind) {
            return kind === 'vpn' ? state.selectedVpns : state.selectedProxies;
        }

        function selectionItems(kind) {
            return kind === 'vpn' ? vpnServers() : proxyServers();
        }

        function updateServerSelection(kind) {
            const selected = serverSelection(kind);
            const items = selectionItems(kind);
            const removable = new Set(items.filter((item) => !removalReason(kind, item)).map((item) => item.id));
            for (const id of selected) {
                if (!removable.has(id)) {
                    selected.delete(id);
                }
            }
            const all = byId(kind + '-select-all');
            all.checked = removable.size > 0 && selected.size === removable.size;
            all.indeterminate = selected.size > 0 && selected.size < removable.size;
            all.disabled = state.busy || removable.size === 0;
            byId(kind + '-remove-selected').disabled = state.busy || selected.size === 0;
            const protectedCount = items.length - removable.size;
            byId(kind + '-selected-count').textContent = selected.size + ' selected'
                + (kind === 'proxy' && items.length > 50 ? ' across all pages' : '')
                + (protectedCount ? ' · ' + protectedCount + ' unavailable for removal' : '');
            for (const checkbox of root.querySelectorAll('[data-server-selection="' + kind + '"]')) {
                checkbox.checked = selected.has(checkbox.value);
                checkbox.disabled = state.busy || !removable.has(checkbox.value);
            }
        }

        function serverSelectionCell(row, kind, item) {
            const target = row.insertCell();
            target.setAttribute('role', 'cell');
            target.className = 'bv-server-selection-cell';
            const checkbox = document.createElement('input');
            checkbox.type = 'checkbox';
            checkbox.value = item.id;
            checkbox.dataset.serverSelection = kind;
            const name = item.name || item.serverName || item.relay || item.id;
            const reason = removalReason(kind, item);
            checkbox.setAttribute('aria-label', 'Select ' + name + (reason ? '. ' + reason : ''));
            checkbox.title = reason || 'Select ' + name;
            checkbox.disabled = state.busy || Boolean(reason);
            checkbox.checked = serverSelection(kind).has(item.id);
            checkbox.addEventListener('change', () => {
                if (checkbox.checked) {
                    serverSelection(kind).add(item.id);
                } else {
                    serverSelection(kind).delete(item.id);
                }
                updateServerSelection(kind);
            });
            target.append(checkbox);
        }

        function toggleAllServers(kind, checked) {
            const selected = serverSelection(kind);
            selected.clear();
            if (checked) {
                for (const item of selectionItems(kind)) {
                    if (!removalReason(kind, item)) {
                        selected.add(item.id);
                    }
                }
            }
            updateServerSelection(kind);
        }

        async function removeSelectedServers(kind, control) {
            if (state.busy) {
                return;
            }
            updateServerSelection(kind);
            const selected = serverSelection(kind);
            const items = selectionItems(kind).filter((item) => selected.has(item.id));
            const fromSubscription = kind === 'proxy' && items.some((item) =>
                array(item.sources).some((source) => state.proxyFeeds.some((feed) => feed.id === source)));
            if (!items.length || !window.confirm('Remove ' + items.length + ' selected '
                + (kind === 'vpn' ? 'VPN' : 'proxy') + ' server' + (items.length === 1 ? '' : 's') + ' from this router?'
                + (fromSubscription ? ' Their subscriptions will remain. Refreshing a subscription can import its servers again.' : ''))) {
                return;
            }
            const selection = kind === 'vpn' ? {
                profiles: items.filter((item) => !(item.node && ['nord', 'mysterium'].includes(item.provider))).map((item) => item.id),
                nodes: items.filter((item) => item.node && ['nord', 'mysterium'].includes(item.provider)).map((item) => item.node)
            } : items.map((item) => item.id);
            await mutate(control, () => api(kind === 'vpn' ? 'removeProfiles' : 'removeProxyNodes', {
                selection: JSON.stringify(selection)
            }), items.length + ' server' + (items.length === 1 ? '' : 's') + ' removed.', () => {
                for (const item of items) {
                    selected.delete(item.id);
                    state.tests.delete(kind === 'proxy' || item.node ? 'proxy:' + (item.node || item.id) : 'exit:' + item.id);
                    if (state.nameEditor?.id === (item.node || item.id)) {
                        state.nameEditor = null;
                    }
                }
                state.proxyCatalogLoaded = false;
            });
            updateServerSelection(kind);
        }

        function renderBulkPingControls(kind, count) {
            for (const mode of ['all', 'sort']) {
                const control = byId(kind === 'vpns' ? 'vpn-ping-' + mode : 'proxy-ping-' + mode);
                const active = state.bulkPing.kind === kind && state.bulkPing.sort === (mode === 'sort');
                control.textContent = (active ? 'Stop ' : '') + (mode === 'sort' ? 'Test & Sort' : 'Test All');
                control.disabled = !count || (Boolean(state.bulkPing.kind) && !active);
            }
        }

        function renderProfiles() {
            const body = byId('profile-list');
            const vpns = vpnServers();
            renderBulkPingControls('vpns', vpns.length);
            if (!vpns.length) {
                empty(body, 'No VPN servers have been added.', 7);
            } else {
                body.replaceChildren();
                for (const profile of vpns) {
                    const row = body.insertRow();
                    const used = state.assignments.filter((assignment) =>
                        [assignment.profile, assignment.backup].includes(profile.id)).length;
                    serverSelectionCell(row, 'vpn', profile);
                    const name = cell(row, profile.name || profile.relay, '', used + ' device assignment' + (used === 1 ? '' : 's'));
                    name.dataset.serverName = profile.id;
                    name.querySelector('small').title = name.querySelector('small').textContent;
                    const server = cell(row, providerName(profile), '', profile.relay || profile.providerServer || profile.gateway || profile.protocol || 'Imported WireGuard');
                    server.querySelector('small').title = server.querySelector('small').textContent;
                    const status = cell(row, vpnStatus(profile), 'Status');
                    status.className = 'bv-vpn-status';
                    status.dataset.vpnStatus = profile.id;
                    status.setAttribute('aria-live', 'polite');
                    const port = profile.port || state.proxyNodes.find((node) => node.id === profile.node)?.port;
                    cell(row, port || '—', 'Port');
                    const ping = cell(row, '', 'Test result');
                    ping.className = 'bv-ping-cell';
                    const actions = serverControls(row);
                    const remove = button('Remove', (event) => removeProfile(profile, event.currentTarget),
                        'Remove ' + profileName(profile.id));
                    remove.disabled = Boolean(removalReason('vpn', profile));
                    remove.title = removalReason('vpn', profile);
                    if (state.canManage) {
                        const dormant = profile.node && profile.id.startsWith('proxy-');
                        appendConnectionTest(actions, dormant ? 'testProxyNode' : 'testExit',
                            dormant ? profile.node : profile.id, profileName(profile.id),
                            {nodeId: profile.node, disabled: profile.disabled === true, ping});
                        const edit = nameEditor(row, profile.name || profile.relay, profile.node || profile.id,
                            profile.node ? 'renameProxyNode' : 'renameProfile', renderProfiles, (name) => { profile.name = name; },
                            profile.relay ? (editor) => mullvadPortEditor(profile, editor) : null);
                        if (edit) {
                            actions.append(edit);
                        }
                        actions.append(remove);
                    }
                }
            }

            updateServerSelection('vpn');
            const choices = routingServers().map(exitChoice);
            const select = byId('profile');
            const selected = select.value;
            if (selected && !choices.some((choice) => choice.value === selected)) {
                choices.push({value: selected, label: 'Unavailable VPN profile'});
            }
            options(select, choices, 'Normal internet', selected);
            updateFailure();
        }

        function checkedInterfaces(id) {
            return [...byId(id).querySelectorAll('input:checked')].map((input) => input.value);
        }

        function availablePorts() {
            return [...state.availableInterfaces].sort((a, b) => {
                if (a.id === 'lan' || b.id === 'lan') {
                    return Number(b.id === 'lan') - Number(a.id === 'lan');
                }
                return (a.device || a.id).localeCompare(b.device || b.id, undefined, {numeric: true});
            });
        }

        function renderInterfaceChoices(id, ports, selected, emptyText) {
            const target = byId(id);
            target.replaceChildren();
            const missing = selected.filter((value) => !ports.some((port) => port.id === value));
            for (const port of [...ports, ...missing.map((value) => ({id: value, name: 'Unavailable interface'}))]) {
                const label = document.createElement('label');
                const input = document.createElement('input');
                input.type = 'checkbox';
                input.value = port.id;
                input.checked = selected.includes(port.id);
                const title = document.createElement('span');
                title.textContent = port.device || port.id;
                if (port.name && port.name !== port.device) {
                    const alias = document.createElement('small');
                    alias.textContent = port.name;
                    title.append(alias);
                }
                label.append(input, title);
                target.append(label);
            }
            if (!target.children.length) {
                const note = document.createElement('p');
                note.className = 'text-muted';
                note.textContent = emptyText;
                target.append(note);
            }
        }

        function renderInterfaceRules(ports, settings) {
            const target = byId('interface-rules');
            target.replaceChildren();
            for (const port of ports) {
                const label = document.createElement('label');
                label.dataset.interface = port.id;
                label.textContent = networkName(port.id);
                const select = document.createElement('select');
                select.className = 'form-control';
                select.append(new Option('Use device rules', ''), new Option('Use Multi-Path domain lists', 'smart'),
                    new Option('Block devices without a rule', 'strict'));
                select.value = list(settings.strictInterfaces).includes(port.id) ? 'strict'
                    : list(settings.smartInterfaces).includes(port.id) ? 'smart' : '';
                if (list(settings.tailscaleInterfaces).includes(port.id)) {
                    select.querySelector('[value="strict"]').disabled = true;
                }
                label.append(select);
                target.append(label);
            }
        }

        function coverageSettings(tailnet) {
            const settings = state.settings;
            return !tailnet || !settings ? settings : {
                enabled: settings.tailnetEnabled,
                coverage: settings.tailnetCoverage,
                networkMode: settings.tailnetNetworkMode,
                networkProfile: settings.tailnetNetworkProfile,
                networkBackupProfile: settings.tailnetNetworkBackupProfile,
                networkKillSwitch: settings.tailnetNetworkKillSwitch,
                networkRouting: settings.tailnetNetworkRouting
            };
        }

        function selectRoutingScope(scope, renderRows = true) {
            byId('routing-scope').value = scope;
            const tailnet = scope === 'tailscale';
            byId('local-routing').hidden = tailnet || !state.canManage;
            byId('tailnet-coverage-panel').hidden = !tailnet || !state.canManage;
            byId('lan-devices').hidden = tailnet;
            byId('tailnet-devices').hidden = !tailnet;
            byId('assignment').hidden = true;
            state.editing = null;
            closeNetworkDevice();
            if (renderRows) renderDeviceRules();
        }

        function renderSettings() {
            const settings = state.settings;
            for (const tailnet of [false, true]) {
                const field = (id) => byId((tailnet ? 'tailnet-' : '') + id);
                const saved = coverageSettings(tailnet);
                const dirty = tailnet ? state.tailnetRoutingDirty : state.settingsDirty;
                const select = field('network-profile');
                const savedExit = dirty ? select.value : (saved?.networkProfile || '');
                const choices = routableExits().map(exitChoice);
                if (savedExit && !choices.some((choice) => choice.value === savedExit)) {
                    choices.push({value: savedExit, label: 'Unavailable server'});
                }
                options(select, choices, 'Choose a server', savedExit);
                const backup = field('network-backup-profile');
                const savedBackup = dirty ? backup.value : (saved?.networkBackupProfile || '');
                options(backup, choices, 'No backup server', savedBackup);
                if (saved && !dirty) {
                    field('coverage').value = saved.coverage || 'device';
                    field('network-mode').value = saved.networkMode || 'disabled';
                    field('network-kill').checked = saved.networkKillSwitch ?? saved.networkMode !== 'multi';
                }
                const enabled = saved?.enabled === true;
                const toggle = byId(tailnet ? 'toggle-tailnet-routing' : 'toggle-routing');
                toggle.classList.toggle('bv-routing-on', enabled);
                toggle.textContent = enabled && !tailnet ? 'Disable VPN' : 'Enable VPN';
                toggle.hidden = tailnet && enabled;
                updateCoverage(tailnet);
            }
            const tailnet = coverageSettings(true);
            const test = byId('tailnet-base-test');
            test.hidden = !tailnet?.enabled || tailnet.coverage !== 'network' || !usesBaseServer(tailnet.networkMode);
            test.replaceChildren();
            if (!test.hidden) {
                appendConnectionTest(test, 'pingTailnetBase', tailnet.networkProfile, 'Tailscale base', {title: 'Test base route'});
            }
            byId('routing-enabled').hidden = !settings?.enabled;
            byId('tailnet-routing-enabled').hidden = !tailnet?.enabled;
            if (settings && !state.settingsDirty) {
                const transit = list(settings.tailscaleInterfaces);
                const ports = availablePorts().filter((port) => !transit.includes(port.id));
                const selected = list(settings.interfaces);
                const initialLan = selected.length === 0 && !settings.enabled && !settings.tailnetEnabled &&
                    ports.some((port) => port.id === 'lan') ? ['lan'] : selected;
                renderInterfaceChoices('managed', ports, initialLan, 'No assigned LAN or VLAN interfaces.');
                renderInterfaceRules(ports, settings);
                byId('smart-assigned').checked = settings.smartAssignedOnly === true;
                byId('local').value = list(settings.localNetworks).join(', ');
            }
            const showingTailnet = byId('routing-scope').value === 'tailscale';
            byId('local-routing').hidden = showingTailnet || !state.canManage;
            byId('default-connection').hidden = showingTailnet || !state.canManage;
            byId('tailnet-coverage-panel').hidden = !showingTailnet || !state.canManage;
            renderDefaultConnection();
            updateCoverage();
            if (!state.deviceRulesRendered || state.section === 'network' || state.section === 'tailscale') {
                renderDeviceRules();
            }
        }

        function renderDefaultConnection() {
            const saved = state.settings || {};
            const dirty = state.defaultConnectionDirty;
            const mode = byId('default-mode');
            const profile = byId('default-profile');
            const backup = byId('default-backup');
            const selected = dirty ? profile.value : (saved.defaultProfile || '');
            const backupSelected = dirty ? backup.value : (saved.defaultBackupProfile || '');
            const choices = routableExits().map(exitChoice);
            if (selected && !choices.some((choice) => choice.value === selected)) {
                choices.push({value: selected, label: 'Unavailable server'});
            }
            options(profile, choices, 'Choose a server', selected);
            options(backup, choices, 'No backup server', backupSelected);
            if (!dirty) {
                mode.value = saved.defaultMode || 'disabled';
                byId('default-kill').checked = saved.defaultKillSwitch === true;
            }
            const base = usesBaseServer(mode.value);
            byId('default-profile-field').hidden = !base;
            byId('default-backup-field').hidden = !base;
            byId('default-kill-field').hidden = !base;
            profile.required = base;
            const available = saved.coverage === 'device';
            byId('default-save').disabled = !available;
            byId('default-connection-note').textContent = !available
                ? 'Select Only Devices I choose in Local routing to use a default connection.'
                : mode.value === 'disabled' ? 'Unassigned devices use the local ISP. Existing interface Multi-Path rules may still apply.'
                : mode.value === 'multi' ? 'Matching destinations use Multi-Path; other traffic uses the local ISP.'
                : mode.value === 'blocked' ? 'Unassigned devices keep local access, with public internet blocked.'
                : 'Unassigned devices use the selected base server.';
        }

        function routableExits() {
            return routingServers().filter(hasVpnDns);
        }

        function hasVpnDns(profile) {
            return profile.kind === 'proxy' || profile.kind === 'group' || list(profile.dns).some((ip) => !ip.includes(':'));
        }

        function routingServers() {
            const proxyProvider = (node) =>
                ['http', 'https'].includes(node.protocol) && /(?:^|\.)bringyour\.com$/i.test(node.host || '')
                    ? 'urnetwork' : (node.provider || '');
            const providers = new Map(state.proxyNodes.map((node) => [node.id, proxyProvider(node)]));
            const activeNodes = new Set(state.profiles.filter((profile) => !profile.disabled)
                .map((profile) => profile.node).filter(Boolean));
            const servers = [...state.profiles.filter((profile) => !profile.disabled).map((profile) =>
                profile.kind === 'proxy' ? {...profile, provider: providers.get(profile.node) || profile.provider} : profile),
            ...state.proxyNodes.filter((node) => !node.disabled && !activeNodes.has(node.id))
                .map((node) => ({...node, id: 'proxy-' + node.id, kind: 'proxy', provider: proxyProvider(node)}))];
            const groups = state.groups.map((group) => ({id: group.id, name: group.name, kind: 'group', members: group.members}));
            return [...servers, ...groups].sort(compareServers);
        }

        function renderRoutingChoices() {
            renderProfiles();
            renderSettings();
            renderServices();
            if (state.section === 'groups') renderGroups();
        }

        function renderGroups() {
            if (state.section !== 'groups') return;
            byId('group-catalog-status').textContent = state.proxyCatalogLoaded ? ''
                : 'Loading saved VPN and proxy servers…';
            const servers = routingServers().filter((item) => item.kind !== 'group' && item.provider !== 'tor');
            const vpnIds = new Set([...vpnServers().map((server) => server.id),
                ...state.proxyNodes.filter((node) => ['nord', 'mysterium'].includes(node.provider))
                    .map((node) => 'proxy-' + node.id)]);
            const groupServerName = (server) => {
                if (!server) return '';
                const name = server.name || server.relay || server.id;
                return vpnIds.has(server.id) ? name + ' (' + providerName(server) + ')' : name;
            };
            for (const [kind, targetId] of [['vpn', 'group-vpn-list'], ['proxy', 'group-proxy-list']]) {
                const target = byId(targetId);
                target.replaceChildren();
                const candidates = servers.filter((item) => (kind === 'vpn') === vpnIds.has(item.id));
                if (!candidates.length) {
                    const note = document.createElement('p'); note.className = 'text-muted';
                    note.textContent = kind === 'vpn' ? 'No VPN servers are available.' : 'No proxy servers are available.';
                    target.append(note);
                }
                for (const server of candidates) {
                    const label = document.createElement('label'); label.className = 'bv-check';
                    const input = document.createElement('input'); input.type = 'checkbox';
                    input.value = server.id; input.dataset.groupChoice = '1';
                    input.checked = state.groupDraft.members.includes(server.id);
                    input.disabled = state.groupDraft.members.includes(server.id);
                    label.append(input, document.createTextNode(' ' + groupServerName(server))); target.append(label);
                }
            }
            byId('group-name').value = state.groupDraft.name;
            byId('group-editor-title').textContent = state.groupDraft.id ? 'Edit Group' : 'Group';
            const members = byId('group-members'); members.replaceChildren();
            for (const [index, id] of state.groupDraft.members.entries()) {
                const server = servers.find((item) => item.id === id);
                const row = document.createElement('li');
                const title = document.createElement('span'); title.textContent = server ? groupServerName(server) : id; row.append(title);
                for (const [label, delta] of [['Up', -1], ['Down', 1]]) {
                    const move = button(label, () => {
                        const next = index + delta;
                        if (next < 0 || next >= state.groupDraft.members.length) return;
                        const items = state.groupDraft.members; [items[index], items[next]] = [items[next], items[index]]; renderGroups();
                    }); move.disabled = index + delta < 0 || index + delta >= state.groupDraft.members.length; row.append(move);
                }
                row.append(button('Remove', () => { state.groupDraft.members.splice(index, 1); renderGroups(); })); members.append(row);
            }
            const saved = byId('saved-groups'); saved.replaceChildren();
            for (const group of state.groups) {
                const row = document.createElement('div'); row.className = 'bv-group-saved';
                const title = document.createElement('strong'); title.textContent = group.name; row.append(title);
                const names = group.members.map((id) => {
                    const server = servers.find((item) => item.id === id);
                    return server ? groupServerName(server) : id;
                });
                const description = document.createElement('p'); description.className = 'text-muted';
                description.textContent = names.join(' → '); row.append(description);
                const testResult = document.createElement('small');
                testResult.className = 'bv-service-ping';
                testResult.setAttribute('role', 'status');
                const signature = group.members.join('\0');
                const previous = state.groupTests.get(group.id);
                if (previous?.signature === signature) {
                    testResult.textContent = previous.text;
                    testResult.dataset.result = previous.kind;
                }
                row.append(button('Test', async (event) => {
                    const control = event.currentTarget;
                    control.disabled = true;
                    testResult.textContent = 'Testing…';
                    testResult.dataset.result = 'pending';
                    try {
                        const result = await testServerSequence(group.members);
                        state.groupTests.set(group.id, {...result, signature});
                        testResult.textContent = result.text;
                        testResult.dataset.result = result.kind;
                    } finally {
                        control.disabled = false;
                    }
                }, 'Test ' + group.name));
                row.append(testResult);
                row.append(button('Edit', () => {
                    state.groupDraft = {id: group.id, name: group.name, members: [...group.members]};
                    renderGroups();
                    revealEditor(byId('group-editor-title'), byId('group-name'));
                }));
                row.append(button('Remove', (event) => void mutate(event.currentTarget, () => api('removeGroup', {id: group.id}),
                    'Group removed.', () => {
                        state.groups = state.groups.filter((saved) => saved.id !== group.id);
                        if (state.groupDraft.id === group.id) {
                            state.groupDraft = {id: '', name: '', members: []};
                            byId('group-save-status').textContent = 'Group removed. Its VPN and proxy servers remain saved.';
                        }
                        renderRoutingChoices();
                    }, null, true)));
                saved.append(row);
            }
        }

        function serviceProbeResult(name, reply) {
            const checkedAt = reply.checkedAt || Math.floor(Date.now() / 1000);
            if (reply.reachable === true && Number.isFinite(reply.milliseconds)) {
                return {kind: 'pass', text: name + ' · ' + reply.milliseconds + ' ms' + (reply.retested ? ' (retry)' : ''), checkedAt};
            }
            return {kind: reply.reachable === null ? 'unverified' : 'fail',
                text: reply.reachable === null ? 'Unstable' : 'Fail', detail: reply.detail, checkedAt};
        }

        async function testServerSequence(ids) {
            let failure;
            for (const id of ids) {
                const profile = state.profiles.find((item) => item.id === id);
                const node = state.proxyNodes.find((item) => 'proxy-' + item.id === id);
                if (!profile && !node) continue;
                try {
                    // A managed catalog entry is also listed in profiles. Its
                    // proxy- ID is not a route UUID, even during a dashboard refresh.
                    const nodeId = id.startsWith('proxy-') ? profile?.node || node?.id : null;
                    const reply = nodeId ? await api('testProxyNode', {id: nodeId}) : await api('testExit', {id});
                    const result = serviceProbeResult(profileName(id), reply);
                    if (result.kind === 'pass') return result;
                    if (!failure || result.kind === 'unverified') failure = result;
                } catch (_) {
                    // A failed member does not stop a saved group's ordered test.
                }
            }
            return failure || {kind: 'fail', text: 'Fail', checkedAt: Math.floor(Date.now() / 1000)};
        }

        function updateCoverage(tailnet = false) {
            const field = (id) => byId((tailnet ? 'tailnet-' : '') + id);
            const network = field('coverage').value === 'network';
            const mode = field('network-mode').value;
            const combined = mode === 'full_multi';
            const baseServer = usesBaseServer(mode);
            const exit = field('network-profile');
            const kill = field('network-kill');
            const supportsKillSwitch = baseServer;
            if (!tailnet) {
                const selected = checkedInterfaces('managed');
                byId('device-options').hidden = network;
                for (const label of byId('interface-rules').children) {
                    label.hidden = !selected.includes(label.dataset.interface);
                }
            }
            field('network-fields').hidden = !network;
            field('network-kill-field').hidden = !network || !(supportsKillSwitch || mode === 'multi');
            limitKillSwitchToBase(kill, network && supportsKillSwitch);
            const killSwitch = kill.checked;
            field('network-profile-label').textContent = combined ? 'Base server' : 'Saved server';
            field('network-profile-field').hidden = !network || !baseServer;
            field('network-backup-field').hidden = !network || !baseServer;
            exit.required = network && baseServer;
            const saved = coverageSettings(tailnet);
            const summary = {
                full: exit.value
                    ? 'Default traffic uses ' + profileName(exit.value) + (field('network-backup-profile').value
                        ? ', then ' + profileName(field('network-backup-profile').value) + ' if the first server fails.' : '.')
                        + (killSwitch ? ' The Kill Switch blocks other internet traffic if the server goes offline. Explicit Bypass destinations still use direct internet.'
                            : ' Traffic uses direct internet if the server goes offline.')
                    : 'Add a VPN or proxy server, then select it here.',
                multi: 'Matching destinations use your Multi-Path servers. Other traffic uses regular internet. Choose a base server to enable Kill Switch.',
                full_multi: exit.value
                    ? 'Default traffic uses ' + profileName(exit.value) + (field('network-backup-profile').value
                        ? ', then ' + profileName(field('network-backup-profile').value) + ' if the first server fails.' : '.')
                        + ' Matching destinations use their Multi-Path servers. '
                        + (killSwitch ? 'If a Multi-Path server goes offline, only its destinations are blocked. If the base server goes offline, only default traffic is blocked. Explicit Bypass destinations still use direct internet.'
                            : 'Traffic assigned to the base server uses direct internet if it goes offline. Bypass uses direct internet.')
                    : 'Choose a base server for default traffic. Set destination overrides in Multi-Path.',
                blocked: tailnet ? 'Internet and router Tor proxy access are blocked for clients using the exit node. Local network access remains available.'
                    : 'Internet and router Tor proxy access are blocked on the selected LANs and VLANs. Local network access remains available.',
                disabled: 'Devices use your normal OPNsense routing.'
            };
            field('coverage-note').textContent = network ? summary[mode] +
                (mode === 'multi' && saved?.networkMode === 'multi' && saved?.networkKillSwitch
                    ? ' Existing saved Kill Switch protection remains active until you save these settings.' : '')
                : tailnet ? 'Unassigned Tailscale peers use the local ISP with no VPN or proxy, subject to OPNsense firewall rules. Assign individual rules below.'
                    : 'Select the interfaces to manage, then assign routing rules to individual LAN devices below.';
            const ipv6Interfaces = list(saved?.killSwitchIpv6Interfaces).map(networkName);
            const unboundInterfaces = list(saved?.killSwitchUnboundInterfaces).map(networkName);
            const active = Object.entries(saved?.networkRouting || {}).map(([id, route]) =>
                networkName(id) + ' · ' + networkRouteStatus(route, saved.networkMode));
            const activeCoverage = saved?.networkMode === 'full_multi' ? 'Whole-Network + Multi-Path' : 'Whole-Network coverage';
            const activeKillSwitch = usesBaseServer(saved?.networkMode) || saved?.networkMode === 'multi'
                ? ' · Kill Switch ' + ((saved.networkKillSwitch ?? saved.networkMode !== 'multi') ? 'on' : 'off') : '';
            byId(tailnet ? 'current-tailnet-routing' : 'current-routing').textContent = !saved?.enabled ? 'Active routing · Off'
                : saved.coverage === 'network' ? 'Active routing · ' + activeCoverage + activeKillSwitch
                    + (active.length ? ' · ' + active.join(' / ') : '')
                    : 'Active routing · Only Devices I choose' +
                        (ipv6Interfaces.length ? ' · Public IPv6 blocked on ' + ipv6Interfaces.join(', ') : '') +
                        (unboundInterfaces.length ? ' · Internet blocked on ' + unboundInterfaces.join(', ') +
                            ' until protected devices have confirmed IPv4 addresses' : '');
        }

        function renderTailscale() {
            const settings = state.settings;
            if (!settings) {
                return;
            }
            const address = settings.dashboardAddresses?.tailnet;
            byId('tailscale-status').textContent = address
                ? 'Connected' + (settings.tailscaleExitAdvertised ? ' · Exit node advertised' : '')
                : settings.tailscaleInstalled ? 'Tailscale installed. Connect OPNsense to your tailnet.'
                    : 'Install the OPNsense Tailscale plugin to connect this router.';
            byId('native-tailscale').hidden = !settings.tailscaleInstalled;
            renderDashboardAddress();
        }

        function renderDashboardAddress() {
            const settings = state.settings;
            const port = settings?.dashboardPort || 443;
            const suffix = (port === 443 ? '' : ':' + port) + '/ui/blankvpn/index';
            const link = (row, id, host) => {
                byId(row).hidden = !host;
                if (host) {
                    byId(id).href = 'https://' + host + suffix;
                    byId(id).textContent = byId(id).href;
                }
            };
            const tailnet = settings?.dashboardAddresses?.tailnet;
            link('tailnet-address-row', 'tailnet-address-link', tailnet);
            link('tailnet-magic-row', 'tailnet-magic-link', tailnet ? settings?.dashboardMagicDns : '');
            byId('tailnet-allow-hostname').hidden = !tailnet || !settings?.dashboardMagicDns ||
                settings?.dashboardMagicDnsAllowed;
        }

        function domainDestinations() {
            return [
                {value: bypassDestination, label: 'Bypass (direct internet)'},
                ...routingServers().map((profile) => {
                    const choice = exitChoice(profile);
                    return hasVpnDns(profile) ? choice : {...choice, label: choice.label + ' (IP entries only)'};
                })
            ];
        }

        function renderServices() {
            if (state.section !== 'smart') {
                return;
            }
            const choices = domainDestinations();
            const knownDestinations = new Set(choices.map((choice) => choice.value));
            const choicesFor = (current) => current && !knownDestinations.has(current)
                ? [...choices, {value: current, label: 'Unavailable server'}] : choices;
            byId('smart-status').textContent = 'Routing: Local / Tailscale';
            const body = byId('service-list');
            const pending = state.pendingService;
            if (state.services.length === 0 && !pending) {
                empty(body, 'No saved lists.', 4);
            } else {
                body.replaceChildren();
                const managedLists = {
                    '030a8fd7-4a18-4a2b-9b82-a4e67c397102': {order: 0, name: 'China Rules'},
                    'b8d4493f-1cf5-486d-92c5-c365ea3c7b13': {order: 1, name: 'Youtube + (TV & Music)'},
                    'fc9bf87f-ea37-4864-94ce-68e45752b660': {order: 2, name: 'Apple'},
                    'e02b2e11-2bb6-4bbc-b30e-3df0f6d5c7c3': {order: 3, name: 'Google'}
                };
                const managedOrder = (service) => managedLists[service.id]?.order ?? 4;
                const orderedServices = [...state.services].sort((left, right) =>
                    managedOrder(left) - managedOrder(right));
                if (pending) orderedServices.splice(orderedServices.findIndex((item) => managedOrder(item) === 4) < 0
                    ? orderedServices.length : orderedServices.findIndex((item) => managedOrder(item) === 4), 0, pending);
                for (const service of orderedServices) {
                    if (service === pending) {
                        const row = body.insertRow();
                        row.className = 'bv-service-pending';
                        row.setAttribute('aria-live', 'polite');
                        cell(row, pending.name, 'Service', 'Saving to router…');
                        cell(row, pending.profile ? profileName(pending.profile) : 'Unassigned', 'Server');
                        cell(row, 'Saving…', 'Routing');
                        cell(row, '', 'Test result');
                        cell(row, '', 'Actions');
                        continue;
                    }
                    if (service.id === pending?.id) continue;
                    const row = body.insertRow();
                    const entries = list(service.domains);
                    const entryCount = service.managed || service.stored
                        ? Number(service.entryCount || 0) : entries.length;
                    const saved = service.profile || '';
                    const group = state.groups.find((item) => item.id === saved);
                    const pingTargets = group ? group.members : saved ? [saved] : [];
                    const pingSignature = pingTargets.join('\0');
                    const serviceName = managedLists[service.id]?.name || service.name;
                    const isYoutube = service.id === 'b8d4493f-1cf5-486d-92c5-c365ea3c7b13';
                    const isApple = service.id === 'fc9bf87f-ea37-4864-94ce-68e45752b660';
                    const isGoogle = service.id === 'e02b2e11-2bb6-4bbc-b30e-3df0f6d5c7c3';
                    const isNetflix = service.id === 'c86dbf82-a3ed-431d-a166-7c61f5dfa451';
                    const china = isYoutube ? (state.youtubeRules || {available: false})
                        : isApple ? (state.appleRules || {available: false})
                            : isGoogle ? (state.googleRules || {available: false})
                                : isNetflix ? (state.netflixRules || {available: false})
                            : (state.chinaRules || {available: false});
                    const chinaTotal = Number(china.domains || 0) + Number(china.ipv4 || 0) + Number(china.ipv6 || 0);
                    const managedDetail = service.managed
                        ? (china.available
                            ? new Intl.NumberFormat(state.language.locale.replace('_', '-'),
                                {notation: 'compact', maximumFractionDigits: 1}).format(chinaTotal)
                                + ' entries' + (china.error ? ' · Update failed' : '')
                            : china.error ? 'Update failed' : 'Update required')
                        : entryCount + (entryCount === 1 ? ' entry' : ' entries');
                    cell(row, serviceName, 'Service', managedDetail);
                    const serviceCell = row.cells[0];
                    const serviceTitle = document.createElement('span');
                    serviceTitle.className = 'bv-service-card-title';
                    serviceTitle.textContent = serviceName;
                    serviceCell.firstChild.replaceWith(serviceTitle);
                    {
                        const download = document.createElement('a');
                        download.href = '#';
                        download.className = 'bv-service-link';
                        download.textContent = 'Download';
                        download.setAttribute('aria-label', 'Download ' + serviceName + ' list');
                        download.addEventListener('click', async (event) => {
                            event.preventDefault();
                            if (download.getAttribute('aria-busy') === 'true') return;
                            download.setAttribute('aria-busy', 'true');
                            download.textContent = 'Preparing…';
                            try {
                                const current = service.stored || service.managed
                                    ? (await api('serviceEntries', {id: service.id})).domains : entries;
                                downloadEntries(serviceName, current);
                            } catch (error) {
                                notice(errorMessage(error, 'The list could not be downloaded.'), 'danger');
                            } finally {
                                download.textContent = 'Download';
                                download.removeAttribute('aria-busy');
                            }
                        });
                        serviceCell.append(download);
                    }
                    if (service.managed) {
                        const detailsId = isYoutube ? 'bv-youtube-rules-details'
                            : isApple ? 'bv-apple-rules-details' : isGoogle ? 'bv-google-rules-details'
                                : isNetflix ? 'bv-netflix-rules-details' : 'bv-china-rules-details';
                        const details = document.createElement('div');
                        details.id = detailsId;
                        details.className = 'bv-china-details';
                        details.hidden = true;
                        const sources = (Array.isArray(china.sources) ? china.sources : []).map((source) => {
                            try { return new URL(source.url).hostname + ' · ' + Number(source.entries || 0).toLocaleString() + ' entries'; }
                            catch (_) { return Number(source.entries || 0).toLocaleString() + ' entries'; }
                        });
                        details.textContent = isApple || isGoogle
                            ? 'Repository-backed built-in list. Entries: ' + Number(china.domains || 0).toLocaleString()
                                + ' domains · ' + Number(china.ipv4 || 0).toLocaleString() + ' IPv4 · '
                                + Number(china.ipv6 || 0).toLocaleString() + ' IPv6. '
                                + 'Use Update to pull the verified repository list. Edits and exclusions remain saved.'
                            : isYoutube || isNetflix
                            ? (china.available
                                ? 'Entries: ' + Number(china.domains || 0).toLocaleString() + ' domains · '
                                    + Number(china.ipv4 || 0).toLocaleString() + ' IPv4 · '
                                    + Number(china.ipv6 || 0).toLocaleString() + ' IPv6. '
                                    + 'The ' + (isYoutube ? 'YouTube' : 'Netflix') + ' list is user supplied and may include shared or stale addresses. '
                                    + 'The repository snapshot is checksum verified. '
                                    + (china.updated ? 'Last repository update: ' + new Date(Number(china.updated) * 1000).toLocaleString() + '.' : '')
                                : 'Install the bundled rules or get the latest repository snapshot before assigning this list.')
                            : china.available
                            ? (china.error ? 'Last update failed; previous rules kept: ' + china.error + '. ' : '')
                                + 'Entries: ' + Number(china.domains || 0).toLocaleString() + ' domains · '
                                + Number(china.ipv4 || 0).toLocaleString() + ' IPv4 · '
                                + Number(china.ipv6 || 0).toLocaleString() + ' IPv6. '
                                + 'Includes domain and subdomain rules, IPv4 and IPv6 network ranges, GeoSite CN hostname data, and GeoIP CN ranges. '
                                + Number(china.regexSuffixDomains || 0).toLocaleString() + ' regex rules were safely converted to suffix rules. '
                                + Number(china.unsupportedGeoRules || 0).toLocaleString() + ' additional exact-name, keyword, or regex hostname patterns need host matching. '
                                + 'Host matching is ' + (china.matcherMode === 'route'
                                    ? 'routing matching hosts through the selected destination.'
                                    : 'in Shadow mode: it evaluates matches but does not change routing.')
                                + ' Existing domain and IP rules work in either mode. '
                                + (sources.length ? 'Sources: ' + sources.join('; ') + '.' : '')
                                + (china.updated ? ' Last repository update: ' + new Date(Number(china.updated) * 1000).toLocaleString() + '.' : '')
                                + (china.nextUpdateAt ? ' Next scheduled pull: ' + new Date(Number(china.nextUpdateAt) * 1000).toLocaleString() + ' UTC (GitHub Actions may start a scheduled run later).' : '')
                            : (china.error ? 'Last update failed: ' + china.error + '. ' : '')
                                + 'Download the validated China Rules snapshot from the Blank repository before assigning this list. The list starts unassigned.';
                        const includeCount = list(service.include).length;
                        const excludeCount = list(service.exclude).length;
                        if (includeCount || excludeCount) {
                            details.textContent += ' Saved edits: ' + includeCount.toLocaleString() + ' added, '
                                + excludeCount.toLocaleString() + ' excluded. Download shows the effective list.';
                        }
                        if (!isYoutube && !isApple && !isGoogle && !isNetflix && state.canManage && saved && china.available && Number(china.unsupportedGeoRules || 0) > 0) {
                            const enableMatcher = china.matcherMode !== 'route';
                            const matcher = document.createElement('a');
                            matcher.href = '#';
                            matcher.className = 'bv-service-link';
                            matcher.textContent = enableMatcher ? 'Route host patterns' : 'Stop routing host patterns';
                            matcher.addEventListener('click', (event) => {
                                event.preventDefault();
                                void mutate(event.currentTarget, () => api('setChinaMatcher', {enabled: enableMatcher ? '1' : '0'}),
                                    enableMatcher ? 'China Rules host-pattern routing enabled.' : 'China Rules host-pattern routing stopped; matches are observed only.');
                            });
                            matcher.setAttribute('aria-label', enableMatcher
                                ? 'Route exact-name, keyword, and regex host patterns through the selected destination'
                                : 'Stop routing exact-name, keyword, and regex host patterns');
                            details.append(matcher);
                        }
                        const detailsButton = button('Details', () => {
                            details.hidden = !details.hidden;
                            detailsButton.textContent = details.hidden ? 'Details' : 'Hide details';
                            detailsButton.setAttribute('aria-expanded', details.hidden ? 'false' : 'true');
                        }, 'Show details about ' + serviceName);
                        detailsButton.setAttribute('aria-controls', detailsId);
                        detailsButton.setAttribute('aria-expanded', 'false');
                        serviceCell.append(detailsButton, details);
                    }
                    const pingResult = document.createElement('small');
                    pingResult.className = 'bv-service-ping';
                    pingResult.setAttribute('role', 'status');
                    const previousTest = state.serviceTests.get(service.id);
                    const testMatches = previousTest?.profile === saved && previousTest.target === pingSignature;
                    pingResult.textContent = testMatches ? previousTest.text : '';
                    pingResult.title = testMatches ? previousTest.detail || '' : '';
                    pingResult.dataset.result = testMatches ? previousTest.kind : '';
                    const destination = row.insertCell();
                    destination.dataset.label = 'Server';
                    if (state.canManage) {
                        const form = document.createElement('form');
                        form.className = 'bv-inline-form bv-service-destination';
                        const select = document.createElement('select');
                        select.className = 'form-control';
                        select.setAttribute('aria-label', 'Destination for ' + serviceName);
                        const current = state.serviceDestinations.get(service.id) ?? saved;
                        options(select, choicesFor(current), 'Leave unassigned', current);
                        const save = document.createElement('button');
                        save.type = 'submit';
                        save.className = 'btn btn-default btn-sm';
                        save.textContent = 'Save';
                        save.setAttribute('aria-label', 'Save destination for ' + serviceName);
                        save.disabled = select.value === saved;
                        select.addEventListener('change', () => {
                            save.disabled = select.value === saved;
                            if (save.disabled) {
                                state.serviceDestinations.delete(service.id);
                            } else {
                                state.serviceDestinations.set(service.id, select.value);
                            }
                        });
                        form.addEventListener('submit', (event) => {
                            event.preventDefault();
                            if (select.value !== saved) {
                                const profile = select.value;
                                const showSaved = (result = {}) => {
                                    service.profile = result.assignedProfile || profile;
                                    service.pendingRefresh = true;
                                    state.serviceTests.delete(service.id);
                                    if (result.liveTest && result.assignedProfile) {
                                        state.serviceTests.set(service.id, {profile: service.profile, target: service.profile,
                                            ...serviceProbeResult(profileName(profile), result.liveTest)});
                                    }
                                    state.serviceDestinations.delete(service.id);
                                    renderServices();
                                };
                                void mutate(save, () => api('setServiceDestination', {id: service.id, profile}),
                                    'Destination saved. Open a new connection to use the updated route.', showSaved,
                                    async () => {
                                        for (let attempt = 0; attempt < 3; attempt++) {
                                            try {
                                                const current = await api('dashboard', undefined, '', 'service', 8000);
                                                if (array(current.services).some((entry) =>
                                                    entry.id === service.id && entry.profile === profile)) {
                                                    showSaved();
                                                    void refreshDashboard();
                                                    return true;
                                                }
                                            } catch (_) {
                                                // The WebGUI connection may still be re-establishing.
                                            }
                                            await new Promise((resolve) => setTimeout(resolve, 500 * (attempt + 1)));
                                        }
                                        return false;
                                    }, true, 'Saving destination and updating routes…');
                            }
                        });
                        form.append(select, save);
                        destination.append(form);
                    } else {
                        destination.textContent = saved ? profileName(saved) : 'Unassigned';
                    }
                    const isBypass = saved === bypassDestination;
                    const status = [...new Set(Object.values(service.routing || {}).map((rule) =>
                        rule.bypass ? 'Direct internet'
                            : rule.gateway ? 'Active'
                                : rule.guard ? (isBypass ? 'Direct internet unavailable' : 'Selected server unavailable · Matching traffic blocked')
                                    : 'Inactive'))];
                    const applicable = [coverageSettings(false), coverageSettings(true)]
                        .filter((policy) => policy?.enabled);
                    const blockedPolicies = isBypass ? applicable.filter((policy) =>
                        policy.coverage === 'network' && policy.networkMode === 'blocked') : [];
                    const inactive = blockedPolicies.length && blockedPolicies.length === applicable.length
                        ? 'Internet blocked' : blockedPolicies.length ? 'Internet blocked for some devices'
                            : 'Inactive';
                    cell(row, 'Local / Tailscale · ' + (service.pendingRefresh ? 'Saved · checking routing'
                        : saved ? (status.join(' / ') || inactive) : 'Unassigned'),
                        'Routing', Number.isInteger(service.learned) ? service.learned + ' learned addresses' : '');
                    const pingCell = row.insertCell();
                    pingCell.dataset.label = 'Test result';
                    pingCell.append(pingResult);
                    const actions = row.insertCell();
                    actions.dataset.label = 'Actions';
                    actions.className = 'bv-service-actions';
                    if (state.canManage) {
                        const test = button('Test', async () => {
                            test.disabled = true;
                            pingResult.textContent = 'Testing…';
                            pingResult.dataset.result = 'pending';
                            try {
                                const result = await testServerSequence(pingTargets);
                                state.serviceTests.set(service.id, {profile: saved, target: pingSignature, ...result});
                            } finally {
                                const result = state.serviceTests.get(service.id);
                                pingResult.textContent = result.text;
                                pingResult.title = result.detail || '';
                                pingResult.dataset.result = result.kind;
                                test.disabled = false;
                            }
                        }, 'Test ' + (group ? 'group for ' : 'server for ') + serviceName);
                        test.disabled = service.pendingRefresh || !saved || isBypass || !pingTargets.length;
                        actions.append(test);
                        actions.append(button('Edit', () => service.managed
                            ? editManagedService(service) : editService(service), 'Edit ' + serviceName));
                    }
                    if (service.managed && state.canManage) {
                        actions.append(button(china.available ? 'Update' : 'Get Rules', (event) => {
                            void mutate(event.currentTarget, () => api(isYoutube ? 'updateYouTubeRules'
                                : isApple ? 'updateAppleRules' : isGoogle ? 'updateGoogleRules'
                                : isNetflix ? 'updateNetflixRules' : 'updateChinaRules', {}),
                                serviceName + ' applied.');
                        }, 'Update ' + serviceName));
                    }
                    if (state.canManage && !service.managed) {
                        actions.append(button('Remove', (event) => {
                            if (window.confirm('Remove the Multi-Path list for ' + service.name + '?')) {
                                void mutate(event.currentTarget, () => api('removeService', {id: service.id}),
                                    'Multi-Path list removed.', () => {
                                        state.serviceDestinations.delete(service.id);
                                        state.services = state.services.filter((saved) => saved.id !== service.id);
                                        if (state.editingService === service.id) {
                                            editService();
                                        }
                                        renderServices();
                                    }, null, true);
                            }
                        }, 'Remove ' + service.name));
                    }
                }
            }

            const select = byId('service-profile');
            options(select, choicesFor(select.value), 'Leave unassigned');
            options(byId('service-preset'), Object.keys(state.presets).map((name) => ({value: name, label: name})),
                'Custom list');
        }

        function downloadEntries(name, entries) {
            const filename = name.trim().replace(/[^a-z0-9_.-]+/gi, '-') || 'multi-path';
            const url = URL.createObjectURL(new Blob([entries.join('\n') + '\n'], {type: 'text/plain'}));
            const link = document.createElement('a');
            link.href = url;
            link.download = filename + '.txt';
            link.click();
            window.setTimeout(() => URL.revokeObjectURL(url), 1000);
        }

        async function editService(service = null) {
            editManagedService();
            state.editingService = service?.id || null;
            const read = ++state.domainRead;
            byId('service-form').reset();
            byId('service-name').value = service?.name || '';
            const exit = byId('service-profile');
            if (service?.profile && ![...exit.options].some((option) => option.value === service.profile)) {
                exit.add(new Option('Unavailable server', service.profile));
            }
            exit.value = service?.profile || '';
            byId('service-domains').value = service?.stored ? '' : list(service?.domains).join('\n');
            byId('save-service').disabled = Boolean(service?.stored);
            byId('domain-file-status').textContent = service?.stored ? 'Loading saved list…' : '';
            byId('download-domains').disabled = !service;
            byId('cancel-service').hidden = !service;
            if (service) {
                revealEditor(byId('service-form'), byId('service-name'));
                if (service.stored) {
                    try {
                        const result = await api('serviceEntries', {id: service.id});
                        if (state.domainRead !== read) return;
                        byId('service-domains').value = list(result.domains).join('\n');
                        byId('save-service').disabled = false;
                        byId('domain-file-status').textContent = Number(service.entryCount).toLocaleString() + ' entries loaded.';
                    } catch (error) {
                        if (state.domainRead !== read) return;
                        byId('domain-file-status').textContent = 'Could not load the saved list.';
                        notice(errorMessage(error, 'The saved list could not be loaded.'), 'danger');
                    }
                }
            }
        }

        function editManagedService(service = null) {
            const form = byId('managed-service-form');
            form.hidden = !service;
            byId('service-form').hidden = Boolean(service);
            state.editingManagedService = service?.id || null;
            if (!service) return;
            byId('managed-service-title').textContent = 'Edit ' + service.name;
            byId('managed-service-include').value = list(service.include).join('\n');
            byId('managed-service-exclude').value = list(service.exclude).join('\n');
            revealEditor(form, byId('managed-service-include'));
        }

        function refreshProxyCatalog() {
            if (!state.proxyCatalogRequest) {
                state.proxyCatalogRequest = fetchProxyCatalog().finally(() => {
                    state.proxyCatalogRequest = null;
                });
            }
            return state.proxyCatalogRequest;
        }

        async function reloadProxyCatalog() {
            if (state.proxyCatalogRequest) {
                await state.proxyCatalogRequest;
            }
            return refreshProxyCatalog();
        }

        async function fetchProxyCatalog() {
            try {
                const catalog = await api('proxyCatalog');
                state.proxyNodes = array(catalog.nodes);
                const active = new Set(state.proxyNodes.map((node) => 'proxy:' + node.id));
                // Managed VPN nodes are listed on the dashboard, outside Proxy Login.
                for (const profile of state.profiles) {
                    if (profile.node) active.add(profileTestKey(profile));
                }
                for (const key of state.tests.keys()) {
                    if (key.startsWith('proxy:') && !active.has(key)) {
                        state.tests.delete(key);
                    }
                }
                state.proxyFeeds = array(catalog.feeds);
                state.subscriptionTunnel = catalog.subscriptionTunnel || {enabled: false, id: ''};
                state.proxyCatalogLoaded = true;
                renderProxyCatalog();
                if (state.settings) {
                    renderProfiles();
                    renderSettings();
                    renderServices();
                    if (state.section === 'groups') renderGroups();
                }
            } catch (error) {
                if (state.section === 'groups') {
                    byId('group-catalog-status').textContent = 'The saved server list could not be loaded. Select Group Lists again to retry.';
                }
                notice(errorMessage(error, 'Proxy catalog unavailable.'), 'danger');
            }
        }

        function coreApi(action, payload) {
            return api(action, payload, '', 'core');
        }

        function renderCores(data) {
            const cores = array(data.cores);
            const body = byId('core-list');
            body.replaceChildren();
            const storage = data.storage || {};
            state.proxyCoreMode = data.mode === 'opnsense-packages' ? 'opnsense-packages' : 'blank-release';
            const packageMode = state.proxyCoreMode === 'opnsense-packages';
            state.proxyCorePackages = Object.fromEntries(cores.map((core) => [core.id, core.catalogAvailable]));
            const updates = cores.filter((core) => packageMode ? core.packageUpdate : core.update);
            const updateNames = updates.map((core) => core.id + ' ' +
                (packageMode ? core.packageLatestVersion : core.available?.version)).join(', ');
            const unavailable = packageMode && cores.some((core) => core.catalogAvailable === false);
            byId('core-update-status').textContent = data.pending ? 'A core change is in progress.'
                : updates.length ? 'Update available' + (packageMode ? ' in Firmware' : '') + ': ' + updateNames + '.'
                : unavailable ? 'Update status is unavailable for some cores. Check System → Firmware.'
                : 'No update available.';
            byId('core-check').hidden = packageMode;
            byId('core-upload').hidden = packageMode;
            byId('core-available-heading').textContent = packageMode ? 'OPNsense package' : 'Approved release';
            byId('core-storage').textContent = packageMode
                ? 'Install optional cores from System → Firmware → Plugins or the OPNsense package catalog. Package updates are managed there.'
                : data.pending ? 'A core change is in progress.'
                : [data.architecture ? 'FreeBSD ' + data.architecture : '',
                    formatBytes(Math.floor(storage.freeBytes || 0)) + ' free on the state filesystem',
                    formatBytes(storage.coreBytes) + ' core updates',
                    formatBytes(storage.catalogBytes) + ' proxy catalog',
                    formatBytes(storage.reserveBytes) + ' reserved as free space'].filter(Boolean).join(' · ');
            if (!cores.length) {
                empty(body, 'The router returned no core versions. Reload status to try again.', 5);
            }
            for (const core of cores) {
                const row = body.insertRow();
                row.dataset.core = core.id;
                cell(row, core.id === 'mihomo' ? 'Mihomo (Clash)' : core.id);
                const installed = cell(row, core.installed ? shown(core.version, 'Version unavailable') : 'Not installed', '',
                    core.installed ? core.source : '');
                if (core.installed && core.version) {
                    installed.classList.add('bv-core-version');
                }
                const latest = packageMode ? core.packageLatestVersion : core.available?.version;
                let availableText = latest || '—';
                if (packageMode) {
                    if (latest && !core.installed) {
                        availableText += ' · available in Firmware';
                    } else if (latest && core.packageUpdate) {
                        availableText += ' · update in Firmware';
                    } else if (latest && core.installed) {
                        availableText += ' · up to date';
                    } else if (!latest && core.catalogAvailable === false) {
                        availableText = core.package + ' · not in catalog';
                    } else if (!latest) {
                        availableText = core.package + ' · check System → Firmware';
                    }
                }
                cell(row, availableText);
                const usage = cell(row, '0 saved');
                usage.dataset.coreUsage = core.id;
                const actions = row.insertCell();
                if (core.update) {
                    actions.append(button('Install', (event) => {
                        if (window.confirm('Install ' + core.id + ' ' + core.available.version + '? Its proxy tunnels will briefly restart.')) {
                            void mutate(event.currentTarget, () => coreApi('install', {
                                core: core.id, digest: core.available.sha256
                            }), 'Core updated.', renderCores);
                        }
                    }, 'Install update for ' + core.id));
                }
                if (core.rollback) {
                    actions.append(button('Roll back', (event) => {
                        if (window.confirm('Roll back ' + core.id + '? Its proxy tunnels will briefly restart.')) {
                            void mutate(event.currentTarget, () => coreApi('rollback', {core: core.id}),
                                'Core rolled back.', renderCores);
                        }
                    }, 'Roll back ' + core.id));
                }
            }
            options(byId('core-upload-id'), cores.filter((core) => core.available)
                .map((core) => ({value: core.id, label: core.id + ' ' + core.available.version})), 'Choose an approved release');
            byId('core-upload-id').onchange = () => {
                const selected = cores.find((core) => core.id === byId('core-upload-id').value);
                byId('core-upload-id').dataset.digest = selected?.available?.sha256 || '';
            };
            byId('core-upload-id').onchange();
            if (state.settings) {
                renderProxyCatalog();
            }
            renderCoreUsage();
        }

        function renderCoreUsage() {
            for (const usage of document.querySelectorAll('[data-core-usage]')) {
                const count = state.proxyNodes.filter((node) => node.core === usage.dataset.coreUsage).length;
                usage.textContent = count + (count === 1 ? ' saved server' : ' saved servers');
            }
        }

        async function refreshCores() {
            if (state.coreStatusRequest) {
                return state.coreStatusRequest;
            }
            state.coreStatusAttempted = true;
            empty(byId('core-list'), 'Loading installed core versions…', 5);
            byId('core-storage').textContent = 'Reading installed cores and storage…';
            byId('core-update-status').textContent = 'Checking installed cores…';
            const request = coreApi('status');
            state.coreStatusRequest = request;
            try {
                renderCores(await request);
            } catch (error) {
                const message = errorMessage(error, 'Core status is unavailable.');
                byId('core-storage').textContent = message;
                byId('core-update-status').textContent = 'Core update status unavailable.';
                empty(byId('core-list'), message + ' Use Reload status to retry.', 5);
            } finally {
                state.coreStatusRequest = null;
            }
        }

        let proxyDnsNode = null;
        const proxyDnsDialog = byId('proxy-dns-dialog');
        const updateProxyDnsCustom = () => {
            const show = byId('proxy-dns-mode').value === 'custom';
            byId('proxy-dns-custom-field').hidden = !show;
            byId('proxy-dns-custom-help').hidden = !show;
            byId('proxy-dns-custom').required = show;
        };
        byId('proxy-dns-mode').addEventListener('change', updateProxyDnsCustom);
        const closeProxyDns = () => proxyDnsDialog.close();
        byId('proxy-dns-close').addEventListener('click', closeProxyDns);
        byId('proxy-dns-cancel').addEventListener('click', closeProxyDns);
        byId('proxy-dns-form').addEventListener('submit', (event) => {
            event.preventDefault();
            if (!proxyDnsNode) return;
            const mode = byId('proxy-dns-mode').value;
            const custom = mode === 'custom' ? byId('proxy-dns-custom').value.trim() : '';
            void mutate(event.submitter, () => api('setProxyDnsMode', {id: proxyDnsNode.id, mode, custom}),
                'Proxy DNS updated.', () => { closeProxyDns(); void reloadProxyCatalog(); });
        });
        function openProxyDns(node) {
            proxyDnsNode = node;
            byId('proxy-dns-name').textContent = node.name;
            byId('proxy-dns-source').textContent = 'Automatic currently uses ' + ({
                subscription: 'subscription DNS', proxy: 'DNS supplied by this proxy',
                fallback: 'Quad9 and Google'}[node.dnsAutoSource] || 'Quad9 and Google') +
                ' through the selected proxy.';
            byId('proxy-dns-mode').value = node.dnsMode || 'auto';
            byId('proxy-dns-custom').value = node.dnsCustom || '';
            updateProxyDnsCustom();
            proxyDnsDialog.showModal();
        }

        function renderProxyCatalog() {
            const tunnelSelect = byId('subscription-tunnel');
            const savedTunnel = state.subscriptionTunnel || {enabled: false, id: ''};
            const choices = routingServers().filter((profile) => profile.kind !== 'group' && profile.provider !== 'tor')
                .map((profile) => profile.kind === 'proxy' && profile.node
                    ? {...profile, id: 'proxy-' + profile.node} : profile);
            options(tunnelSelect, choices.sort(compareServers).map(exitChoice), 'Choose a saved tunnel', savedTunnel.id);
            if (savedTunnel.id && !choices.some((profile) => profile.id === savedTunnel.id)) {
                const oldRoute = state.profiles.find((profile) => profile.id === savedTunnel.id);
                tunnelSelect.add(new Option(oldRoute ? exitChoice(oldRoute).label : 'Saved tunnel unavailable', savedTunnel.id));
            }
            tunnelSelect.value = savedTunnel.id || '';
            byId('subscription-tunnel-enabled').checked = savedTunnel.enabled === true;
            renderCoreUsage();
            const missing = ['mihomo', 'tun2socks'].filter((core) => state.proxyCores[core] !== true);
            if (state.proxyCoreMode === 'opnsense-packages') {
                const packageName = {mihomo: 'mihomo', tun2socks: 'tun2socks', xray: 'xray-core', 'sing-box': 'sing-box'};
                const required = missing.map((core) => packageName[core] || core);
                const unavailable = missing.filter((core) => state.proxyCorePackages[core] === false)
                    .map((core) => packageName[core] || core);
                const optional = ['xray', 'sing-box'].filter((core) => state.proxyCores[core] !== true)
                    .map((core) => packageName[core]);
                const guidance = 'Install listed packages in System → Firmware → Plugins or the package catalog; updates are managed there.';
                byId('proxy-cores').textContent = unavailable.length
                    ? unavailable.join(' and ') + ' ' + (unavailable.length === 1 ? 'is' : 'are') +
                        ' not in this OPNsense package catalog. ' + guidance +
                        ' A missing package must be published for this OPNsense branch before it can be selected.'
                    : required.length
                        ? 'Install ' + required.join(' and ') + ' to enable proxy tunnels. ' + guidance
                        : 'Proxy transport ready.' + (optional.length
                            ? ' Optional protocol cores: ' + optional.join(' and ') + '. ' + guidance : '');
            } else {
                byId('proxy-cores').textContent = missing.length
                    ? 'Install ' + missing.join(' and ') + ' to enable proxy tunnels. You can import and inspect servers now.'
                    : 'Proxy transport ready. Xray and sing-box servers require their corresponding core.';
            }
            const subscriptions = byId('subscription-list');
            subscriptions.replaceChildren();
            if (!state.proxyFeeds.length) {
                empty(subscriptions, 'No proxy subscriptions.', 5);
            }
            for (const feed of state.proxyFeeds) {
                const row = subscriptions.insertRow();
                cell(row, feed.name, '', feed.auto ? 'Automatic refresh' : 'Manual refresh');
                cell(row, feed.count ?? 0, '', feed.skipped ? feed.skipped + ' entries skipped' : '');
                const usage = feed.usage || {};
                const used = Number.isInteger(usage.upload) && Number.isInteger(usage.download)
                    ? formatBytes(usage.upload + usage.download) || '0 B' : '';
                const cap = usage.total === 0 ? 'Unlimited' : formatBytes(usage.total);
                const data = [used ? used + ' used' : '', cap].filter(Boolean).join(' / ');
                const expiry = usage.expire > 0
                    ? (usage.expire <= Date.now() / 1000 ? 'Expired ' : 'Expires ') + date(usage.expire) : '';
                cell(row, data || '—', '', expiry);
                cell(row, date(feed.updated), '', feed.error || '');
                const actions = row.insertCell();
                actions.append(button('Refresh', (event) => void mutate(event.currentTarget,
                    () => api('refreshSubscription', {id: feed.id}), 'Subscription refreshed.', () => void reloadProxyCatalog())));
                actions.append(button(feed.auto ? 'Pause auto-refresh' : 'Enable auto-refresh', (event) => {
                    const auto = !feed.auto;
                    void mutate(event.currentTarget, () => api('setSubscriptionAuto', {id: feed.id, auto}),
                        auto ? 'Automatic refresh enabled.' : 'Automatic refresh paused.', () => void reloadProxyCatalog());
                }));
                actions.append(button('Remove', (event) => {
                    if (window.confirm('Remove this proxy subscription? Any enabled server keeps its current settings.')) {
                        void mutate(event.currentTarget, () => api('removeSubscription', {id: feed.id}),
                            'Subscription removed.', () => void reloadProxyCatalog());
                    }
                }));
            }

            const nodes = proxyServers();
            renderBulkPingControls('proxies', nodes.length);
            const pages = Math.max(1, Math.ceil(nodes.length / 50));
            state.proxyPage = Math.min(state.proxyPage, pages - 1);
            const offset = state.proxyPage * 50;
            const results = nodes.slice(offset, offset + 50);
            byId('proxy-count').textContent = nodes.length > results.length
                ? (offset + 1) + '–' + (offset + results.length) + ' of ' + nodes.length + ' servers'
                : nodes.length + (nodes.length === 1 ? ' server' : ' servers');
            byId('proxy-pages').hidden = pages < 2;
            byId('proxy-prev').disabled = state.proxyPage === 0;
            byId('proxy-next').disabled = state.proxyPage + 1 >= pages;
            const servers = byId('proxy-list');
            servers.replaceChildren();
            if (!results.length) {
                empty(servers, 'Import a server or subscription to get started.', 8);
            }
            const feedNames = new Map(state.proxyFeeds.map((feed) => [feed.id, feed.name]));
            for (const node of results) {
                const row = servers.insertRow();
                serverSelectionCell(row, 'proxy', node);
                const displayName = node.name || node.serverName || node.host;
                const groups = [...new Set(array(node.sources).map((source) => feedNames.get(source)).filter(Boolean))];
                const name = cell(row, groups.length ? groups.join(' · ') : displayName,
                    'Name / Group', groups.length ? displayName : '');
                name.dataset.serverName = node.id;
                const address = endpoint(node.host, node.port);
                const server = cell(row, node.serverName || node.host, 'Server', address);
                server.querySelector('small').title = address;
                if (node.legacy) {
                    const warning = document.createElement('span');
                    warning.textContent = 'Legacy';
                    warning.title = 'Legacy or unencrypted transport';
                    const detail = server.querySelector('small');
                    detail.append(' · ', warning);
                    detail.title = address + ' · ' + warning.title;
                }
                cell(row, proxyProtocol(node).toUpperCase(), 'Protocol');
                const exit = state.profiles.find((profile) => profile.node === node.id);
                const status = node.disabled ? 'Disabled' : exit?.status || 'Ready to assign';
                const core = cell(row, node.core, 'Core', status);
                core.querySelector('small').title = status;
                const dnsCell = cell(row, '', 'Client DNS');
                dnsCell.textContent = '';
                const dnsButton = document.createElement('button');
                dnsButton.type = 'button';
                dnsButton.className = 'bv-dns-chip';
                dnsButton.textContent = ({auto: 'Automatic', quad9: 'Quad9', google: 'Google',
                    alibaba: 'Alibaba', custom: 'Custom'}[node.dnsMode] || 'Automatic');
                dnsButton.setAttribute('aria-label', 'Choose client DNS for ' + node.name +
                    ', currently ' + dnsButton.textContent);
                dnsButton.title = node.dnsMode === 'auto' || !node.dnsMode
                    ? 'Automatic: ' + ({subscription: 'subscription DNS', proxy: 'proxy DNS',
                        fallback: 'Quad9 and Google'}[node.dnsAutoSource] || 'Quad9 and Google')
                    : dnsButton.textContent;
                dnsButton.addEventListener('click', () => openProxyDns(node));
                dnsCell.append(dnsButton);
                const ping = cell(row, '', 'Test result');
                ping.className = 'bv-ping-cell';
                const actions = serverControls(row);
                appendConnectionTest(actions, exit ? 'testExit' : 'testProxyNode', exit?.id || node.id, node.name,
                    {nodeId: node.id, ping});
                const edit = nameEditor(row, node.name, node.id, 'renameProxyNode',
                    renderProxyCatalog, (name) => { node.name = name; });
                if (edit) {
                    actions.append(edit);
                }
                const remove = button('Remove', (event) => {
                    if (window.confirm('Remove “' + node.name + '” from the proxy list?')) {
                        void mutate(event.currentTarget, () => api('removeProxyNode', {id: node.id}),
                            'Server removed.', () => void reloadProxyCatalog());
                    }
                }, 'Remove ' + node.name);
                remove.disabled = Boolean(removalReason('proxy', node));
                remove.title = removalReason('proxy', node);
                actions.append(remove);
            }
            updateServerSelection('proxy');
        }

        function proxyProtocol(node) {
            return node.protocol === 'socks' ? 'socks5' : node.protocol;
        }

        function renderWarnings(warnings) {
            const node = byId('warnings');
            node.replaceChildren();
            for (const warning of warnings) {
                const entry = document.createElement('li');
                entry.textContent = typeof warning === 'string' ? warning : shown(warning?.message, '');
                if (entry.textContent) {
                    node.append(entry);
                }
            }
            node.hidden = !node.children.length;
        }

        function refreshDashboard() {
            if (!state.dashboardRequest) {
                state.dashboardRequest = fetchDashboard().finally(() => {
                    state.dashboardRequest = null;
                });
            }
            return state.dashboardRequest;
        }

        function showRouterAddress(address, scope) {
            const label = byId('router-address');
            if (!label || typeof address !== 'string' || !/^[0-9a-fA-F:.]+$/.test(address)) return;
            label.textContent = '(' + address + ')';
            label.title = scope === 'public' ? 'Router WAN public IP' : 'Router local IP';
            label.hidden = false;
            routerAddressPublic = scope === 'public';
        }

        function refreshRouterAddress(force = false) {
            if (routerAddressRequest) return routerAddressRequest;
            if (!force && Date.now() - routerAddressCheckedAt < 600000) return Promise.resolve();
            routerAddressCheckedAt = Date.now();
            routerAddressRequest = api('routerAddress', undefined, '', 'service', 5000)
                .then((result) => showRouterAddress(result.address, result.scope))
                .catch(() => { /* The dashboard keeps its local address if WAN lookup is unavailable. */ })
                .finally(() => { routerAddressRequest = null; });
            return routerAddressRequest;
        }

        function showRouterDns(result) {
            const label = byId('router-dns');
            const servers = array(result?.configured).filter((server) => typeof server === 'string');
            const valid = typeof result?.server === 'string' && /^[0-9a-fA-F:.]+$/.test(result.server);
            if (valid && ['primary', 'fallback'].includes(result.status)) {
                const ping = Number.isFinite(result.pingMs) ? result.pingMs + ' ms' : 'unavailable';
                label.textContent = '(DNS ' + result.server + ' · ping ' + ping + ')';
                label.title = (result.status === 'fallback' ? 'Using a DNS fallback. ' : '') +
                    'DNS lookup ' + (Number.isFinite(result.dnsMs) ? result.dnsMs + ' ms' : 'succeeded') +
                    '. Configured: ' + servers.join(', ');
            } else {
                label.textContent = result?.status === 'unconfigured' ? '(DNS not configured)' : '(DNS unavailable)';
                label.title = servers.length ? 'Configured: ' + servers.join(', ') : 'No system DNS servers configured.';
            }
            label.dataset.status = result?.status || 'unavailable';
            label.hidden = false;
        }

        function refreshRouterDns(force = false) {
            if (routerDnsRequest) return routerDnsRequest;
            if (!force && Date.now() - routerDnsCheckedAt < 30000) return Promise.resolve();
            routerDnsCheckedAt = Date.now();
            routerDnsRequest = api('routerDns', undefined, '', 'service', 19000)
                .then(showRouterDns)
                .catch(() => showRouterDns({status: 'unavailable', configured: []}))
                .finally(() => { routerDnsRequest = null; });
            return routerDnsRequest;
        }

        async function refreshSignInStatus() {
            if (state.dashboardRequest) {
                await state.dashboardRequest;
            }
            await refreshDashboard();
        }

        async function fetchDashboard() {
            state.deviceAvailabilityRevision++;
            const refresh = byId('refresh');
            const loginRevision = state.loginRevision;
            refresh.disabled = true;
            byId('dashboard-retry').disabled = true;
            try {
                const data = await api('dashboard');
                if (typeof data.settings?.enabled !== 'boolean' ||
                    ![data.profiles, data.assignments, data.services].every(Array.isArray)) {
                    throw new Error('The router returned an incomplete dashboard.');
                }
                state.settings = data.settings;
                state.dashboardReady = true;
                if (!routerAddressPublic) {
                    showRouterAddress(data.settings.dashboardAddresses?.lan, 'local');
                }
                refreshRouterAddress();
                refreshRouterDns();
                if (data.settings.devicePinsSaved) {
                    state.devicePins = new Set(array(data.settings.devicePins));
                }
                applyLanguage(data.language);
                updateProfileTests(array(data.profiles));
                state.profiles = array(data.profiles);
                state.groups = array(data.groups);
                state.assignments = array(data.assignments);
                state.devices = array(data.devices);
                state.tailnetDevices = array(data.tailnetDevices);
                state.tailnetStatusAvailable = data.tailnetStatusAvailable === true;
                state.discoveryTruncated = data.truncated === true;
                state.services = array(data.services);
                state.chinaRules = data.chinaRules || {available: false};
                state.youtubeRules = data.youtubeRules || {available: false};
                state.appleRules = data.appleRules || {available: false};
                state.googleRules = data.googleRules || {available: false};
                state.netflixRules = data.netflixRules || {available: false};
                const serviceIds = new Set(state.services.map((service) => service.id));
                for (const id of state.serviceTests.keys()) {
                    const test = state.serviceTests.get(id);
                    const route = state.profiles.find((item) => item.id === test.profile && item.provider === 'mysterium');
                    const recovered = ['router probe succeeded', 'proxy probe succeeded'].includes(route?.reachability);
                    const failed = ['router probe failed', 'proxy probe failed'].includes(route?.reachability);
                    if (!serviceIds.has(id) || (Number(route?.checkedAt) > Number(test.checkedAt) &&
                        ((recovered && test.kind !== 'pass') || (failed && test.kind === 'pass')))) {
                        state.serviceTests.delete(id);
                    }
                }
                state.proxyCores = data.proxyCores || {};
                state.canManageCores = data.canManageCores === true;
                setUpdateAccess(data);
                state.canManageBackups = data.canManageBackups === true && !insecureWebGui;
                state.canManagePrivateBackups = data.canManagePrivateBackups === true && !insecureWebGui;
                byId('core-manager').hidden = !state.canManageCores;
                if (state.section === 'proxies' && state.canManageCores && !state.coreStatusAttempted) {
                    void refreshCores();
                }
                state.presets = data.servicePresets || {};
                state.vpnProviders = data.vpnProviders || {mullvad: {name: 'Mullvad'}};
                if (!state.vpnProviders[state.provider]) state.provider = 'mullvad';
                state.providerAccounts = data.providerAccounts || {};
                state.mystAuth = data.mystAuth || {};
                state.ivpnAuth = data.ivpnAuth || {};
                state.nativeGateways = array(data.nativeGateways);
                const providers = Object.entries(state.vpnProviders).map(([value, details]) => ({value, label: details.name}))
                    .sort((a, b) => serviceOrder.compare(a.label, b.label));
                options(byId('provider'), providers, 'Choose a VPN service', state.provider);
                if (state.section === 'vpns') renderProvider();
                if (state.section === 'vpns' && state.provider === 'mysterium' &&
                    state.providerAccounts.mysterium === true && !providerLoadBusy &&
                    state.providerLocations.get('mysterium')?.country !== byId('myst-type').value) {
                    void loadProviderServers();
                }
                state.canManage = data.canManage !== false;
                updateServerSelection('vpn');
                updateServerSelection('proxy');
                state.activeSmartInterfaces = list(data.activeSmartInterfaces || data.settings?.smartInterfaces);
                if (!state.signingIn && loginRevision === state.loginRevision) {
                    const signedIn = data.mullvadSignedIn === true && !insecureWebGui;
                    const saved = data.mullvadLoginSaved === true && !insecureWebGui;
                    if (saved !== state.mullvadLoginSaved) {
                        byId('save-login').checked = saved;
                        state.restoreAttempted = false;
                    }
                    state.mullvadLoginSaved = saved;
                    if (state.mullvadSignedIn && !signedIn) {
                        byId('account-status').textContent = saved ? 'Reconnecting saved Mullvad login…'
                            : 'Mullvad sign-in expired. Sign in again to add servers.';
                    }
                    setMullvadSignedIn(signedIn);
                    if (signedIn && !byId('account-status').textContent) {
                        byId('account-status').textContent = 'Signed in to Mullvad.';
                        refreshMullvadAccount();
                    }
                }
                if (!state.canManage && state.section === 'proxies') {
                    showSection('network');
                }
                root.dataset.canManage = String(state.canManage);
                if (!state.canManage) {
                    byId('assignment').hidden = true;
                    state.editing = null;
                    closeNetworkDevice();
                }
                state.availableInterfaces = array(data.settings?.availableInterfaces || data.availableInterfaces);
                if (!byId('assignment').hidden && byId('device-kind').value === 'tailnet') {
                    renderAssignmentInterfaces();
                }
                if (state.section === 'vpns') renderProfiles();
                if (state.section === 'vpns' && state.catalogLoaded) {
                    renderRelays();
                }
                renderServices();
                if (state.section === 'proxies') renderProxyCatalog();
                renderSettings();
                if (state.section === 'tailscale') renderTailscale();
                if (state.section === 'groups') renderGroups();
                renderWarnings(array(data.warnings));
                renderPanels();
                renderSystem();
                byId('dashboard-status').hidden = true;
                if (state.section === 'system' && state.canManageUpdates && !state.update) {
                    void refreshUpdate();
                }
                if (!state.signingIn && loginRevision === state.loginRevision) restoreSavedLogin();
                if (state.canManage && !state.proxyCatalogLoaded) {
                    void refreshProxyCatalog();
                }
                return true;
            } catch (error) {
                byId('observed').textContent = 'Devices and rules could not be refreshed.';
                state.dashboardReady = false;
                renderPanels();
                renderSystem();
                byId('dashboard-detail').textContent = (state.settings
                    ? 'Showing the last loaded settings. Changes are paused. '
                    : 'Saved settings could not be loaded. ') + errorMessage(error, 'The dashboard is unavailable.');
                byId('dashboard-status').hidden = false;
                byId('dashboard-retry').hidden = false;
                if (state.section === 'system') void recoverUpdateAccess();
                return false;
            } finally {
                byId('dashboard-retry').disabled = false;
                refresh.disabled = state.deviceRefreshRunning;
            }
        }

        function observedDevicePair() {
            if (byId('device-kind').value !== 'lan') return false;
            const primary = byId('mac').value.trim().toLowerCase();
            const alternate = byId('alternate-mac').value.trim().toLowerCase();
            if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(primary) ||
                !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(alternate) || primary === alternate) return false;
            const ip = byId('ip').value.trim();
            const devices = state.devices.filter((device) => device.interface === byId('interface').value &&
                device.ipv4 === ip);
            return devices.length === 2 && devices.every((device) =>
                [primary, alternate].includes(device.mac.toLowerCase()) &&
                (!device.ipv4Addresses || (device.ipv4Addresses.length === 1 && device.ipv4Addresses[0] === ip)) &&
                (!device.reservationIpv4 || device.reservationIpv4 === ip));
        }

        function updateFailure() {
            const mode = byId('mode').value;
            const full = mode === 'full';
            const combined = mode === 'full_multi';
            const baseServer = usesBaseServer(mode);
            const primary = baseServer ? byId('profile').value : '';
            const failover = byId('failure');
            const tailnet = byId('device-kind').value === 'tailnet';
            const interfaceField = byId('interface');
            const automatic = tailnet && (interfaceField.value === 'tailscale0' ||
                list(state.settings?.tailscaleInterfaces).length === 0);
            byId('assignment-interface-field').hidden = automatic || Boolean(state.editing || state.assignmentDevice);
            interfaceField.required = !automatic;
            const sameDevicePair = observedDevicePair();
            byId('save-device').disabled = (automatic && !state.settings?.tailscaleSetup?.ready && !state.editing)
                || (!tailnet && state.assignmentDevice?.addressConflict === true && !sameDevicePair);
            byId('mac-field').hidden = tailnet;
            byId('mac').required = !tailnet;
            byId('ipv6-field').hidden = automatic;
            byId('ipv6').required = tailnet && !automatic;
            byId('profile-label').textContent = combined ? 'Base server' : 'Saved server';
            byId('profile-field').hidden = !baseServer;
            byId('profile').required = baseServer;
            const kill = byId('device-kill');
            const torrent = byId('device-torrent');
            torrent.disabled = !full;
            if (!full) torrent.checked = false;
            const supportsKillSwitch = baseServer;
            byId('device-kill-field').hidden = !(supportsKillSwitch || mode === 'multi');
            limitKillSwitchToBase(kill, supportsKillSwitch);
            if (torrent.checked) {
                kill.checked = true;
                kill.disabled = true;
            }
            const allowOnDemand = full && !tailnet;
            byId('device-on-demand-field').hidden = !allowOnDemand;
            byId('device-on-demand-note').hidden = !supportsKillSwitch;
            byId('device-on-demand').disabled = !allowOnDemand;
            byId('device-on-demand-note').textContent = allowOnDemand && byId('device-on-demand').checked
                ? 'Automatically uses this rule when the device connects. Shared tunnels may stay ready.'
                : 'Keep the tunnel ready while this rule is enabled.';
            const killSwitch = supportsKillSwitch && kill.checked;
            byId('failure-field').hidden = !full || !primary || killSwitch;
            const showBackup = full && primary && !killSwitch && failover.value === 'backup';
            byId('backup-field').hidden = !showBackup;
            byId('backup').required = Boolean(showBackup);
            const servers = routingServers();
            options(byId('backup'), servers.filter((profile) => profile.id !== primary).map(exitChoice), 'Choose a backup server');
            const profile = servers.find((item) => item.id === primary);
            byId('profile').setCustomValidity(primary && !profile ? 'Choose an available route.'
                : combined && profile && !hasVpnDns(profile) ? 'Choose a base server with VPN DNS.' : '');
            const interfaceId = byId('interface').value.trim();
            const notes = [];
            if (tailnet) {
                notes.push(automatic ? (state.settings?.tailscaleSetup?.ready
                    ? 'Traffic uses this rule when the device selects OPNsense as its exit node.'
                    : state.settings?.tailscaleSetup?.reason || 'Open OPNsense Tailscale settings to finish exit node setup.')
                    : 'Use the peer addresses seen on the configured gateway link.');
            }
            if (mode === 'multi' || combined) {
                notes.push('Matching destinations use their Multi-Path servers.');
                notes.push(combined ? 'Default traffic uses the base server.'
                    : 'Other traffic uses regular internet. Choose a base server to enable Kill Switch.');
                if (mode === 'multi' && state.editing?.mode === 'multi' && state.editing?.killSwitch) {
                    notes.push('The saved Kill Switch remains active until you save this rule.');
                }
                if (!state.services.some((service) => service.profile && service.profile !== bypassDestination)) {
                    notes.push('Assign a server to a list in Multi-Path Settings.');
                }
            }
            if (mode === 'blocked') {
                notes.push('Internet and router Tor proxy access are blocked for this device. Local network access follows your firewall rules.');
                if (!tailnet) notes.push('Public IPv6 is blocked for this interface.');
            }
            if (killSwitch) {
                notes.push(combined ? 'An offline Multi-Path server blocks only its matching destinations. An offline base server blocks default traffic; healthy Multi-Path routes continue.'
                    : full ? 'The Kill Switch blocks internet for this device if its server goes offline.'
                        : 'If a Multi-Path server goes offline, its matching destinations are blocked.');
                notes.push(torrent.checked
                    ? 'Torrent Mode routes IPv4 public traffic and DNS through the selected tunnel. Public IPv6 is blocked. Bypass lists are ignored; if the tunnel fails, internet stops.'
                    : 'Explicit Bypass destinations use direct internet even while the Kill Switch protects other traffic.');
            } else if (supportsKillSwitch) {
                notes.push(combined
                    ? 'If the base server goes offline, default traffic uses direct internet. An offline Multi-Path server still blocks its matching destinations.'
                    : 'Bypass uses direct internet when available.');
            }
            const strict = list(state.settings?.strictInterfaces).includes(interfaceId);
            if (killSwitch && !tailnet) {
                notes.push('Public IPv6 is blocked for this interface while a LAN device has Kill Switch enabled.');
            } else if ((full || mode === 'blocked' || killSwitch) && !automatic && !strict && !byId('ipv6').value.trim()) {
                notes.push('Enter a stable IPv6 address to cover it too.');
            }
            byId('route-note').textContent = notes.join(' ');
        }

        function deviceMacBinding() {
            return !byId('device-bind-mac').disabled && byId('device-bind-mac').checked;
        }

        function reserveDeviceAddress() {
            const observed = state.assignmentDevice;
            return byId('device-kind').value === 'lan' &&
                Boolean(observed?.canUseInterface && (observed.reserveIp ||
                    (observedDevicePair() && state.devices.filter((device) =>
                        device.interface === byId('interface').value && device.ipv4 === byId('ip').value.trim() &&
                        list(device.sources).some((source) => source === 'Dnsmasq DHCP' || source === 'Kea DHCPv4'))
                        .length === 1))) &&
                (!state.editing || state.editing.bindMac === true);
        }

        function updateDeviceIdentity() {
            const observed = state.assignmentDevice;
            const saved = state.editing;
            const tailnet = byId('device-kind').value === 'tailnet';
            const supportsMac = !tailnet && Boolean(observed || saved);
            byId('alternate-mac-field').hidden = tailnet;
            byId('alternate-mac').disabled = tailnet;
            if (!tailnet && byId('alternate-mac').value.trim()) {
                byId('device-bind-mac').checked = true;
            }
            byId('device-bind-mac-field').hidden = !supportsMac;
            byId('device-bind-mac').disabled = !supportsMac;
            const bindMac = deviceMacBinding();
            const reserve = reserveDeviceAddress();
            const waitingForAddress = saved?.bindMac && bindMac && !saved.effectiveIp;
            if (!tailnet && (observed || saved)) {
                const observedAddress = observed?.reserveAddress || observed?.ip || saved?.ip || '';
                byId('ip').value = bindMac ? (observed?.effectiveIp || saved?.effectiveIp ||
                    (waitingForAddress && reserve ? observed.reserveAddress : observed?.ip) || saved?.ip || '')
                    : (saved && !saved.bindMac ? saved.ip : observedAddress);
            }
            byId('save-device').textContent = reserve ? 'Reserve IP and save rule' : 'Save device rule';
            let note = '';
            if (observed && !observed.canUseInterface && !tailnet) {
                note = 'Select this interface under Routing coverage and save, then refresh.';
            } else if (observed?.addressConflict && !byId('alternate-mac').value.trim()) {
                note = 'If two LAN ports belong to this one device, enter its second MAC below. Otherwise review the conflicting DHCP leases in OPNsense.';
            } else if (byId('alternate-mac').value.trim()) {
                note = reserve
                    ? 'Both MACs share this route. Saving reserves the active DHCP lease.'
                    : 'Both MACs share this route. Reserve this IP for one port in OPNsense first.';
            } else if (bindMac) {
                note = 'The rule follows changes to the DHCP reservation for this MAC on the selected interface.';
                if (reserve) {
                    note += ' Saving reserves the current address.';
                }
                if (waitingForAddress) {
                    note += ' Waiting for DHCP. The rule can be edited now and will follow the next confirmed reservation.';
                }
            } else if (reserve) {
                note = 'Save this device’s current address as a DHCP reservation and apply the rule.';
            } else if (tailnet && observed && !observed.reserved) {
                note = 'This peer needs both Tailscale addresses.';
            } else if (tailnet && !observed && !saved) {
                note = 'Use the device’s IPv4 address from the Tailscale app. OPNsense verifies the peer when you save.';
            } else if (tailnet && saved && !state.settings?.tailscaleSetup?.ready) {
                note = 'Changes are saved for the next time the Tailscale exit node is ready.';
            } else if (!tailnet && !observed?.reserved && (!saved || saved.bindMac === true)) {
                note = 'Use the device’s reserved DHCP address and MAC.';
            }
            byId('identity').textContent = note;
        }

        function renderAssignmentInterfaces(previous = byId('interface').value) {
            const managed = list(state.settings?.interfaces);
            const tailnet = list(state.settings?.tailscaleInterfaces);
            const peer = byId('device-kind').value === 'tailnet';
            const choices = availablePorts().filter((port) => managed.includes(port.id)
                && (peer ? tailnet.includes(port.id) : !tailnet.includes(port.id)))
                .map((port) => ({value: port.id, label: networkName(port.id)}));
            if (peer && (state.settings?.tailscaleSetup?.ready || previous === 'tailscale0')) {
                choices.unshift({value: 'tailscale0', label: networkName('tailscale0')});
            }
            if (state.editing && previous && !choices.some((choice) => choice.value === previous)) {
                choices.push({value: previous, label: networkName(previous)});
            }
            options(byId('interface'), choices, choices.length ? 'Choose an interface' : 'Enable an interface first',
                previous || (peer && state.settings?.tailscaleSetup?.ready ? 'tailscale0'
                    : (choices.length === 1 ? choices[0].value : '')));
        }

        function supportsNetworkDeviceBypass(mode) {
            return usesBaseServer(mode) || mode === 'multi';
        }

        function closeNetworkDevice() {
            byId('network-device').hidden = true;
            state.networkDevice = null;
        }

        function openNetworkDevice(assignment, discovered, showBypass, enableBypass = false) {
            byId('assignment').hidden = true;
            state.editing = null;
            state.networkDevice = {assignment, discovered, showBypass};
            const name = byId('network-device-name');
            name.value = assignment?.label || discovered?.label || discovered?.ip || '';
            byId('network-device-bypass-field').hidden = !showBypass;
            byId('network-device-bypass').checked = enableBypass || assignment?.networkBypass === true;
            const reserve = !assignment && discovered?.reserveIp;
            const notes = [];
            if (showBypass) {
                notes.push('Bypass sends this device’s IPv4 traffic directly to the internet while supported Whole-Network coverage is active and its Kill Switch is off.');
            }
            if (reserve) {
                notes.push('Saving reserves the device’s current DHCP address.');
            }
            byId('network-device-note').textContent = notes.join(' ');
            byId('network-device').hidden = false;
            revealEditor(byId('network-device'), name);
        }

        function openAssignment(assignment = null, kind = 'lan', discovered = null) {
            closeNetworkDevice();
            state.editing = assignment;
            state.assignmentDevice = discovered;
            const device = assignment || discovered;
            const locked = Boolean(device);
            byId('assignment').hidden = false;
            byId('assignment-title').textContent = assignment ? 'Edit device rule' : 'Add device rule';
            byId('ip').value = device?.ip || '';
            byId('mac').value = device?.mac || '';
            byId('alternate-mac').value = assignment?.alternateMac || '';
            const relatedMacs = !assignment && device && kind === 'lan'
                ? state.devices.filter((item) => item.interface === device.interface &&
                    item.ipv4 === device.ip && item.mac !== device.mac).map((item) => item.mac)
                : [];
            byId('alternate-mac-choices').replaceChildren(...relatedMacs.map((mac) => {
                const option = document.createElement('option');
                option.value = mac;
                return option;
            }));
            byId('ipv6').value = device?.ipv6 || '';
            byId('device-kind').value = assignment?.kind || kind;
            byId('device-kind').disabled = locked;
            renderAssignmentInterfaces(device?.interface || '');
            byId('mode').value = modes[assignment?.mode] ? assignment.mode : 'full';
            byId('ip').readOnly = locked;
            byId('ipv6').readOnly = Boolean(discovered && kind === 'tailnet');
            byId('interface').disabled = Boolean(device?.interface);
            byId('mac').readOnly = locked;
            byId('device-label').value = device?.label || '';
            const selected = assignment?.profile || '';
            const choices = routingServers().map(exitChoice);
            if (selected && !choices.some((choice) => choice.value === selected)) {
                choices.push({value: selected, label: 'Unavailable VPN profile'});
            }
            options(byId('profile'), choices, 'Choose a server', selected);
            byId('failure').value = assignment?.failure === 'backup' ? 'backup' : 'wan';
            requireKillSwitch(byId('device-kill'), false);
            byId('device-kill').checked = (usesBaseServer(assignment?.mode) || assignment?.mode === 'multi')
                ? (assignment.killSwitch ?? assignment.failure === 'block') : true;
            byId('device-torrent').checked = assignment?.torrentMode === true;
            byId('device-on-demand').checked = assignment?.onDemand !== false;
            byId('device-bind-mac').checked = assignment ? assignment.bindMac === true
                : discovered?.macBindingSupported === true;
            updateDeviceIdentity();
            updateFailure();
            byId('backup').value = assignment?.backup || '';
            byId('remove-assignment').hidden = !assignment;
            revealEditor(byId('assignment'), byId('assignment-title'));
        }

        async function mutate(control, operation, success, onSuccess, recover, fastRefresh = false,
            pending = 'Waiting for the router…') {
            if (state.busy) {
                notice('Another router operation is still running. Wait for it to finish before saving.', 'warning');
                return false;
            }
            state.busy = true;
            let completed = false;
            updateServerSelection('vpn');
            updateServerSelection('proxy');
            control = control || byId('refresh');
            control.disabled = true;
            if (control === byId('register')) {
                renderRelayChoice();
            }
            notice(pending);
            try {
                const result = await operation();
                completed = true;
                const message = typeof result.message === 'string' ? result.message : success;
                const reconnectWarning = result.reconnected?.incomplete
                    ? ' Some existing sessions could not be reset.' : '';
                const warning = result.warning ? ' ' + result.warning : reconnectWarning;
                notice(message + (result.killSwitchReset ? ' Previous connections from the assigned addresses were reset.' : '')
                    + warning, warning ? 'warning' : 'success');
                if (onSuccess) {
                    onSuccess(result);
                }
                const reload = async () => {
                    if (state.dashboardRequest) await state.dashboardRequest;
                    if (!await refreshDashboard() && !await refreshDashboard() && (!fastRefresh || !state.busy)) {
                        notice('The change was saved, but the dashboard could not refresh. Press Refresh to load the current rule.', 'warning');
                    }
                };
                if (fastRefresh) {
                    void reload().catch(() => {
                        if (!state.busy) notice('Saved, but the dashboard refresh failed. Press Refresh.', 'warning');
                    });
                } else {
                    await reload();
                }
            } catch (error) {
                if (error.ambiguous && recover) {
                    try {
                        notice('Connection interrupted. Checking the saved result…', 'warning');
                        if (await recover()) {
                            notice(success, 'success');
                            completed = true;
                        }
                    } catch (_) {
                        // Keep the original request error when the status check also fails.
                    }
                }
                if (!completed) {
                    notice(errorMessage(error, 'The operation could not be completed.'), 'danger', error.overlap);
                }
            } finally {
                state.busy = false;
                control.disabled = false;
                if (state.provider === 'proton') renderProton();
                updateServerSelection('vpn');
                updateServerSelection('proxy');
                if (control === byId('register')) {
                    renderRelayChoice();
                }
            }
            return completed;
        }

        function removeProfile(profile, control) {
            if (!window.confirm('Remove “' + profileName(profile.id) + '” from this router?')) {
                return;
            }
            const operation = profile.node && ['nord', 'mysterium'].includes(profile.provider)
                ? () => api(profile.provider === 'nord' ? 'removeManagedNord' : 'removeManagedMysterium', {id: profile.node})
                : () => api('removeProfile', {id: profile.id});
            void mutate(control, operation, 'VPN server removed.', () => {
                if (profile.node) {
                    state.proxyNodes = state.proxyNodes.filter((node) => node.id !== profile.node);
                    state.proxyCatalogLoaded = false;
                }
                state.tests.delete(profile.node ? 'proxy:' + profile.node : 'exit:' + profile.id);
            });
        }

        function relayCity(relay) {
            return relay.country + ' / ' + relay.city;
        }

        function renderRelays() {
            const relays = state.relays;
            const countries = [...new Set(relays.map((item) => item.country).filter(Boolean))].sort();
            options(byId('country'), countries.map((value) => ({value, label: value})), 'All countries');
            const country = byId('country').value;
            const fromCountry = relays.filter((item) => !country || item.country === country);
            const cities = new Map(fromCountry.filter((item) => item.city)
                .map((item) => [relayCity(item), country ? item.city : item.city + ', ' + item.country]));
            const cityChoices = [...cities].map(([value, label]) => ({value, label}))
                .sort((left, right) => left.label.localeCompare(right.label));
            options(byId('city'), cityChoices, 'All cities');
            const city = byId('city').value;
            const servers = fromCountry.filter((item) => !city || relayCity(item) === city)
                .sort((left, right) => String(left.hostname || left.id).localeCompare(String(right.hostname || right.id)));
            const previousRelay = byId('relay').value;
            options(byId('relay'), servers.map((relay) => ({
                value: relay.id,
                label: (relay.hostname || relay.id) + (relay.active === false ? ' (unavailable)' : '')
            })), 'Select a server');
            [...byId('relay').options].slice(1).forEach((option, index) => {
                option.disabled = servers[index].active === false;
            });
            if (servers.some((server) => server.id === previousRelay && server.active === false)) {
                byId('relay').value = '';
            }
            renderRelayChoice();
        }

        function renderRelayChoice() {
            const relay = state.relays.find((item) => item.id === byId('relay').value && item.active !== false);
            byId('relay-choice').textContent = relay
                ? [relay.country, relay.city, relay.hostname || relay.id].filter(Boolean).join(' · ')
                : '';
            const result = relay && state.tests.get('relay:' + relay.id);
            byId('relay-test').textContent = result?.text || '';
            byId('relay-test').dataset.result = result?.kind || '';
            const register = byId('register');
            const saved = relay && state.profiles.some((profile) => profile.relay === relay.id);
            register.textContent = saved ? 'Already added' : 'Add server';
            if (state.busy && !saved) {
                register.textContent = 'Adding…';
            }
            register.disabled = !relay || !state.mullvadSignedIn || Boolean(saved) || state.busy;
            byId('test-relay').disabled = !relay || !state.mullvadSignedIn ||
                state.tests.get('relay:' + relay.id)?.kind === 'pending';
        }

        async function pingRelay() {
            const relay = byId('relay').value;
            const key = 'relay:' + relay;
            await testConnection('testRelay', relay, key, false);
        }

        async function addSelectedMullvadServer(control) {
            const status = byId('register-status');
            if (state.busy) {
                status.textContent = 'Another router operation is still running. Wait for it to finish, then try again.';
                return;
            }
            const relayId = byId('relay').value;
            const relay = state.relays.find((item) => item.id === relayId && item.active !== false);
            if (!state.mullvadSignedIn || !relay) {
                status.textContent = !state.mullvadSignedIn
                    ? 'Sign in to Mullvad again before adding a server.' : 'Choose an available server before adding it.';
                return;
            }
            status.textContent = 'Adding ' + (relay.hostname || relay.id) + '…';
            const completed = await mutate(control || byId('register'), () => api('register', {
                relay: relayId, name: byId('register-name').value.trim(), port: Number(byId('register-port').value)
            }), 'Mullvad server added.', (result) => {
                if (result.profile) {
                    state.tests.delete('exit:' + result.profile);
                }
                byId('register-name').value = '';
                byId('register-port').value = '51820';
                byId('relay').value = '';
            });
            status.textContent = completed
                ? 'Server added. Find it in Saved VPN servers below.'
                : 'The server was not added. Read the error above, correct it, then try again.';
        }

        function appendConnectionTest(actions, action, id, name, {nodeId, disabled = false, title = 'Test', ping, atEnd = false} = {}) {
            const key = nodeId ? 'proxy:' + nodeId
                : ({testDeviceRoute: 'device:', pingDeviceRoute: 'device:', testTailnetBase: 'tailnet-base:',
                    pingTailnetBase: 'tailnet-base:'}[action] || 'exit:') + id;
            const control = button(title, () => void testConnection(action, id, key, Boolean(nodeId)), title + ' ' + name);
            control.dataset.testKey = key;
            control.dataset.proxyTest = String(Boolean(nodeId));
            control.dataset.disabled = String(disabled);

            const status = document.createElement(ping ? 'div' : 'small');
            status.className = ping ? 'bv-ping-result' : 'bv-test-result';
            status.dataset.testResult = key;
            const detail = document.createElement('span');
            detail.setAttribute('role', 'status');
            const dismiss = button('×', () => {
                const result = state.tests.get(key);
                if (result?.kind === 'fail') {
                    result.dismissed = true;
                    refreshConnectionTests(key);
                    control.focus();
                }
            }, 'Dismiss test error for ' + name);
            dismiss.className = 'bv-test-dismiss';
            let error;
            if (ping) {
                error = button('Fail', () => {
                    const dialog = byId('ping-dialog');
                    const result = state.tests.get(key);
                    byId('ping-dialog-title').textContent = name + (result?.apiError ? ' · Test unavailable'
                        : result?.unstable ? ' · Unstable'
                        : result?.kind === 'fail' ? ' · Test failed' : ' · Route test');
                    byId('ping-dialog-detail').textContent = result?.text || '';
                    dialog.showModal();
                }, 'Show test error for ' + name);
                error.className = 'bv-ping-error';
                status.append(detail, error, dismiss);
                ping.replaceChildren(status);
            } else {
                status.append(detail, dismiss);
                actions.append(status);
            }
            if (atEnd) actions.insertBefore(control, ping);
            else actions.prepend(control);
            testDisplays.set(control, {status, detail, dismiss, error, name});
            updateConnectionTest(control);
        }

        function updateConnectionTest(control) {
            const {status, detail, dismiss, error, name} = testDisplays.get(control);
            const result = state.tests.get(control.dataset.testKey);
            control.disabled = control.dataset.disabled === 'true' || result?.kind === 'pending' ||
                Boolean(state.bulkPing.kind) || (control.dataset.proxyTest === 'true' && state.proxyTestRunning);
            const failed = result?.kind === 'fail' && result.dismissed !== true;
            const unavailable = result?.kind === 'unverified' && (result.apiError || result.unstable);
            if (error) {
                const routeTest = result?.routeTest === true && !result.dismissed && Boolean(result.latency);
                const label = routeTest ? result.latency : failed ? 'Fail' : result?.unstable ? 'Unstable' : unavailable ? 'Error'
                    : result?.kind === 'pass' ? result.latency
                    : result?.kind === 'pending' ? 'Testing…' : '';
                detail.textContent = routeTest ? result.text : label;
                detail.classList.toggle('bv-ping-announcement', failed || routeTest || unavailable);
                error.hidden = !failed && !routeTest && !unavailable;
                error.textContent = label;
                error.title = failed || routeTest || unavailable ? result.text : '';
                if (routeTest || result?.unstable) {
                    error.setAttribute('aria-label', result.text);
                } else {
                    error.setAttribute('aria-label', 'Show test error for ' + name);
                }
            } else {
                status.hidden = !result || result.dismissed === true;
                detail.textContent = result?.routeTest ? result.text : failed ? 'Fail' : result?.latency || result?.text || '';
                detail.title = failed && !result?.routeTest ? result.text : '';
            }
            dismiss.hidden = !failed;
            status.dataset.result = result?.dismissed ? '' : result?.kind || '';
        }

        function refreshConnectionTests(key, proxy = false) {
            const selector = proxy ? '[data-proxy-test="true"]' : '[data-test-key="' + CSS.escape(key) + '"]';
            for (const control of root.querySelectorAll(selector)) {
                updateConnectionTest(control);
            }
        }

        function connectionResult(result, proxy) {
            const checkedAt = result.checkedAt || Math.floor(Date.now() / 1000);
            if (result.reachable === true) {
                const latency = result.milliseconds + ' ms' + (result.retested ? ' (retry)' : '');
                return {kind: 'pass', text: latency, latency,
                    milliseconds: Number(result.milliseconds), checkedAt};
            }
            if (result.reachable === null) {
                // Proxy probes return null when a repeat fails after a first HTTPS pass.
                return {kind: 'unverified', unstable: proxy, text: result.detail || 'The test route could not be verified.', checkedAt};
            }
            return {kind: 'fail', text: result.detail || 'The HTTPS test did not complete.', checkedAt};
        }

        async function testConnection(action, id, key, proxy, retryBusy = false) {
            if (state.tests.get(key)?.kind === 'pending') {
                return;
            }
            const relay = action === 'testRelay';
            const pending = {kind: 'pending', text: 'Testing…'};
            state.tests.set(key, pending);
            if (relay) renderRelayChoice();
            else refreshConnectionTests(key, proxy);
            while (proxy && state.proxyTestsInFlight >= bulkProxyPingConcurrency) {
                await new Promise((resolve) => setTimeout(resolve, 50));
            }
            if (proxy) {
                state.proxyTestsInFlight++;
                state.proxyTestRunning = true;
            }
            try {
                let result;
                for (let attempt = 0; ; attempt++) {
                    try {
                        result = await api(action, relay ? {relay: id} : {id});
                        break;
                    } catch (error) {
                        if (!retryBusy || attempt >= 2 || !/change is running|test slots are busy|finishing another operation/i
                            .test(errorMessage(error, ''))) throw error;
                        await new Promise((resolve) => setTimeout(resolve, 300 * (attempt + 1)));
                    }
                }
                // A dashboard reload may have reassigned or removed this node mid-test.
                if (state.tests.get(key) !== pending) return;
                if (action === 'testDeviceRoute' || action === 'testTailnetBase') {
                    const target = action === 'testTailnetBase' ? 'Base server'
                        : result.usingBackup ? 'Backup server' : 'Assigned server';
                    const reachability = result.reachable === true
                        ? target + ' · router HTTPS ' + result.milliseconds + ' ms'
                        : target + ' · ' + (result.detail || 'router HTTPS failed');
                    const offlinePeers = Array.isArray(result.offlinePeers)
                        ? result.offlinePeers.filter(name => typeof name === 'string' && name !== '').slice(0, 5) : [];
                    const unseen = offlinePeers.length
                        ? 'No completed connection observed from the device. Offline Tailscale peers: '
                            + offlinePeers.join(', ') + '. Connect the test device, select OPNsense as its exit node, '
                            + 'open a new page, and try again.'
                        : 'No completed connection observed from the device. Open a new page on the device and try again.';
                    const observation = {
                        seen: 'Recent device traffic seen in both directions',
                        partial: 'Some recent device connections received replies. Other TCP attempts have no observed reply.',
                        oneway: 'Recent TCP attempts reached the selected route. OPNsense saw no reply for those attempts.',
                        unseen,
                        inactive: result.forwardingIssue || 'Device rule has no active VPN path',
                        unavailable: 'Device traffic status unavailable'
                    };
                    const kind = result.reachable !== true || result.deviceTraffic === 'inactive' ? 'fail'
                        : result.deviceTraffic === 'seen' ? 'pass' : 'unverified';
                    state.tests.set(key, {kind, text: reachability + ' · ' + observation[result.deviceTraffic], routeTest: true,
                        latency: result.reachable === true ? result.milliseconds + ' ms' : null});
                    return;
                }
                state.tests.set(key, relay ? (result.replied
                    ? {kind: 'pass', text: result.milliseconds + ' ms', latency: result.milliseconds + ' ms'}
                    : {kind: 'fail', text: 'No ICMP reply. The WireGuard service may still be available.'})
                    : connectionResult(result, proxy));
            } catch (error) {
                if (state.tests.get(key) !== pending) return;
                state.tests.set(key, {kind: proxy ? 'unverified' : 'fail', apiError: proxy,
                    text: errorMessage(error, 'The connection test could not be completed.'),
                    checkedAt: Math.floor(Date.now() / 1000)});
            } finally {
                if (proxy) {
                    state.proxyTestsInFlight = Math.max(0, state.proxyTestsInFlight - 1);
                    state.proxyTestRunning = state.proxyTestsInFlight > 0;
                }
                if (relay) {
                    renderRelayChoice();
                } else {
                    refreshConnectionTests(key, proxy);
                }
                if (action === 'testExit' || action === 'pingExit' || action === 'testProxyNode') {
                    const profile = state.profiles.find((item) =>
                        item.id === id || (item.node && 'proxy:' + item.node === key));
                    const status = [...byId('profile-list').querySelectorAll('[data-vpn-status]')]
                        .find((cell) => cell.dataset.vpnStatus === profile?.id);
                    if (status && profile) {
                        status.textContent = vpnStatus(profile);
                    }
                }
            }
        }

        function setMullvadSignedIn(signedIn) {
            state.mullvadSignedIn = signedIn;
            byId('login-form').hidden = signedIn || insecureWebGui;
            byId('register-form').hidden = !signedIn;
            byId('restore-login').hidden = insecureWebGui || signedIn || !state.mullvadLoginSaved;
            byId('sign-out').hidden = insecureWebGui || (!signedIn && !state.mullvadLoginSaved);
            byId('sign-out').textContent = state.mullvadLoginSaved
                ? (signedIn ? 'Sign out and forget login' : 'Forget saved login') : 'Sign out';
            renderRelayChoice();
            if (signedIn && !state.catalogLoaded) {
                void loadRelays();
            }
        }

        function restoreSavedLogin() {
            if (state.section === 'vpns' && state.canManage && state.mullvadLoginSaved && !state.mullvadSignedIn
                && state.provider === 'mullvad' && !state.signingIn && !state.restoreAttempted) {
                void inspectAccount(true);
            }
        }

        async function loadRelays(refresh = false) {
            const status = byId('relay-status');
            const button = byId('refresh-relays');
            if (button.disabled) {
                return;
            }
            button.disabled = true;
            status.textContent = 'Loading Mullvad relay catalog…';
            try {
                const response = await api(refresh ? 'refreshRelays' : 'relays', refresh ? {} : undefined);
                state.catalogLoaded = true;
                state.relays = array(response.relays);
                renderRelays();
                const count = state.relays.length;
                const updated = response.fetchedAt ?? response.updated;
                const refreshError = response.refreshError || response.error;
                status.textContent = count + ' WireGuard server' + (count === 1 ? '' : 's')
                    + (updated ? ' · Updated ' + date(updated) : '')
                    + (response.stale ? ' · Catalog is stale or unavailable' : '');
                if (refreshError) {
                    status.textContent += ' · ' + refreshError;
                }
            } catch (error) {
                status.textContent = errorMessage(error, 'Relay catalog unavailable.')
                    + (state.relays.length ? ' Showing the previous results.' : '');
            } finally {
                button.disabled = false;
            }
        }

        function accountNumber() {
            const value = byId('account').value.replace(/[\s-]/g, '');
            if (!/^\d{16}$/.test(value)) {
                throw new Error(translated('Enter the 16-digit Mullvad account number.'));
            }
            return value;
        }

        async function inspectAccount(restore = false) {
            const control = byId(restore ? 'restore-login' : 'inspect-account');
            const target = byId('account-status');
            if (insecureWebGui || state.signingIn) {
                return;
            }
            control.disabled = true;
            byId('sign-out').disabled = true;
            state.signingIn = true;
            state.restoreAttempted = true;
            state.loginRevision++;
            target.textContent = translated(restore ? 'Reconnecting saved Mullvad login…' : 'Signing in to Mullvad…');
            try {
                const payload = restore ? {} : {account: accountNumber(), saveLogin: byId('save-login').checked};
                byId('account').value = '';
                const response = await api(restore ? 'restoreMullvad' : 'account', payload);
                state.mullvadLoginSaved = response.saved === true;
                state.restoreAttempted = false;
                byId('save-login').checked = state.mullvadLoginSaved;
                setMullvadSignedIn(true);
                renderMullvadAccount(response);
            } catch (error) {
                if (error.ambiguous) {
                    state.signingIn = false;
                    try {
                        await refreshSignInStatus();
                        if (state.mullvadSignedIn) {
                            target.textContent = translated('Signed in to Mullvad.');
                            refreshMullvadAccount();
                            notice(translated('Mullvad sign-in completed.'), 'success');
                            return;
                        }
                    } catch (_) {
                        // Report the original request error if status cannot be confirmed.
                    }
                }
                setMullvadSignedIn(false);
                target.textContent = '';
                notice(errorMessage(error, 'Account information is unavailable.'), 'danger');
            } finally {
                state.signingIn = false;
                control.disabled = false;
                byId('sign-out').disabled = false;
            }
            if (state.mullvadSignedIn) {
                void refreshSignInStatus();
            }
        }

        function renderMullvadAccount(response) {
            const target = byId('account-status');
            const devices = array(response.devices);
            const limit = response.maxDevices ?? response.limit;
            const expiry = response.expiresAt ?? response.expiry;
            target.textContent = (state.mullvadLoginSaved ? 'Signed in to Mullvad. Login saved. ' : 'Signed in to Mullvad. ') + devices.length + (limit ? ' of ' + limit : '') + ' device slots used.'
                + (expiry ? (response.expired ? ' Account expired ' : ' Account expires ') + date(expiry) + '.' : '')
                + (!response.expired && (response.canAddDevices === false || response.availableSlots === 0)
                    ? ' New registrations are unavailable. A registration from a removed server may be reusable.' : '');
            if (devices.length) {
                const names = document.createElement('ul');
                for (const device of devices) {
                    const entry = document.createElement('li');
                    entry.textContent = shown(device.name, 'Registered WireGuard device');
                    names.append(entry);
                }
                target.append(names);
            }
        }

        function refreshMullvadAccount() {
            if (state.mullvadSignedIn) {
                void api('mullvadAccountStatus').then((response) => {
                    if (state.mullvadSignedIn) {
                        renderMullvadAccount(response);
                    }
                }).catch(() => {});
            }
        }

        function endpoint(value, port) {
            if (!value || typeof value === 'object') {
                return '—';
            }
            return port ? (String(value).includes(':') ? '[' + value + ']:' + port : value + ':' + port) : value;
        }

        function toBytes(value) {
            if (value === null || value === undefined || value === '') {
                return null;
            }
            const parsed = Number(value);
            return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
        }

        function formatBytes(value) {
            const amount = toBytes(value);
            if (amount === null) {
                return '';
            }
            if (amount < 1024) {
                return amount + ' B';
            }
            const units = ['KiB', 'MiB', 'GiB', 'TiB'];
            let size = amount / 1024;
            let unit = 0;
            while (size >= 1024 && unit < units.length - 1) {
                size /= 1024;
                unit += 1;
            }
            return size.toFixed(1) + ' ' + units[unit];
        }

        byId('message-dismiss').addEventListener('click', (event) => {
            const focused = document.activeElement === event.currentTarget;
            notice('');
            if (focused) {
                root.querySelector('[data-bv-section][aria-pressed="true"]')?.focus();
            }
        });
        byId('close-ping-dialog').addEventListener('click', () => byId('ping-dialog').close());
        byId('refresh').addEventListener('click', async (event) => {
            const control = event.currentTarget;
            state.deviceRefreshRunning = true;
            control.disabled = true;
            let failure = '';
            try {
                await state.dashboardRequest;
                if (state.canManage) {
                    byId('observed').textContent = 'Finding LAN and Tailscale devices…';
                    await api('discoverDevices', {});
                }
            } catch (error) {
                failure = errorMessage(error, 'The active LAN check could not finish.');
            } finally {
                await refreshDashboard();
                if (failure) {
                    notice(failure, 'warning');
                }
                state.deviceRefreshRunning = false;
                control.disabled = false;
            }
        });
        for (const control of root.querySelectorAll('[data-bv-device-sort]')) {
            control.addEventListener('click', () => {
                const sort = control.dataset.bvDeviceSort;
                state.deviceSortDescending = state.deviceSortBy === sort ? !state.deviceSortDescending : false;
                state.deviceSortBy = sort;
                renderDeviceRules();
            });
        }
        byId('add-device').addEventListener('click', () => openAssignment());
        byId('add-tailnet-peer').addEventListener('click', () => openAssignment(null, 'tailnet'));
        byId('close-network-device').addEventListener('click', () => {
            closeNetworkDevice();
            byId('refresh').focus();
        });
        byId('network-device-form').addEventListener('submit', (event) => {
            event.preventDefault();
            const current = state.networkDevice;
            if (!current) {
                return;
            }
            const {assignment, discovered, showBypass} = current;
            const coverage = byId(assignment?.kind === 'tailnet' ? 'tailnet-coverage' : 'coverage');
            if (coverage.value !== 'network') {
                return;
            }
            const label = byId('network-device-name').value.trim();
            if (!label) {
                byId('network-device-name').focus();
                return;
            }
            let payload = {label};
            if (assignment) {
                payload.id = assignment.id;
            } else {
                if (discovered.reserveIp && !window.confirm('Reserve this IP address and save the device? OPNsense will reload the DHCP service.')) {
                    return;
                }
                payload = {...payload, ip: discovered.reserveAddress, mac: discovered.mac,
                    interface: discovered.interface, reserveIp: discovered.reserveIp, bindMac: discovered.macBindingSupported};
            }
            if (showBypass) {
                const bypass = byId('network-device-bypass').checked;
                if (bypass !== (assignment?.networkBypass === true)) {
                    payload.networkBypass = bypass;
                }
            }
            void mutate(event.submitter, () => api('setNetworkDevice', payload), 'Device saved.', closeNetworkDevice);
        });
        byId('close-assignment').addEventListener('click', () => {
            byId('assignment').hidden = true;
            state.editing = null;
            byId('add-device').focus();
        });
        byId('mode').addEventListener('change', updateFailure);
        byId('device-kind').addEventListener('change', () => {
            renderAssignmentInterfaces();
            updateDeviceIdentity();
            updateFailure();
        });
        byId('ipv6').addEventListener('input', updateFailure);
        byId('profile').addEventListener('change', updateFailure);
        byId('failure').addEventListener('change', updateFailure);
        byId('device-kill').addEventListener('change', updateFailure);
        byId('device-torrent').addEventListener('change', updateFailure);
        byId('device-on-demand').addEventListener('change', updateFailure);
        byId('device-bind-mac').addEventListener('change', updateDeviceIdentity);
        byId('alternate-mac').addEventListener('input', () => { updateDeviceIdentity(); updateFailure(); });
        byId('interface').addEventListener('change', updateFailure);
        byId('assign-form').addEventListener('submit', (event) => {
            event.preventDefault();
            if (byId('save-device').disabled) {
                return;
            }
            const reserveIp = reserveDeviceAddress();
            if (reserveIp && !window.confirm('Reserve this IP address and save the rule? OPNsense will reload the DHCP service.')) {
                return;
            }
            const mode = byId('mode').value;
            const payload = {
                ...(state.editing ? {id: state.editing.id} : {}),
                reserveIp,
                ip: byId('ip').value.trim(),
                interface: byId('interface').value.trim(),
                mac: byId('mac').value.trim(),
                alternateMac: byId('device-kind').value === 'lan' ? byId('alternate-mac').value.trim() : '',
                ipv6: byId('ipv6').value.trim(),
                kind: byId('device-kind').value,
                mode,
                label: byId('device-label').value.trim(),
                profile: byId('profile').value,
                backup: byId('backup').required ? byId('backup').value : '',
                killSwitch: byId('device-torrent').checked ||
                    (!byId('device-kill').disabled && byId('device-kill').checked),
                torrentMode: byId('mode').value === 'full' && byId('device-torrent').checked,
                onDemand: !byId('device-on-demand').disabled && byId('device-on-demand').checked,
                failure: byId('device-kill').checked || !usesBaseServer(mode) ? 'block'
                    : mode === 'full_multi' ? 'wan' : byId('failure').value
            };
            if (payload.kind === 'lan') {
                payload.bindMac = deviceMacBinding();
            }
            const savedDraft = () => {
                const key = payload.kind === 'tailnet' ? 'tailnet/' + payload.ip
                    : payload.interface + '/' + payload.mac;
                state.deviceServerDrafts.delete(key);
                if (state.editing) {
                    state.tests.delete('device:' + state.editing.id);
                }
                byId('assignment').hidden = true;
                state.editing = null;
            };
            void mutate(event.submitter, () => api('assign', payload), 'Device assignment saved.', savedDraft,
                () => recoverAssignmentSave(payload, savedDraft), true);
        });
        byId('remove-assignment').addEventListener('click', (event) => {
            const id = state.editing?.id;
            const strict = list(state.settings?.strictInterfaces).includes(state.editing?.interface);
            const explanation = strict ? ' This strict interface blocks unassigned clients.'
                : state.editing?.kind === 'tailnet' && state.settings?.tailnetCoverage === 'device'
                    ? ' This peer will use the local ISP with no Blank VPN or proxy rule.'
                    : ' The device will use the normal network policy and any Multi-Path rules.';
            if (id && window.confirm('Remove this device assignment?' + explanation)) {
                void mutate(event.currentTarget, () => api('removeAssignment', {id}), 'Device assignment removed.', () => {
                    byId('assignment').hidden = true;
                    state.editing = null;
                });
            }
        });
        if (insecureWebGui) {
            const target = new URL(window.location.href);
            target.protocol = 'https:';
            byId('secure-link').href = target.href;
            byId('login-http').hidden = false;
            byId('proxy-http').hidden = false;
        }
        setMullvadSignedIn(false);
        byId('provider-picker').addEventListener('submit', (event) => {
            event.preventDefault();
            const provider = byId('provider').value;
            if (state.busy || !state.vpnProviders[provider]) {
                return;
            }
            if (provider !== state.provider) {
                state.provider = provider;
                state.ivpnConfirmationAccount = '';
                resetProtonReplacement();
                for (const id of ['provider-login', 'ivpn-login', 'provider-server-form', 'provider-import', 'provider-native']) {
                    byId(id).reset();
                }
                const locationFilter = state.providerLocations.get(provider)?.country;
                byId('provider-country').value = ['nord', 'ivpn'].includes(provider) ? locationFilter || '' : '';
                byId('myst-type').value = provider === 'mysterium' ? locationFilter || savedMystType : 'hosting';
                byId('provider-server-status').textContent = '';
                byId('provider-manual').open = !state.vpnProviders[provider].login || provider === 'urnetwork' ||
                    (provider === 'proton' && !protonProfiles().length);
                byId('account').value = '';
            }
            try {
                localStorage.setItem('blankvpn-last-vpn-provider', provider);
            } catch {
                // The selected provider still applies for this page visit.
            }
            renderProvider();
            if (provider === 'mullvad') {
                restoreSavedLogin();
            } else if (!state.providerLocations.has(provider) || state.providerLocations.get(provider).stale) {
                void loadProviderServers();
            }
        });
        function bindSignIn(formId, buttonId, signIn) {
            const form = byId(formId);
            const control = byId(buttonId);
            const run = () => {
                if (form.reportValidity()) {
                    signIn(control);
                }
            };
            control.addEventListener('click', run);
            form.addEventListener('submit', (event) => {
                event.preventDefault();
                run();
            });
            form.addEventListener('keydown', (event) => {
                if (event.key === 'Enter' && event.target.tagName === 'INPUT') {
                    event.preventDefault();
                    run();
                }
            });
        }
        bindSignIn('provider-login', 'provider-sign-in', (control) => {
            const provider = state.provider;
            const secret = byId('provider-secret');
            const payload = {provider, username: byId('provider-user').value.trim(), secret: secret.value};
            if (state.busy || insecureWebGui) {
                return;
            }
            secret.value = '';
            void mutate(control, () => api('providerLogin', payload), translated('VPN login saved.'), () => {
                state.providerAccounts[provider] = true;
                state.providerLocations.delete(provider);
                byId('provider-login').reset();
                renderProvider();
                void loadProviderServers();
            }, async () => {
                await refreshSignInStatus();
                if (state.providerAccounts[provider] === true) {
                    void loadProviderServers();
                    return true;
                }
                return false;
            });
        });
        function updateMystAuth(result) {
            state.mystAuth = result;
            state.providerAccounts.mysterium = result.authenticated === true;
            renderProvider();
            if (result.authenticated) {
                void loadProviderServers();
            }
        }

        function syncMystPolling(delay = 10000) {
            const pending = state.provider === 'mysterium' && !insecureWebGui &&
                state.mystAuth.pending === true && state.providerAccounts.mysterium !== true;
            if (!pending) {
                if (mystPollTimer !== null) window.clearTimeout(mystPollTimer);
                mystPollTimer = null;
                return;
            }
            if (mystPollTimer === null && mystPollRequest === null) {
                mystPollTimer = window.setTimeout(() => {
                    mystPollTimer = null;
                    void pollMystAuth();
                }, delay);
            }
        }

        async function pollMystAuth() {
            if (mystPollRequest || state.provider !== 'mysterium' || state.mystAuth.pending !== true) return;
            if (state.busy || !state.dashboardReady) {
                syncMystPolling(1000);
                return;
            }
            mystPollRequest = (async () => {
                try {
                    byId('provider-status').textContent = translated('Checking Mysterium approval…');
                    const result = await api('mystPollAuth', {});
                    updateMystAuth(result);
                    if (result.authenticated) notice('Mysterium VPN login saved.', 'success');
                    else if (!result.pending) notice('The Mysterium approval link expired. Sign in again.', 'warning');
                } catch (error) {
                    if (error.ambiguous) {
                        try {
                            await refreshSignInStatus();
                            if (state.providerAccounts.mysterium === true) {
                                notice('Mysterium VPN login saved.', 'success');
                                void loadProviderServers();
                                return;
                            }
                        } catch (_) {
                            // Keep the poll error when the status check also fails.
                        }
                    }
                    if (state.provider === 'mysterium' && state.mystAuth.pending === true) {
                        byId('provider-status').textContent = 'Mysterium approval check failed: ' +
                            errorMessage(error, 'The router did not respond.');
                    }
                } finally {
                    mystPollRequest = null;
                    syncMystPolling();
                }
            })();
            await mystPollRequest;
        }

        function pollMystOnReturn() {
            if (mystPollTimer !== null) window.clearTimeout(mystPollTimer);
            mystPollTimer = null;
            void pollMystAuth();
        }
        window.addEventListener('focus', pollMystOnReturn);
        document.addEventListener('visibilitychange', () => {
            if (!document.hidden) pollMystOnReturn();
        });

        byId('myst-begin').addEventListener('click', (event) => {
            void mutate(event.currentTarget, () => api('mystBeginAuth', {}), translated('Mysterium approval link created.'), updateMystAuth,
                async () => {
                    await refreshSignInStatus();
                    return state.mystAuth.pending === true || state.providerAccounts.mysterium === true;
                });
        });
        byId('myst-poll').addEventListener('click', (event) => {
            if (mystPollRequest) return;
            void mutate(event.currentTarget, async () => {
                const result = await api('mystPollAuth', {});
                return {...result, message: result.authenticated ? 'Mysterium VPN login saved.'
                    : result.pending ? 'Mysterium is still waiting for approval.' : 'Start a new Mysterium sign-in.'};
            }, translated('Mysterium VPN sign-in checked.'), updateMystAuth, async () => {
                await refreshSignInStatus();
                if (state.providerAccounts.mysterium === true) {
                    void loadProviderServers();
                    return true;
                }
                return state.mystAuth.pending === true;
            });
        });
        byId('myst-type').addEventListener('change', () => {
            savedMystType = byId('myst-type').value;
            try {
                localStorage.setItem('blankvpn-mysterium-server-type', savedMystType);
            } catch {
                // The selected server type still applies for this page visit.
            }
            renderProvider();
            void loadProviderServers();
        });
        bindSignIn('ivpn-login', 'ivpn-sign-in', (control) => {
            if (state.busy || insecureWebGui) {
                return;
            }
            const account = byId('ivpn-account');
            const confirmation = byId('ivpn-confirmation');
            const payload = {account: account.value.trim() || state.ivpnConfirmationAccount, confirmation: confirmation.value.trim()};
            account.value = '';
            confirmation.value = '';
            void mutate(control, async () => {
                const result = await api('ivpnLogin', payload);
                return {...result, message: result.message || (result.authenticated ? 'IVPN login saved.' : 'Finish signing in to IVPN.')};
            }, translated('IVPN sign-in checked.'), (result) => {
                state.ivpnAuth = result;
                state.ivpnConfirmationAccount = result.challenge === 'totp' ? payload.account : '';
                state.providerAccounts.ivpn = result.saved === true;
                renderProvider();
                if (result.saved) {
                    void loadProviderServers();
                }
            }, async () => {
                await refreshSignInStatus();
                if (state.providerAccounts.ivpn === true) {
                    void loadProviderServers();
                    return true;
                }
                if (state.ivpnAuth.challenge === 'totp') {
                    state.ivpnConfirmationAccount = payload.account;
                    renderProvider();
                    return true;
                }
                return false;
            });
        });
        byId('provider-logout').addEventListener('click', (event) => {
            const provider = state.provider;
            void mutate(event.currentTarget, () => api('providerLogout', {provider}), 'Signed out. Saved tunnels can still be used.', () => {
                state.providerAccounts[provider] = false;
                if (provider === 'mysterium') {
                    state.mystAuth = {};
                } else if (provider === 'ivpn') {
                    state.ivpnAuth = {};
                    state.ivpnConfirmationAccount = '';
                }
                state.providerLocations.delete(provider);
                byId('provider-server-status').textContent = '';
                renderProvider();
            });
        });
        byId('provider-reload').addEventListener('click', () => void loadProviderServers(true));
        byId('proton-profile').addEventListener('change', renderProton);
        function restoreProton(control) {
            if (state.provider !== 'proton' || control.hidden || control.disabled) return;
            const payload = {profile: byId('proton-profile').value, server: 'original'};
            void mutate(control, () => api('switchProtonServer', payload), 'Imported Proton gateway restored.',
                () => state.tests.delete('exit:' + payload.profile), async () => {
                    await refreshSignInStatus();
                    const saved = protonProfiles().some((profile) => profile.id === payload.profile &&
                        !profile.providerLocation);
                    if (saved) state.tests.delete('exit:' + payload.profile);
                    return saved;
                }).then(renderProvider);
        }
        byId('proton-restore').addEventListener('click', (event) => restoreProton(event.currentTarget));
        byId('proton-remove').addEventListener('click', (event) => {
            const profile = protonProfiles().find((item) => item.id === byId('proton-profile').value);
            if (profile && !state.busy) removeProfile(profile, event.currentTarget);
        });
        function resetProtonReplacement() {
            byId('proton-credentials').open = false;
            byId('proton-replace').reset();
            byId('proton-replace-error').textContent = '';
            byId('proton-replace-file-status').textContent = '';
            delete byId('proton-replace').dataset.profile;
        }

        function protonConfigOptions(action) {
            return {
                ...(byId('proton-' + action + '-ipv4').checked ? {ipv4Only: '1'} : {})
            };
        }

        byId('proton-replace').addEventListener('submit', (event) => {
            event.preventDefault();
            const profile = byId('proton-profile').value;
            if (state.busy || insecureWebGui || state.provider !== 'proton' || !profile ||
                byId('proton-replace').dataset.profile !== profile) return;
            const payload = {profile, ...protonConfigOptions('replace')};
            byId('proton-replace-error').textContent = '';
            void mutate(byId('proton-replace-save'), async () => {
                try {
                    payload.config = await readConfigFile('proton-replace-file', 'proton-replace-config');
                    return await api('replaceProtonProfile', payload);
                } catch (error) {
                    if (byId('proton-replace').dataset.profile === profile) {
                        byId('proton-replace-error').textContent = errorMessage(error, 'Unable to replace the tunnel credentials.');
                    }
                    throw error;
                }
            }, 'Proton tunnel credentials replaced.', () => {
                state.tests.delete('exit:' + profile);
                if (byId('proton-replace').dataset.profile === profile) resetProtonReplacement();
            });
        });
        byId('provider-country').addEventListener('input', renderProvider);
        byId('provider-server').addEventListener('change', renderProvider);
        byId('provider-server-form').addEventListener('submit', (event) => {
            event.preventDefault();
            const provider = state.provider;
            if (provider === 'mysterium' && state.providerLocations.get(provider)?.stale) return;
            const payload = {
                provider, server: byId('provider-server').value, name: byId('provider-name').value.trim(),
                country: byId('provider-country').disabled ? '' : byId('provider-country').value.trim().toUpperCase()
            };
            const operation = provider === 'mysterium' ? () => api('addMystExit', {
                server: payload.server, name: payload.name, ipType: byId('myst-type').value, dns: byId('myst-dns').value.trim()
            }) : provider === 'ivpn' ? () => api('addIvpnExit', {server: payload.server, name: payload.name, country: payload.country})
                : () => api('addProviderExit', payload);
            void mutate(event.submitter, operation, 'VPN server added.', (result) => {
                if (provider === 'mysterium' && result.profile && result.postTest) {
                    const proxy = result.profile.startsWith('proxy-');
                    const key = proxy ? 'proxy:' + result.profile.slice(6) : 'exit:' + result.profile;
                    state.tests.set(key, connectionResult(result.postTest, proxy));
                }
                byId('provider-name').value = '';
                byId('provider-server').value = '';
            }, null, false, provider === 'mysterium' ? 'Testing Mysterium before and after saving…' : undefined).then(renderProvider);
        });
        async function readConfigFile(inputId, configId) {
            const file = byId(inputId).files[0];
            if (!file) {
                const config = byId(configId).value;
                if (!config.trim()) throw new Error('Choose a WireGuard file or paste its complete configuration.');
                return config;
            }
            if (file.size > 16384) throw new Error('Choose a WireGuard configuration under 16 KiB.');
            return file.text();
        }
        function configFileStatus(config) {
            const line = config.match(/^\s*PrivateKey\s*=\s*([^\r\n#]*)/im);
            if (!line) return 'Selected file has no PrivateKey line. Choose a complete WireGuard .conf file.';
            const length = line[1].replace(/[\s\u200b-\u200d\ufeff'\"]/g, '').length;
            return length >= 43 && length <= 44
                ? 'Selected file loaded. PrivateKey length looks complete (' + length + ' characters).'
                : 'Selected file has a ' + length + '-character PrivateKey; expected 43–44 Base64 characters. Download a fresh .conf file.';
        }
        function bindConfigFile(inputId, configId, statusId) {
            const input = byId(inputId);
            const field = byId(configId);
            const status = byId(statusId);
            let revision = 0;
            field.addEventListener('input', () => {
                revision++;
                input.value = '';
                status.textContent = '';
            });
            input.addEventListener('change', async () => {
                const file = input.files[0];
                const provider = state.provider;
                const current = ++revision;
                status.textContent = '';
                if (!file) return;
                field.value = '';
                if (file.size > 16384) {
                    status.textContent = 'Choose a WireGuard configuration under 16 KiB.';
                    input.value = '';
                    return;
                }
                try {
                    const config = await file.text();
                    if (state.provider === provider && current === revision && input.files.length && !field.value) {
                        field.value = config;
                        status.textContent = configFileStatus(config);
                    }
                } catch (error) {
                    status.textContent = errorMessage(error, 'The configuration file could not be read.');
                }
            });
        }
        bindConfigFile('import-file', 'import-config', 'import-file-status');
        bindConfigFile('proton-replace-file', 'proton-replace-config', 'proton-replace-file-status');
        byId('provider-import').addEventListener('submit', (event) => {
            event.preventDefault();
            const payload = {provider: state.provider, name: byId('import-name').value.trim(),
                dns: byId('import-dns').value.trim(),
                ...(state.provider === 'proton' ? protonConfigOptions('import') : {})};
            let added;
            void mutate(event.submitter, async () => {
                payload.config = await readConfigFile('import-file', 'import-config');
                return api('importProfile', payload);
            }, 'WireGuard tunnel saved.', (result) => {
                byId('provider-import').reset();
                byId('import-file-status').textContent = '';
                if (payload.provider === 'proton') {
                    added = result.profile;
                    byId('provider-manual').open = false;
                }
            }).then(() => {
                if (added && state.provider === 'proton' && protonProfiles().some((profile) => profile.id === added)) {
                    byId('proton-profile').value = added;
                    renderProton();
                }
            });
        });
        byId('provider-native').addEventListener('submit', (event) => {
            event.preventDefault();
            const payload = {provider: state.provider, name: byId('native-name').value.trim(),
                dns: byId('native-dns').value.trim(), gateway: byId('native-gateway').value};
            void mutate(event.submitter, () => api('addNativeExit', payload), 'OPNsense VPN tunnel added.',
                () => byId('provider-native').reset());
        });
        byId('openvpn-upload').addEventListener('submit', (event) => {
            event.preventDefault();
            const file = byId('ovpn-upload-file').files[0];
            if (!file || file.size > 131072) {
                byId('ovpn-upload-status').textContent = 'Choose an OpenVPN profile under 128 KiB.';
                return;
            }
            const payload = {mode: 'upload', provider: byId('ovpn-upload-provider').value, name: byId('ovpn-upload-name').value.trim(),
                username: byId('ovpn-upload-username').value, password: byId('ovpn-upload-password').value,
                dns: byId('ovpn-upload-dns').value.trim(), port: byId('ovpn-upload-port').value};
            void mutate(event.submitter, async () => {
                payload.config = await file.text();
                return api('addOpenVpn', payload);
            }, 'OpenVPN client saved.', () => {
                byId('openvpn-upload').reset();
                byId('ovpn-upload-status').textContent = '';
            });
        });
        byId('openvpn-manual-form').addEventListener('submit', (event) => {
            event.preventDefault();
            const fields = ['name', 'host', 'port', 'proto', 'dns', 'username', 'password', 'tls-mode',
                'verify', 'auth', 'cipher', 'data-ciphers', 'mtu', 'reneg', 'keepalive-interval',
                'keepalive-timeout', 'ca', 'cert', 'key', 'tls-key'];
            const payload = {mode: 'manual', provider: byId('ovpn-provider').value};
            for (const field of fields) {
                const key = field.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
                payload[key] = byId('ovpn-' + field).value.trim();
            }
            void mutate(event.submitter, () => api('addOpenVpn', payload), 'OpenVPN client saved.', () => {
                byId('openvpn-manual-form').reset();
                byId('openvpn-manual').open = false;
            });
        });
        byId('refresh-relays').addEventListener('click', () => void loadRelays(true));
        byId('country').addEventListener('change', renderRelays);
        byId('city').addEventListener('change', renderRelays);
        byId('relay').addEventListener('change', () => {
            byId('register-status').textContent = '';
            renderRelayChoice();
        });
        byId('test-relay').addEventListener('click', () => void pingRelay());
        bindSignIn('login-form', 'inspect-account', () => void inspectAccount());
        byId('restore-login').addEventListener('click', () => void inspectAccount(true));
        byId('sign-out').addEventListener('click', (event) => {
            void mutate(event.currentTarget, () => api('logoutMullvad', {}), 'Signed out of Mullvad.', () => {
                state.loginRevision++;
                state.mullvadLoginSaved = false;
                state.restoreAttempted = false;
                byId('save-login').checked = true;
                setMullvadSignedIn(false);
                byId('account-status').textContent = '';
            });
        });
        byId('register-form').addEventListener('submit', (event) => {
            event.preventDefault();
            void addSelectedMullvadServer(event.submitter || byId('register')).then(() => {
                if (state.mullvadSignedIn) {
                    refreshMullvadAccount();
                }
            });
        });
        byId('service-preset').addEventListener('change', (event) => {
            const preset = event.target.value;
            if (Array.isArray(state.presets[preset])) {
                byId('service-name').value = preset;
                byId('service-domains').value = state.presets[preset].join('\n');
                byId('download-domains').disabled = false;
            }
        });
        byId('cancel-service').addEventListener('click', () => editService());
        byId('managed-service-cancel').addEventListener('click', () => editManagedService());
        byId('managed-service-form').addEventListener('submit', (event) => {
            event.preventDefault();
            if (!state.editingManagedService) return;
            const id = state.editingManagedService;
            void mutate(event.submitter, () => api('saveManagedService', {
                id,
                include: byId('managed-service-include').value.trim(),
                exclude: byId('managed-service-exclude').value.trim()
            }), 'Built-in list edits saved.', () => editManagedService(), null, true);
        });
        byId('service-form').addEventListener('submit', (event) => {
            event.preventDefault();
            if (state.busy) {
                notice('Another router operation is still running. Wait for it to finish before saving.', 'warning');
                return;
            }
            const payload = {
                id: state.editingService || '',
                name: byId('service-name').value.trim(),
                profile: byId('service-profile').value,
                domains: byId('service-domains').value.trim()
            };
            const message = payload.profile ? 'Multi-Path list saved with ' + profileName(payload.profile) + '.'
                : 'Multi-Path list saved. Choose a destination when ready.';
            state.pendingService = payload;
            renderServices();
            void mutate(event.submitter, () => api('saveService', payload), message, (result) => {
                const service = result.service;
                if (service?.id) {
                    const index = state.services.findIndex((item) => item.id === service.id);
                    if (index < 0) state.services.push({...service, pendingRefresh: true});
                    else state.services[index] = {...service, pendingRefresh: true};
                }
                state.pendingService = null;
                state.serviceDestinations.delete(payload.id);
                editService();
                renderServices();
            }, null, true).finally(() => {
                state.pendingService = null;
                renderServices();
            });
        });
        byId('service-file').addEventListener('change', async (event) => {
            const input = event.currentTarget;
            const read = ++state.domainRead;
            const file = input.files[0];
            if (!file) {
                return;
            }
            const status = byId('domain-file-status');
            if (file.size > maxDomainBytes) {
                status.textContent = 'Choose a list file up to 8 MiB.';
                input.value = '';
                return;
            }
            try {
                const content = await file.text();
                if (state.domainRead !== read) {
                    return;
                }
                byId('service-domains').value = content;
                byId('save-service').disabled = false;
                if (!byId('service-name').value.trim()) {
                    byId('service-name').value = file.name.replace(/\.(txt|csv)$/i, '').replace(/[<>]/g, '').slice(0, 64);
                }
                byId('download-domains').disabled = !content.trim();
                status.textContent = file.name + ' loaded. Save the list to keep it.';
                input.value = '';
            } catch {
                if (state.domainRead === read) {
                    status.textContent = 'Could not read the file. Paste its entries into the editor.';
                }
            }
        });
        byId('service-domains').addEventListener('input', (event) => {
            byId('download-domains').disabled = !event.target.value.trim();
            byId('save-service').disabled = !event.target.value.trim();
        });
        byId('download-domains').addEventListener('click', () => {
            const name = byId('service-name').value.trim().replace(/[^a-z0-9_.-]+/gi, '-') || 'multi-path';
            const entries = byId('service-domains').value.trim();
            const url = URL.createObjectURL(new Blob([entries + '\n'], {type: 'text/plain'}));
            const link = document.createElement('a');
            link.href = url;
            link.download = name + '.txt';
            link.click();
            window.setTimeout(() => URL.revokeObjectURL(url), 1000);
        });
        for (const button of root.querySelectorAll('[data-bv-section]')) {
            button.addEventListener('click', () => showSection(button.dataset.bvSection));
        }
        for (const button of root.querySelectorAll('[data-bv-choose-routing]')) {
            button.addEventListener('click', () => showSection('network'));
        }
        const modeHelp = {
            torrent: ['Torrent Mode', 'For All traffic routes only. Torrent Mode currently supports IPv4 only; public IPv6 is blocked. IPv6 torrent support is planned for a future update. IPv4 public traffic and DNS use the selected tunnel. Bypass and Multi-Path lists are ignored, Kill Switch stays on, and public internet stops if the tunnel fails. Local network access remains.'],
            kill: ['Kill Switch', 'If the selected VPN or proxy fails, public traffic cannot fall back to the local ISP. Explicit Bypass destinations may still use the ISP unless Torrent Mode is enabled. Local network access remains.']
        };
        for (const button of root.querySelectorAll('[data-bv-mode-help]')) {
            button.addEventListener('click', () => {
                const [title, detail] = modeHelp[button.dataset.bvModeHelp];
                byId('mode-help-title').textContent = title;
                byId('mode-help-detail').textContent = detail;
                byId('mode-help-dialog').showModal();
            });
        }
        byId('close-mode-help').addEventListener('click', () => byId('mode-help-dialog').close());
        byId('tor-host').addEventListener('change', () => {
            byId('tor-host-fields').hidden = !byId('tor-host').checked;
            byId('tor-host-status').textContent = '';
        });
        byId('tor-save').addEventListener('click', async (event) => {
            const enabled = byId('tor-client').checked;
            const exitCountry = byId('tor-exit-country').value;
            const done = await mutate(event.currentTarget, () => api('setTorClient', {enabled, exitCountry}),
                enabled ? 'Tor enabled for Local Wi-Fi and Tailscale.' : 'Tor access disabled for Local Wi-Fi and Tailscale.');
            if (done) {
                await reloadProxyCatalog();
                await refreshTor();
                byId('tor-check-status').textContent = '';
            }
        });
        byId('tor-host-save').addEventListener('click', async (event) => {
            const enabled = byId('tor-host').checked;
            const payload = {enabled, acknowledged: byId('tor-acknowledged').checked,
                nickname: byId('tor-nickname').value.trim(), contact: byId('tor-contact').value.trim(),
                address: byId('tor-address').value.trim(), port: byId('tor-port').value,
                bandwidth: byId('tor-bandwidth').value};
            byId('tor-host-status').textContent = enabled ? 'Applying exit relay settings…' : 'Stopping exit hosting…';
            const done = await mutate(event.currentTarget, () => api('setTorHost', payload),
                enabled ? 'Tor exit hosting configured. Check upstream reachability.' : 'Tor exit hosting disabled.');
            await refreshTor();
            byId('tor-host-status').textContent = done ? (enabled ?
                'Exit relay configured. Forward the relay port on your upstream modem and verify it is reachable from outside.' :
                'Exit hosting is off.') : 'Exit hosting settings were not applied.';
        });
        byId('tor-check').addEventListener('click', async (event) => {
            const control = event.currentTarget;
            const status = byId('tor-check-status');
            control.disabled = true;
            status.textContent = 'Checking Tor exit…';
            try {
                const result = await api('checkTor', undefined, '', 'service', 60000);
                status.textContent = result.connected
                    ? 'Tor connection confirmed. Exit IP: ' + result.exitIp +
                      (result.exitCountry ? ' · Country: ' + result.exitCountry.toUpperCase() : '') +
                      (result.matchesPreference === false ? ' · The exit does not match the preferred country.' : '')
                    : result.message;
            } catch (error) {
                status.textContent = error.message;
            } finally {
                control.disabled = false;
            }
        });
        byId('tor-refresh').addEventListener('click', () => { void refreshTor(); });
        byId('tor-update-check').addEventListener('click', async (event) => {
            const control = event.currentTarget;
            control.disabled = true;
            byId('tor-update-status').textContent = 'Checking the OPNsense Tor packages…';
            try {
                renderTorUpdate(await api('torCheck', {}, '', 'update', 120000));
            } catch (error) {
                byId('tor-update-status').textContent = errorMessage(error, 'Tor update check failed.');
            } finally {
                if (!state.torUpdate?.running) control.disabled = !state.canManage || insecureWebGui;
            }
        });
        byId('tor-update-apply').addEventListener('click', async (event) => {
            const control = event.currentTarget;
            control.disabled = true;
            byId('tor-update-status').textContent = 'Starting the Tor component update…';
            try {
                renderTorUpdate(await api('torApply', {}, '', 'update'));
            } catch (error) {
                byId('tor-update-status').textContent = errorMessage(error, 'Tor update could not start.');
                await refreshTorUpdate();
            }
        });
        byId('group-add').addEventListener('click', () => {
            const additions = [...root.querySelectorAll('[data-group-choice]:checked')].map((input) => input.value);
            state.groupDraft.members = [...new Set([...state.groupDraft.members, ...additions])];
            byId('group-save-status').textContent = '';
            renderGroups();
        });
        byId('group-name').addEventListener('input', (event) => {
            state.groupDraft.name = event.target.value;
            byId('group-save-status').textContent = '';
        });
        byId('group-cancel').addEventListener('click', () => {
            state.groupDraft = {id: '', name: '', members: []}; renderGroups();
        });
        byId('group-form').addEventListener('submit', (event) => {
            event.preventDefault();
            const draft = {...state.groupDraft, name: byId('group-name').value.trim()};
            if (!draft.members.length) {
                byId('group-save-status').textContent = 'Add at least one VPN or proxy server before saving.';
                notice('Add at least one VPN or proxy server to the group.', 'warning'); return;
            }
            if (state.busy) {
                byId('group-save-status').textContent = 'Another router operation is still running. Wait for it to finish, then save again.';
                return;
            }
            const payload = {id: draft.id, name: draft.name, members: JSON.stringify(draft.members)};
            const status = byId('group-save-status');
            status.textContent = 'Saving group…';
            let saved = false;
            void mutate(event.submitter || byId('group-save'), () => api('saveGroup', payload), 'Server group saved.', (result) => {
                const group = {id: result.id, name: draft.name, members: array(result.members)};
                const index = state.groups.findIndex((item) => item.id === group.id);
                if (index < 0) state.groups.push(group);
                else state.groups[index] = group;
                // Keep the saved identity and members in the editor. The next
                // Save updates this group instead of creating a duplicate, and
                // the user can see that the group did not disappear.
                state.groupDraft = {id: group.id, name: group.name, members: [...group.members]};
                saved = true;
                renderRoutingChoices();
            }, null, true).then(() => {
                status.textContent = saved
                    ? 'Group saved and kept selected below. It is available in routing server selections; the VPN and proxy server lists are unchanged.'
                    : 'Group was not saved. Read the error above, then correct it and try again.';
            });
        });

        function manualFields() {
            const protocol = byId('manual-protocol').value;
            const basic = ['socks5', 'http', 'https'].includes(protocol);
            const uuid = ['vless', 'vmess', 'tuic'].includes(protocol);
            byId('manual-user-label').textContent = uuid ? 'UUID' : 'Username';
            byId('manual-user-field').hidden = !basic && !uuid;
            byId('manual-username').required = uuid;
            byId('manual-secret-field').hidden = ['vless', 'vmess'].includes(protocol);
            byId('manual-secret').required = !basic && !byId('manual-secret-field').hidden;
            byId('manual-cipher-field').hidden = protocol !== 'ss';
            byId('manual-cipher').required = protocol === 'ss';
            byId('manual-params-field').hidden = protocol === 'http' || protocol === 'https';
            byId('manual-note').hidden = protocol !== 'vless' && protocol !== 'socks5';
            byId('manual-note').textContent = protocol === 'socks5'
                ? 'For a provider that offers TLS or UDP, use tls=true, sni=hostname, or udp=true. Join multiple options with &.'
                : 'For REALITY, include security=reality, sni, pbk (public key), sid (short ID), and fp (fingerprint) in the link parameters, joined by &.';
        }

        byId('manual-protocol').addEventListener('change', manualFields);
        byId('proxy-manual').addEventListener('submit', (event) => {
            event.preventDefault();
            const payload = {name: byId('manual-name').value.trim(), protocol: byId('manual-protocol').value,
                host: byId('manual-host').value.trim(), port: byId('manual-port').value};
            for (const [field, wrapper] of [['username', 'user'], ['secret', 'secret'], ['cipher', 'cipher'], ['parameters', 'params']]) {
                if (!byId('manual-' + wrapper + '-field').hidden) {
                    payload[field] = byId('manual-' + field).value;
                }
            }
            void mutate(event.submitter, () => api('addProxyNode', payload), 'Proxy server added.', () => {
                event.target.reset();
                manualFields();
                void reloadProxyCatalog();
            });
        });
        manualFields();

        async function refreshUrStatus() {
            try {
                const result = await api('urnetworkStatus');
                const ready = result.authenticated === true;
                byId('ur-status').textContent = ready ? 'API key saved on this router.' :
                    'Save an API key from your URnetwork account to choose a location.';
                byId('ur-login').hidden = ready || insecureWebGui;
                byId('ur-account').hidden = !ready || insecureWebGui;
                byId('ur-connection-preview').hidden = ready;
                byId('ur-sign-out').hidden = !ready || insecureWebGui;
                if (ready) void refreshUrProxies();
            } catch (error) {
                byId('ur-status').textContent = errorMessage(error, 'URnetwork status unavailable.');
            }
        }

        async function refreshUrProxies() {
            try {
                const result = await api('urnetworkProxies', {});
                const rows = result.proxies || [];
                const newAllowed = result.pro === true || (result.hostedCount ?? rows.length) === 0;
                const current = byId('ur-existing').value;
                options(byId('ur-existing'), [
                    {value: 'new', label: 'Create new connection'},
                    ...rows.map((item) => ({value: item.id, label: item.name})),
                ], null, !newAllowed && rows.length && current === 'new' && byId('ur-existing').dataset.requestNew !== '1'
                    ? rows[0].id : current);
                byId('ur-existing').dataset.rows = JSON.stringify(rows);
                byId('ur-existing').dataset.pro = result.pro ? '1' : '0';
                byId('ur-existing').dataset.enforced = result.proFeaturesEnforced ? '1' : '0';
                byId('ur-existing').dataset.hostedCount = String(result.hostedCount ?? rows.length);
                byId('ur-existing-field').hidden = rows.length === 0;
                updateUrChoices();
            } catch (error) {
                byId('ur-status').textContent = errorMessage(error, 'Could not load URnetwork proxies.');
            }
        }

        function updateUrChoices() {
            const selected = byId('ur-existing').value;
            const rows = JSON.parse(byId('ur-existing').dataset.rows || '[]');
            const existing = rows.find((item) => item.id === selected);
            const hostedCount = Number(byId('ur-existing').dataset.hostedCount || rows.length);
            const newAllowed = byId('ur-existing').dataset.pro === '1' || hostedCount === 0;
            const vpnAllowed = existing ? existing.wireguard : newAllowed && byId('ur-existing').dataset.pro === '1';
            byId('ur-create-vpn').disabled = !vpnAllowed;
            byId('ur-create-proxy').disabled = selected === 'new' && !newAllowed;
            byId('ur-mode').disabled = selected !== 'new';
            byId('ur-mode-field').hidden = selected !== 'new';
            byId('ur-name-field').hidden = selected !== 'new';
            byId('ur-location').disabled = selected !== 'new';
            const socks = byId('ur-protocol').querySelector('option[value="socks5"]');
            socks.disabled = existing ? !existing.socks5 : byId('ur-existing').dataset.pro !== '1';
            if (socks.disabled && byId('ur-protocol').value === 'socks5') byId('ur-protocol').value = 'https';
            byId('ur-capability').textContent = existing ?
                (existing.wireguard ? 'This connection can be added to VPN Servers or Proxies. A new WireGuard config can retire the previous config after 30 days.' :
                    'This connection is HTTPS-only. Hosted WireGuard needs a new connection; remove this one in URnetwork or upgrade your plan.') :
                (selected === 'new' ? (newAllowed ? (byId('ur-existing').dataset.pro === '1' ?
                    'A new hosted connection uses one URnetwork account slot.' :
                    'Free plan: add one hosted HTTPS proxy. New WireGuard and SOCKS5 connections require UR Pro; the free app VPN is separate.') :
                    'This free account already has one hosted connection. Remove it manually in URnetwork or upgrade before adding a connection in the selected city.') :
                    'Choose a connection. This account has reached its hosted connection limit.');
            byId('ur-proxy-choice').hidden = true;
        }

        byId('ur-login').addEventListener('submit', (event) => {
            event.preventDefault();
            const key = byId('ur-key').value.trim();
            void mutate(event.submitter, () => api('urnetworkLogin', {key}), 'URnetwork API key saved.', () => {
                byId('ur-key').value = '';
                void refreshUrStatus();
            });
        });
        byId('tailnet-allow-hostname').addEventListener('click', (event) => {
            void mutate(event.currentTarget, () => api('allowDashboardHostname', {}),
                'MagicDNS hostname allowed in the WebGUI.', () => void refreshDashboard());
        });
        byId('ur-sign-out').addEventListener('click', (event) => {
            void mutate(event.currentTarget, () => api('urnetworkLogout', {}), 'Saved URnetwork API key removed.',
                () => void refreshUrStatus());
        });
        byId('ur-search').addEventListener('click', async (event) => {
            const control = event.currentTarget;
            control.disabled = true;
            byId('ur-status').textContent = 'Searching URnetwork locations…';
            try {
                const result = await api('urnetworkLocations', {query: byId('ur-query').value.trim()});
                const query = byId('ur-query').value.trim().toLowerCase();
                const first = (result.locations || []).find((item) => item.type === 'city' &&
                    (item.city || item.name).toLowerCase() === query) || result.locations?.[0];
                options(byId('ur-location'), [{value: 'best', label: 'Best Available'}, ...(result.locations || []).map((item) => ({value: item.id,
                    label: item.name + ' (' + item.type + ', ' + item.providers + ' providers)'}))], null,
                    query && first ? first.id : 'best');
                if (byId('ur-name').dataset.userEdited !== '1') {
                    byId('ur-name').value = query && first ? first.name : 'Best Available';
                }
                byId('ur-existing').value = 'new';
                byId('ur-existing').dataset.requestNew = '1';
                updateUrChoices();
                byId('ur-status').textContent = (result.locations || []).length + ' locations available.';
            } catch (error) {
                byId('ur-status').textContent = errorMessage(error, 'URnetwork location search failed.');
            } finally { control.disabled = false; }
        });
        byId('ur-refresh').addEventListener('click', () => void refreshUrProxies());
        byId('ur-name').addEventListener('input', () => { byId('ur-name').dataset.userEdited = '1'; });
        byId('ur-location').addEventListener('change', () => {
            if (byId('ur-name').dataset.userEdited !== '1') {
                byId('ur-name').value = (byId('ur-location').selectedOptions[0]?.textContent || 'Best Available').split(' (')[0];
            }
        });
        byId('ur-existing').addEventListener('change', () => {
            byId('ur-existing').dataset.requestNew = byId('ur-existing').value === 'new' ? '1' : '0';
            updateUrChoices();
        });
        byId('ur-create-proxy').addEventListener('click', () => { byId('ur-proxy-choice').hidden = false; });
        const updateUrDnsCustom = () => {
            const show = byId('ur-dns-mode').value === 'custom';
            byId('ur-dns-custom-field').hidden = !show;
            byId('ur-dns-custom-help').hidden = !show;
            byId('ur-dns-custom').required = show;
        };
        byId('ur-dns-mode').addEventListener('change', updateUrDnsCustom);
        updateUrDnsCustom();
        byId('ur-import').addEventListener('click', (event) => {
            if (byId('ur-dns-mode').value === 'custom' && !byId('ur-dns-custom').reportValidity()) return;
            const id = byId('ur-existing').value;
            const protocol = byId('ur-protocol').value;
            const name = byId('ur-name').value.trim();
            const dnsMode = byId('ur-dns-mode').value;
            const dnsCustom = dnsMode === 'custom' ? byId('ur-dns-custom').value.trim() : '';
            const payload = id === 'new' ? {location: byId('ur-location').value, mode: byId('ur-mode').value,
                name, protocol, dnsMode, dnsCustom} :
                {id, protocol, dnsMode, dnsCustom};
            void mutate(event.currentTarget, () => api(id === 'new' ? 'urnetworkCreate' : 'urnetworkImport', payload),
                'URnetwork proxy added.', () => { void refreshUrProxies(); void reloadProxyCatalog(); });
        });
        byId('ur-create-vpn').addEventListener('click', (event) => {
            const id = byId('ur-existing').value;
            const name = byId('ur-name').value.trim();
            const payload = id === 'new' ? {location: byId('ur-location').value, mode: byId('ur-mode').value,
                name} : {existing: id};
            void mutate(event.currentTarget, () => api('urnetworkTunnel', payload),
                'URnetwork VPN tunnel added.', () => { void refreshUrProxies(); void refreshDashboard(); });
        });

        byId('core-manager').addEventListener('toggle', () => {
            if (byId('core-manager').open && state.canManageCores) {
                void refreshCores();
            }
        });
        byId('core-reload').addEventListener('click', () => { void refreshCores(); });
        byId('core-check').addEventListener('click', (event) => {
            byId('core-update-status').textContent = 'Checking for core updates…';
            void mutate(event.currentTarget, async () => {
                try {
                    return await coreApi('check', {});
                } catch (error) {
                    byId('core-update-status').textContent = errorMessage(error, 'Core update check failed.');
                    throw error;
                }
            }, 'Approved core catalog refreshed.', renderCores);
        });
        byId('core-upload').addEventListener('submit', (event) => {
            event.preventDefault();
            const select = byId('core-upload-id');
            const file = byId('core-archive').files[0];
            if (!file || !select.dataset.digest) {
                return;
            }
            if (file.size > 100 * 1024 * 1024) {
                notice('Choose an approved archive smaller than 100 MiB.', 'danger');
                return;
            }
            if (!window.confirm('Verify and install this archive? Its proxy tunnels will briefly restart.')) {
                return;
            }
            const data = new FormData();
            data.append('core', select.value);
            data.append('digest', select.dataset.digest);
            data.append('upload', '1');
            data.append('archive', file);
            void mutate(event.submitter, () => coreApi('install', data), 'Core archive installed.', (result) => {
                event.target.reset();
                renderCores(result);
            });
        });
        for (const kind of ['vpn', 'proxy']) {
            byId(kind + '-select-all').addEventListener('change', (event) => {
                toggleAllServers(kind, event.currentTarget.checked);
            });
            byId(kind + '-remove-selected').addEventListener('click', (event) => {
                void removeSelectedServers(kind, event.currentTarget);
            });
        }
        byId('proxy-prev').addEventListener('click', () => {
            state.proxyPage--;
            renderProxyCatalog();
        });
        byId('proxy-next').addEventListener('click', () => {
            state.proxyPage++;
            renderProxyCatalog();
        });
        async function bulkPing(kind, sort) {
            const status = byId(kind === 'vpns' ? 'vpn-ping-status' : 'proxy-ping-status');
            if (state.bulkPing.kind) {
                if (state.bulkPing.kind === kind && state.bulkPing.sort === sort) {
                    state.bulkPing.stop = true;
                    status.textContent = 'Finishing active tests…';
                }
                return;
            }
            if (state.proxyTestRunning) {
                status.textContent = 'Wait for the current server test to finish.';
                return;
            }
            const items = kind === 'vpns' ? vpnServers() : proxyServers();
            if (!items.length) {
                return;
            }
            state.bulkPing = {kind, sort, stop: false};
            if (kind === 'vpns') {
                state.vpnFixedOrder = items.map((item) => item.id);
            } else {
                state.proxyFixedOrder = items.map((item) => item.id);
            }
            kind === 'vpns' ? renderProfiles() : renderProxyCatalog();
            let checked = 0;
            let passed = 0;
            let failed = 0;
            let unverified = 0;
            try {
                const isFastVpnRoute = (item) => {
                    const exit = kind === 'vpns' ? item : state.profiles.find((profile) => profile.node === item.id);
                    return kind === 'vpns' && !item.node && Boolean(exit) &&
                        (exit.kind === 'native' || /^wg[0-9]+$/.test(exit.interface || ''));
                };
                const entries = items.map((item, index) => ({item, index}));
                const runPool = async (pool, parallel, action) => {
                    let nextIndex = 0;
                    const runWorker = async () => {
                        while (!state.bulkPing.stop) {
                            const entry = pool[nextIndex++];
                            if (!entry) return;
                            const {item} = entry;
                            status.textContent = 'Testing ' + (checked + 1) + ' of ' + items.length + ' servers…';
                            const id = action === 'testProxyNode' ? item.node || item.id : item.id;
                            const key = action === 'testProxyNode' ? 'proxy:' + (item.node || item.id) : 'exit:' + item.id;
                            try {
                                await testConnection(action, id, key, action === 'testProxyNode', true);
                            } catch (error) {
                                // A failed row must never reject the worker and skip later rows.
                                state.tests.set(key, {kind: 'unverified',
                                    text: errorMessage(error, 'The connection test could not be completed.')});
                                refreshConnectionTests(key, action === 'testProxyNode');
                            } finally {
                                checked++;
                                const outcome = state.tests.get(key)?.kind;
                                if (outcome === 'pass') passed++;
                                else if (outcome === 'fail') failed++;
                                else unverified++;
                                status.textContent = 'Testing ' + checked + ' of ' + items.length + ' servers…';
                            }
                        }
                    };
                    await Promise.all(Array.from({length: Math.min(parallel, pool.length)}, runWorker));
                };
                if (kind === 'proxies') {
                    await runPool(entries, bulkProxyPingConcurrency, 'testProxyNode');
                } else {
                    await runPool(entries.filter(({item}) => isFastVpnRoute(item)), bulkVpnPingConcurrency, 'pingExit');
                    await runPool(entries.filter(({item}) => Boolean(item.node)),
                        bulkManagedVpnProxyConcurrency, 'testProxyNode');
                    await runPool(entries.filter(({item}) => !isFastVpnRoute(item) && !item.node), 1, 'testExit');
                }
            } finally {
                const stopped = state.bulkPing.stop;
                state.bulkPing = {kind: '', sort: false, stop: false};
                if (sort && !stopped) {
                    if (kind === 'vpns') {
                        state.vpnFixedOrder = null;
                        state.vpnSortByPing = true;
                    } else {
                        state.proxyFixedOrder = null;
                        state.proxySortByPing = true;
                    }
                }
                status.textContent = (stopped ? 'Stopped after ' : sort ? 'Sorted ' : 'Tested ') +
                    checked + ' of ' + items.length + ' servers.' +
                    (checked ? ' ' + passed + ' passed · ' + failed + ' failed' +
                        (unverified ? ' · ' + unverified + ' unverified' : '') + '.' : '') +
                    (stopped ? '' : sort ? ' Lowest latency first; failed tests last.' : ' Order unchanged.');
                if (sort && !stopped) {
                    if (kind === 'vpns') {
                        renderProfiles();
                    } else {
                        state.proxyPage = 0;
                        renderProxyCatalog();
                    }
                } else {
                    renderBulkPingControls(kind, items.length);
                    for (const control of root.querySelectorAll('[data-test-key]')) {
                        updateConnectionTest(control);
                    }
                }
            }
        }
        byId('vpn-ping-all').addEventListener('click', () => void bulkPing('vpns', false));
        byId('vpn-ping-sort').addEventListener('click', () => void bulkPing('vpns', true));
        byId('proxy-ping-all').addEventListener('click', () => void bulkPing('proxies', false));
        byId('proxy-ping-sort').addEventListener('click', () => void bulkPing('proxies', true));
        byId('proxy-import').addEventListener('submit', (event) => {
            event.preventDefault();
            const body = byId('proxy-body').value.trim();
            const name = byId('proxy-import-name').value.trim();
            void mutate(event.submitter, () => api('importProxies', {body, name}), 'Proxy servers imported.', (result) => {
                event.target.reset();
                notice(result.imported + ' servers imported' + (result.skipped ? ' · ' + result.skipped + ' skipped' : ''), 'success');
                void reloadProxyCatalog();
            });
        });
        byId('subscription-form').addEventListener('submit', (event) => {
            event.preventDefault();
            const payload = {
                name: byId('subscription-name').value.trim(), url: byId('subscription-url').value.trim(),
                auto: byId('subscription-auto').checked
            };
            void mutate(event.submitter, () => api('addSubscription', payload), 'Proxy subscription added.', () => {
                event.target.reset();
                void reloadProxyCatalog();
            });
        });
        byId('subscription-tunnel-form').addEventListener('submit', (event) => {
            event.preventDefault();
            const enabled = byId('subscription-tunnel-enabled').checked;
            const id = byId('subscription-tunnel').value;
            if (enabled && !id) {
                notice('Choose a saved VPN or proxy tunnel.', 'danger');
                return;
            }
            void mutate(event.submitter, () => api('setSubscriptionTunnel', {enabled, id}),
                'Subscription tunnel saved.', () => void reloadProxyCatalog());
        });
        byId('toggle-routing').addEventListener('click', (event) => {
            if (state.settings?.enabled && window.confirm('Disable Local routing and its Kill Switch?')) {
                event.preventDefault();
                void mutate(event.currentTarget, () => api('disable', {}), 'Local VPN routing disabled.', () => {
                    state.settingsDirty = false;
                });
            } else if (state.settings?.enabled) {
                event.preventDefault();
            }
        });
        byId('routing-scope').addEventListener('change', (event) => selectRoutingScope(event.target.value));
        byId('tailnet-coverage-form').addEventListener('input', () => {
            state.tailnetRoutingDirty = true;
            byId('assignment').hidden = true;
            updateCoverage(true);
            renderDeviceRules();
        });
        byId('tailnet-coverage-form').addEventListener('submit', (event) => {
            event.preventDefault();
            const enabled = event.submitter === byId('toggle-tailnet-routing') ||
                coverageSettings(true)?.enabled === true;
            const payload = {
                enabled,
                coverage: byId('tailnet-coverage').value,
                networkMode: byId('tailnet-network-mode').value,
                networkProfile: byId('tailnet-network-profile').required ? byId('tailnet-network-profile').value : '',
                networkBackupProfile: byId('tailnet-network-backup-field').hidden ? '' : byId('tailnet-network-backup-profile').value,
                networkKillSwitch: byId('tailnet-network-kill').checked
            };
            const saved = coverageSettings(true);
            const changed = !saved?.enabled || ['coverage', 'networkMode', 'networkProfile', 'networkKillSwitch']
                .some((field) => payload[field] !== saved[field]);
            if (changed && enabled && payload.coverage === 'network' && payload.networkMode !== 'disabled'
                && !window.confirm('Apply this route to all clients using the OPNsense Tailscale exit node? Internet connections may reconnect.')) {
                return;
            }
            void mutate(event.submitter, () => api('tailnetRouting', payload),
                enabled ? 'Tailscale VPN routing saved and enabled.' : 'Tailscale settings saved; VPN remains disabled.', () => {
                state.tailnetRoutingDirty = false;
            });
        });
        byId('settings-form').addEventListener('input', (event) => {
            state.settingsDirty = true;
            if (event.target !== byId('local')) {
                updateCoverage();
            }
            if ([byId('coverage'), byId('network-mode'), byId('network-kill')].includes(event.target)) {
                closeNetworkDevice();
                if (event.target === byId('coverage')) {
                    byId('assignment').hidden = true;
                    state.editing = null;
                }
                renderDeviceRules();
            }
        });
        byId('default-connection-form').addEventListener('input', () => {
            state.defaultConnectionDirty = true;
            renderDefaultConnection();
        });
        byId('default-connection-form').addEventListener('submit', (event) => {
            event.preventDefault();
            const mode = byId('default-mode').value;
            const payload = {
                mode,
                profile: usesBaseServer(mode) ? byId('default-profile').value : '',
                backup: usesBaseServer(mode) ? byId('default-backup').value : '',
                killSwitch: usesBaseServer(mode) && byId('default-kill').checked
            };
            void mutate(event.submitter, () => api('defaultConnection', payload),
                'Default connection saved.', () => { state.defaultConnectionDirty = false; });
        });
        byId('settings-form').addEventListener('submit', (event) => {
            event.preventDefault();
            const enabled = event.submitter === byId('toggle-routing') || state.settings?.enabled === true;
            const interfaces = checkedInterfaces('managed');
            const rules = [...byId('interface-rules').children].filter((label) => interfaces.includes(label.dataset.interface));
            const selected = (type) => rules.filter((label) => label.querySelector('select').value === type)
                .map((label) => label.dataset.interface);
            const networkMode = byId('network-mode').value;
            const payload = {
                enabled,
                networkKillSwitch: byId('network-kill').checked,
                coverage: byId('coverage').value,
                networkMode,
                networkProfile: byId('network-profile').required ? byId('network-profile').value : '',
                networkBackupProfile: byId('network-backup-field').hidden ? '' : byId('network-backup-profile').value,
                interfaces,
                strictInterfaces: selected('strict'),
                smartInterfaces: selected('smart'),
                smartAssignedOnly: byId('smart-assigned').checked,
                localNetworks: list(byId('local').value)
            };
            const knownStrict = list(state.settings?.strictInterfaces);
            if (payload.enabled && payload.coverage === 'device' && payload.strictInterfaces.length
                && (!state.settings?.enabled || payload.strictInterfaces.some((item) => !knownStrict.includes(item)))
                && !window.confirm('Enable strict VPN routing? Unassigned devices on these interfaces can lose internet access.')) {
                return;
            }
            const current = state.settings;
            const wideChange = payload.enabled && payload.coverage === 'network' && payload.networkMode !== 'disabled'
                && (!current?.enabled || current.coverage !== 'network' || current.networkMode !== payload.networkMode
                    || current.networkProfile !== payload.networkProfile
                    || current.networkBackupProfile !== payload.networkBackupProfile
                    || current.networkKillSwitch !== payload.networkKillSwitch
                    || list(current.interfaces).filter((id) => !list(current.tailscaleInterfaces).includes(id)).join(',') !== payload.interfaces.join(','));
            const networkLabel = networkMode === 'full_multi' ? 'Whole-Network + Multi-Path' : modes[networkMode];
            if (wideChange && !window.confirm('Apply ' + networkLabel + ' to all devices on the selected networks? Existing internet connections may reconnect.')) {
                return;
            }
            void mutate(event.submitter, () => api('settings', payload),
                enabled ? 'Local VPN routing saved and enabled.' : 'Local settings saved; VPN remains disabled.', () => {
                state.settingsDirty = false;
            });
        });
        window.addEventListener('pagehide', () => {
            state.bulkPing.stop = true;
            byId('account').value = '';
            byId('proxy-body').value = '';
            byId('subscription-url').value = '';
            byId('manual-secret').value = '';
            byId('manual-parameters').value = '';
        });

        async function runUpdate(action, payload = {}) {
            if (state.updateAction || !state.canWriteUpdates || !state.update?.supported || state.update.running) {
                return;
            }
            state.updateAction = action;
            renderUpdate(state.update);
            try {
                const result = await api(action, payload, '', 'update');
                renderUpdate({...result, pollUntil: Date.now() + 600000});
            } catch (error) {
                notice(errorMessage(error, 'The package update operation failed.'), 'danger');
            } finally {
                state.updateAction = '';
                renderUpdate(state.update);
            }
        }

        byId('update-check').addEventListener('click', () => void runUpdate('check'));
        byId('update-apply').addEventListener('click', () => {
            const version = state.update?.available;
            if (version && state.update.enabled) {
                void runUpdate('apply', {version});
            }
        });
        byId('backup-download').addEventListener('click', async (event) => {
            const control = event.currentTarget;
            control.disabled = true;
            try {
                const data = await api('export', {}, '', 'backup');
                const url = URL.createObjectURL(new Blob([JSON.stringify(data.backup, null, 2) + '\n'],
                    {type: 'application/json'}));
                const link = document.createElement('a');
                link.href = url;
                link.download = 'blank-vpn-routing-settings.json';
                link.click();
                window.setTimeout(() => URL.revokeObjectURL(url), 1000);
            } catch (error) {
                notice(errorMessage(error, 'The settings backup could not be downloaded.'), 'danger');
            } finally {
                control.disabled = false;
            }
        });
        byId('backup-file').addEventListener('change', () => {
            state.backup = null;
            restoreAvailability();
        });
        byId('backup-stop-tailnet').addEventListener('click', (event) => {
            if (!coverageSettings(true)?.enabled ||
                !window.confirm('Turn off Tailscale VPN routing for backup restore? Peer internet paths may reconnect.')) {
                return;
            }
            void mutate(event.currentTarget, () => api('tailnetRouting', {enabled: false}),
                'Tailscale routing turned off. Preview the backup before restoring.', () => {
                    state.tailnetRoutingDirty = false;
                });
        });
        byId('backup-check').addEventListener('click', async (event) => {
            const control = event.currentTarget;
            const file = byId('backup-file').files[0];
            if (!file || file.size > 67108864) {
                notice('Choose a settings backup file up to 64 MiB.', 'danger');
                return;
            }
            state.backup = null;
            control.disabled = true;
            byId('backup-restore').disabled = true;
            try {
                const backup = await file.text();
                const result = await api('preview', {backup}, '', 'backup');
                if (byId('backup-file').files[0] !== file) {
                    return;
                }
                state.backup = {backup, confirmation: result.confirmation};
                const preview = result.preview;
                byId('backup-preview').textContent = 'Restore ' + preview.assignments + ' device rules and '
                    + preview.services + ' domain lists, replacing ' + preview.existingAssignments + ' rules and '
                    + preview.existingServices + ' lists. VPN routing remains disabled.';
            } catch (error) {
                notice(errorMessage(error, 'The settings backup could not be previewed.'), 'danger');
            } finally {
                restoreAvailability();
            }
        });
        byId('backup-restore').addEventListener('click', (event) => {
            if (!state.backup || !window.confirm('Replace the router’s saved Blank VPN & Proxy routing settings with this backup?')) {
                return;
            }
            void mutate(event.currentTarget, () => api('restore', state.backup, '', 'backup'),
                'Settings restored. VPN routing remains disabled.', () => {
                    state.backup = null;
                    state.settingsDirty = false;
                    byId('backup-file').value = '';
                }).then(restoreAvailability);
        });
        byId('private-download').addEventListener('click', async (event) => {
            const password = byId('private-password').value;
            if (password.length < 16) {
                notice('Enter a backup password of at least 16 characters.', 'danger');
                return;
            }
            const control = event.currentTarget;
            control.disabled = true;
            try {
                const data = await api('privateExport', {password}, '', 'backup');
                const url = URL.createObjectURL(new Blob([JSON.stringify(data.backup, null, 2) + '\n'],
                    {type: 'application/json'}));
                const link = document.createElement('a');
                link.href = url;
                link.download = 'blank-vpn-private-data.json';
                link.click();
                window.setTimeout(() => URL.revokeObjectURL(url), 1000);
                notice('Encrypted private data downloaded. Keep its password and the OPNsense configuration backup safe.', 'success');
            } catch (error) {
                notice(errorMessage(error, 'The private data backup could not be downloaded.'), 'danger');
            } finally {
                control.disabled = false;
            }
        });
        byId('private-file').addEventListener('change', () => {
            state.privateBackup = null;
            restoreAvailability();
        });
        byId('private-check').addEventListener('click', async (event) => {
            const file = byId('private-file').files[0];
            const password = byId('private-password').value;
            if (!file || file.size > 33554432 || password.length < 16) {
                notice('Choose an encrypted private data file up to 32 MiB and enter its password.', 'danger');
                return;
            }
            const control = event.currentTarget;
            control.disabled = true;
            state.privateBackup = null;
            try {
                const backup = await file.text();
                const result = await api('privatePreview', {backup, password}, '', 'backup');
                if (byId('private-file').files[0] !== file) return;
                state.privateBackup = backup;
                const preview = result.preview;
                byId('private-preview').textContent = 'Ready to restore ' + preview.savedLogins +
                    ' saved sign-ins and ' + preview.proxyServers + ' proxy servers from ' +
                    preview.files + ' private data files. Existing matching files will be replaced.';
            } catch (error) {
                notice(errorMessage(error, 'The private data backup could not be previewed.'), 'danger');
            } finally {
                restoreAvailability();
            }
        });
        byId('private-restore').addEventListener('click', (event) => {
            if (!state.privateBackup || !window.confirm('Restore saved sign-ins and proxy servers from this encrypted file?')) {
                return;
            }
            const password = byId('private-password').value;
            void mutate(event.currentTarget, () => api('privateRestore', {backup: state.privateBackup, password}, '', 'backup'),
                'Private data restored. Review servers and sign-ins before enabling routing.', () => {
                    state.privateBackup = null;
                    byId('private-file').value = '';
                    byId('private-password').value = '';
                }).then(restoreAvailability);
        });

        const appearance = byId('appearance');
        const themeShortcut = byId('theme-shortcut');
        try {
            const saved = localStorage.getItem('blankvpn-theme-v2');
            if (['system', 'day', 'night', 'lookout'].includes(saved)) {
                appearance.value = saved;
            }
        } catch {
            appearance.value = 'system';
        }
        const applyAppearance = () => {
            root.dataset.appearance = appearance.value;
            themeShortcut.hidden = appearance.value !== 'lookout';
        };
        applyAppearance();
        appearance.addEventListener('change', () => {
            applyAppearance();
            try {
                localStorage.setItem('blankvpn-theme-v2', appearance.value);
            } catch {
                // The current theme still applies when browser storage is unavailable.
            }
        });
        themeShortcut.addEventListener('click', async () => {
            const section = state.section;
            themeShortcut.disabled = true;
            try {
                await refreshDashboard();
                await Promise.all([refreshRouterAddress(true), refreshRouterDns(true)]);
                if (section === 'tor') await refreshTor();
                if (['network', 'tailscale'].includes(section)) await refreshDeviceAvailability();
                if (['proxies', 'groups'].includes(section)) await refreshProxyCatalog();
            } finally {
                themeShortcut.disabled = false;
            }
        });
        byId('dashboard-retry').addEventListener('click', () => void refreshDashboard());
        showSection(state.section);
        void refreshDashboard().then(() => refreshUrStatus());
        window.setInterval(() => {
            if (document.hidden || state.busy) {
                return;
            }
            if (['network', 'tailscale'].includes(state.section) && root.contains(document.activeElement)) {
                void refreshDeviceAvailability();
            } else if (byId('assignment').hidden && !root.contains(document.activeElement)) {
                void refreshDashboard();
            }
        }, 30000);
    }

    window.jQuery(start);
})();

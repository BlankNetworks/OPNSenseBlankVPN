Warning: truncated output (original token count: 59897)
Total output lines: 4319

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
        const insecureWebGui = window.location.protocol === 'http:';
        const bypassDestination = 'bypass';
        let serviceOrder = new Intl.Collator(undefined, {sensitivity: 'base', numeric: true});
        const maxDomainBytes = 131072;
        const bulkVpnPingConcurrency = 4;
        const bulkProxyPingConcurrency = 2;
        const testDisplays = new WeakMap();
        let mystPollTimer = null;
        let mystPollRequest = null;
        let savedProvider = 'mullvad';
        try {
            savedProvider = localStorage.getItem('blankvpn-last-vpn-provider') || 'mullvad';
        } catch {
            // Browser storage can be unavailable; the router remains the source of saved settings.
        }
        const state = {
            profiles: [],
            groups: [],
            groupDraft: {id: '', name: '', members: []},
            selectedVpns: new Set(),
            selectedProxies: new Set(),
            assignments: [],
            deviceServerDrafts: new Map(),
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
            services: [],
            chinaRules: {available: false},
            serviceTests: new Map(),
            proxyNodes: [],
            proxyFeeds: [],
            proxyCores: {},
            proxyCoreMode: 'blank-release',
            proxyCorePackages: {},
            canManageCores: false,
            coreStatusAttempted: false,
            coreStatusRequest: null,
            canManageUpdates: false,
            canWriteUpdates: false,
            canManageBackups: false,
            update: null,
            updateTimer: null,
            updateAction: '',
            backup: null,
            section: 'vpns',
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
            settingsDirty: false,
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

        async function api(action, payload, path = '', controller = 'service') {
            const method = payload === undefined ? 'GET' : 'POST';
            if (method === 'POST' && controller !== 'update' && !state.dashboardReady) {
                throw new Error('Reload the saved settings before making changes.');
            }
            if (insecureWebGui && ['addProxyNode', 'addSubscription', 'importProxies', 'providerLogin', 'ivpnLogin', 'importProfile', 'replaceProtonProfile'].includes(action)) {
                throw new Error('Open the OPNsense WebGUI over HTTPS before submitting credentials or configuration files.');
            }
            const request = {
                url: '/api/blankvpn/' + controller + '/' + action + path,
                method,
                dataType: 'json',
                cache: false,
                timeout: controller === 'core' ? 240000 : controller === 'update' || action === 'addMystExit' ? 90000 : 45000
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
                    throw new Error(message);
                }
                if ([401, 403].includes(xhr?.status)) {
                    throw new Error('OPNsense denied this request. Check your session and privileges.');
                }
                if (method === 'POST' && !xhr?.status) {
                    const error = new Error('The router did not return a result. Refresh the dashboard to check what changed before retrying.');
                    error.ambiguous = true;
                    throw error;
                }
                throw new Error('The router did not return a readable result.');
            }
            const catalogWithCache = (['relays', 'refreshRelays'].includes(action) && Array.isArray(response?.relays))
                || (action === 'mystLocations' && Array.isArray(response?.locations) && response.locations.length > 0);
            if (response?.ok === false || (response?.error && !catalogWithCache)) {
                throw new Error(response.error || 'The operation failed.');
            }
            if (!response || (method === 'POST' && response.ok !== true && !catalogWithCache)) {
                throw new Error('The router returned an unrecognized response.');
            }
            return response;
        }

        function notice(text, type = 'info') {
            const status = byId('message');
            status.dataset.kind = type;
            byId('message-title').hidden = type !== 'danger';
            byId('message-detail').textContent = text;
            byId('message-dismiss').hidden = type !== 'danger' || !text;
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
                });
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
            select.replaceChildren(new Option(placeholder, ''));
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
            select.value = choices.some((choice) => choice.value === previous) ? previous : '';
        }

        function providerName(profile) {
            if (profile.kind === 'group') return 'Server Groups';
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
            return {value: profile.id, label: profile.kind === 'group' ? profile.name : profile.name || profile.relay || profile.id,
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
            byId('provider-login').hidden = signedIn || insecureWebGui || !supportedLogin || browserLogin || ivpn || proton;
            byId('ivpn-login').hidden = !ivpn || signedIn || insecureWebGui;
            const totp = ivpn && state.ivpnAuth.challenge === 'totp';
            byId('ivpn-confirmation-field').hidden = !totp;
            byId('ivpn-confirmation').required = totp;
            byId('ivpn-account').required = !totp || !state.ivpnConfirmationAccount;
            byId('myst-login').hidden = signedIn || insecureWebGui || !browserLogin;
            byId('myst-walkthrough').hidden = !browserLogin;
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
            byId('provider-status').textContent = supportedLogin
                ? insecureWebGui ? translated('Open the OPNsense WebGUI over HTTPS to sign in.')
                    : signedIn ? (ivpn && state.ivpnAuth.message ? state.ivpnAuth.message : translated('Login saved on this router.'))
                    : browserLogin && pending ? translated('Open Approve router access in the browser where you signed in to Mysterium, then select Allow. Blank VPN checks automatically.')
                    : browserLogin && state.mystAuth.status === 'expired' ? translated('The router approval link expired. Start router approval again after signing in to Mysterium.')
                    : browserLogin ? translated('Follow the Mysterium sign-in steps below, then start router approval.')
                    : ivpn && state.ivpnAuth.message ? state.ivpnAuth.message
                    : translated('Sign in to load the provider’s WireGuard servers.')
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
            const saved = new Set(state.profiles.filter((item) => item.provider === provider).map((item) => item.providerLocation));
            const current = state.providerLocations.get(provider);
            const country = browserLogin ? byId('myst-type').value
                : byId('provider-country').disabled ? '' : byId('provider-country').value.trim().toUpperCase();
            const choices = current?.country === country ? current.servers.map((server) => ({
                value: server.id, label: server.name + (saved.has(server.id) ? ' (saved)' : '')
            })) : [];
            options(byId('provider-server'), choices, choices.length ? 'Choose a server' : 'Load servers');
            byId('provider-save').disabled = !byId('provider-server').value || saved.has(byId('provider-server').value);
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
            if (reload.disabled) {
                return;
            }
            const status = byId('provider-server-status');
            reload.disabled = true;
            status.textContent = 'Loading servers…';
            try {
                const result = myst ? await api('mystLocations', {ipType: country, refresh})
                    : provider === 'ivpn' ? await api('ivpnServers', {country})
                    : await api('providerServers', {provider, country});
                const servers = array(myst ? result.locations : result.servers);
                state.providerLocations.set(provider, {country, servers});
                if (provider === state.provider) {
                    status.textContent = servers.length + (myst ? ' locations available.' : ' servers available.')
                        + (result.stale ? ' Showing the last available list.' : '');
                    renderProvider();
                }
            } catch (error) {
                if (provider === state.provider) {
                    status.textContent = '';
                    notice(errorMessage(error, 'The server list could not be loaded.'), 'danger');
                }
            } finally {
                reload.disabled = false;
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
            const enabled = state.settings?.enabled === true;
            byId('backup-check').disabled = !selected || enabled || state.busy;
            byId('backup-restore').disabled = !state.backup || enabled || state.busy;
            if (enabled) {
                byId('backup-preview').textContent = 'Disable VPN routing in Network Settings before restoring a backup.';
            } else if (!state.backup) {
                byId('backup-preview').textContent = '';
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
            restoreAvailability();
        }

        function renderPanels() {
            for (const panel of root.querySelectorAll('[data-bv-panel]')) {
                const system = panel.dataset.bvPanel === 'system';
                panel.hidden = panel.dataset.bvPanel !== state.section || (!system && !state.settings);
                panel.inert = !system && !state.dashboardReady;
            }
        }

        function showSection(section) {
            if (state.bulkPing.kind && section !== state.bulkPing.kind) {
                state.bulkPing.stop = true;
            }
            state.section = section;
            for (const button of root.querySelectorAll('[data-bv-section]')) {
                const active = button.dataset.bvSection === section;
                button.setAttribute('aria-pressed', String(active));
            }
            renderPanels();
            if (!state.dashboardReady && section !== 'system') return;
            if (section === 'proxies' && state.canManage && !state.proxyCatalogLoaded) {
                void refreshProxyCatalog();
            }
            if (section === 'groups' && state.canManage && !state.proxyCatalogLoaded) {
                void refreshProxyCatalog();
            }
            if (section === 'proxies' && state.canManageCores && !state.coreStatusAttempted) {
                void refreshCores();
            }
            if (section === 'vpns') {
                restoreSavedLogin();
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
            if (section === 'network') {
                renderDeviceRules();
            } else {
                byId('assignment').hidden = true;
                state.editing = null;
                closeNetworkDevice();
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
            const status = route.outage ? (mode === 'full_multi' ? 'Base server unavailable · Default traffic blocked'
                : 'Kill Switch blocking internet') : route.wanFallback ? 'Direct internet fallback'
                : server?.name || route.gateway || (route.blocked ? 'Internet blocked'
                    : usesBaseServer(mode) ? 'Base route unavailable' : mode === 'multi' ? 'Multi-Path' : 'Regular internet');
            const count = route.blockedServices || 0;
            return status + (count > 0 ? ' · ' + count + ' Multi-Path ' + (count === 1 ? 'list blocked' : 'lists blocked') : '');
        }

        function deviceServerPayload(assignment, discovered, kind, server) {
            const noRoute = server === noRouteServer;
            const mode = noRoute ? 'disabled' : assignment && usesBaseServer(assignment.mode) ? assignment.mode : 'full';
            const killSwitch = !noRoute && (mode === 'full_multi' || (assignment
                ? (assignment.killSwitch ?? (assignment.failure === 'block')) === true : true));
            const backup = !noRoute && assignment?.backup && assignment.backup !== server ? assignment.backup : '';
            const failure = noRoute ? 'wan' : mode === 'full_multi' || killSwitch ? 'block'
                : assignment?.failure === 'backup' && backup ? 'backup' : 'wan';
            const reserveIp = kind === 'lan' && discovered?.reserveIp && discovered.canUseInterface &&
                (!assignment || assignment.bindMac === true);
            return {
                ...(assignment ? {id: assignment.id} : {}),
                reserveIp: Boolean(reserveIp),
                ip: assignment?.ip || discovered?.ip || '',
                interface: assignment?.interface || discovered?.interface || '',
                mac: assignment?.mac || discovered?.mac || '',
                ipv6: assignment?.ipv6 || discovered?.ipv6 || '',
                kind, mode, label: assignment?.label || discovered?.label || '',
                profile: noRoute ? '' : server, backup: failure === 'backup' ? backup : '',
                killSwitch, failure,
                onDemand: assignment?.onDemand !== false,
                ...(kind === 'lan' ? {bindMac: assignment ? assignment.bindMac === true
                    : discovered?.macBindingSupported === true} : {}),
                switchNow: true
            };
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
                : 'Choose a server and press Save to apply an individual device rule. Edit opens advanced routing options.';
            const managed = list(state.settings?.interfaces);
            const transit = list(state.settings?.tailscaleInterfaces);
            const unboundInterfaces = list(state.settings?.killSwitchUnboundInterfaces);
            const nativeTailnet = state.settings?.tailscaleSetup?.ready === true;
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
                    const key = assignment.interface + '/' + assignment.mac;
                    if (!lanAssignments.has(key)) {
                        lanAssignments.set(key, assignment);
                    }
                }
            }
            const seen = new Set();
            const rows = [];
            for (const device of [...state.devices, ...state.tailnetDevices]) {
                const tailnet = device.kind === 'tailnet';
                const assignment = tailnet
                    ? tailnetByIPv4.get(device.ipv4) || list(device.ipv6).map((ip) => tailnetByIPv6.get(ip)).find(Boolean)
                    : lanAssignments.get(device.interface + '/' + device.mac);
                if (assignment) {
                    seen.add(assignment.id);
                }
                rows.push({device, assignment});
            }
            for (const assignment of state.assignments) {
                if (!seen.has(assignment.id)) {
                    rows.push({device: null, assignment});
                }
            }
            body.replaceChildren();
            tailnetBody.replaceChildren();
            for (const {device, assignment} of rows) {
                const tailnet = (device?.kind || assignment?.kind) === 'tailnet';
                const row = (tailnet ? tailnetBody : body).insertRow();
                row.dataset.deviceKey = device ? deviceKey(device) : assignment
                    ? deviceKey(assignment.kind === 'tailnet'
                        ? {kind: 'tailnet', ipv4: assignment.ip, ipv6: assignment.ipv6}
                        : {interface: assignment.interface, mac: assignment.mac}) : '';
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
                const offline = !tailnet
                    ? device ? device.online === false : Boolean(assignment && !state.discoveryTruncated)
                    : device ? device.online === false : Boolean(assignment && state.tailnetStatusAvailable);
                const ipv6 = list(device?.ipv6 || assignment?.ipv6);
                const routableV6 = ipv6.filter(address => !address.toLowerCase().startsWith('fe80:'));
                const interfaceId = assignment?.interface || device?.interface ||
                    (tailnet && nativeTailnet ? 'tailscale0' : (tailnet && transit.length === 1 ? transit[0] : ''));
                const reserved = tailnet ? Boolean(ip && (nativeTailnet || ipv6.length)) : device?.stable === true;
                const reserveIp = !tailnet && !reserved && Boolean(device?.leaseProvider);
                const canUseInterface = tailnet ? nativeTailnet || transit.length > 0 : managed.includes(interfaceId) && !transit.includes(interfaceId);
                const blocked = assignment?.killSwitchActive === true;
                const paused = assignment?.paused === true;
                const bypass = assignment?.networkBypass === true;
                const networkRoute = networkApplies ? policy.networkRouting?.[interfaceId] : null;
                const waitingForAddress = bindMac && !effectiveIp;
                const staleReservation = !!(observedIp && device?.reservationIpv4 && device.reservationIpv4 !== observedIp);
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
                } else if (assignment) {
                    status = assignment.mode === 'default' ? 'No individual rule' : paused ? 'Disabled'
                        : networkDraft ? 'Individual rule paused' : !policy?.enabled
                        ? 'Saved · Routing off' : waitingForAddress ? 'Waiting for DHCP' : assignment.appliedRoute || 'Rule saved';
                } else if (!canUseInterface) {
                    status = tailnet ? 'Exit node setup needed' : 'Interface outside coverage';
                } else if (tailnet && !wholeTailnet) {
                    status = 'No VPN or Proxy · local ISP';
                } else if (!tailnet && device?.addressConflict) {
                    status = 'DHCP address conflict';
                } else if (macBindingSupported && reserved) {
                    status = 'Ready to follow MAC';
                } else if (!reserved && !reserveIp) {
                    status = tailnet ? 'Both Tailscale addresses needed' : 'DHCP reservation needed';
                } else {
                    status = reserveIp ? 'Current lease can be reserved' : 'Ready to assign';
                }
                const addresses = [...new Set([(bindMac ? effectiveIp || observedIp || reservationIp || assignment.ip : ip),
                    ...list(device?.ipv4Addresses), ...ipv6].filter(Boolean))];
                const identity = [device?.mac || assignment?.mac, device?.arpConfirmed === false ? 'DHCP lease' : ''];
                const deviceCell = cell(row, name, 'Device', tailnet ? 'Tailscale' : identity.filter(Boolean).join(' · '));
                setOfflineBadge(deviceCell, offline, tailnet);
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
                cell(row, addresses[0], 'Address', [
                    ...(!tailnet && interfaceId ? [networkName(interfaceId)] : []), ...addressDetail
                ].join(' · '));
                cell(row, device?.online === true ? 'Online' : offline ? 'Offline' : 'Unknown', 'Availability');
                const discovered = device ? {
                    ip: waitingForAddress ? assignment.ip : ip, reserveAddress, effectiveIp,
                    ipv6: tailnet || routableV6.length === 1 ? routableV6[0] : '',
                    interface: interfaceId, mac: device.mac, label: (device.name || '').replace(/[<>]/g, '').slice(0, 80),
                    reserved, reserveIp: reserveIp && !offline, canUseInterface, macBindingSupported,
                    addressConflict: device.addressConflict === true
                } : null;
                const keepReady = assignment && (tailnet || assignment.mode === 'full_multi');
                const onDemand = assignment?.mode === 'full' && assignment.onDemand !== false && !keepReady;
                const ruleDetail = [assignment?.profile ? profileName(assignment.profile) : '',
                    onDemand ? 'On Demand' : keepReady && usesBaseServer(assignment.mode) ? 'Always on' : ''];
                if (bindMac) {
                    ruleDetail.push('Follows MAC address');
                }
                const networkRule = networkApplies && canUseInterface;
                const bypassActive = networkRule && !tailnet && bypassApplies && assignment?.networkBypassStatus === 'direct' && !savedKillSwitch;
                const rule = networkRule ? (bypassActive ? 'Bypass VPN' : (modes[policy.networkMode] || 'Whole-Network coverage'))
                    : networkDraft ? (assignment && assignment.mode !== 'default' ? 'Individual rule saved' : 'No rule')
                        : assignment ? modes[assignment.mode] || 'No rule' : 'No rule';
                const ruleNote = networkRule && !bypassActive && usesBaseServer(policy.networkMode)
                    ? 'Configured server · ' + profileName(policy.networkProfile)
                    : networkDraft ? '' : ruleDetail.filter(Boolean).join(' · ');
                const serverCell = cell(row, '', 'Server');
                serverCell.replaceChildren();
                const server = document.createElement('select');
                server.className = 'form-control bv-device-server';
                server.setAttribute('aria-label', 'Server for ' + name);
                const currentServer = networkDraft ? (usesBaseServer(policy?.networkMode) ? policy.networkProfile : '')
                    : assignment && usesBaseServer(assignment.mode) ? assignment.profile
                        : assignment && ['default', 'disabled'].includes(assignment.mode) ? noRouteServer : '';
                const choices = [{value: noRouteServer, label: 'No VPN or Proxy · local ISP'}, ...routingServers().map(exitChoice)];
                if (currentServer && !choices.some((choice) => choice.value === currentServer)) {
                    choices.push({value: currentServer, label: 'Unavailable · ' + profileName(currentServer)});
                }
                const drafted = state.deviceServerDrafts.get(row.dataset.deviceKey);
                const selectedServer = drafted && choices.some((choice) => choice.value === drafted) ? drafted : currentServer;
                if (drafted && selectedServer !== drafted) {
                    state.deviceServerDrafts.delete(row.dataset.deviceKey);
                }
                options(server, choices, networkDraft ? 'Whole-Network policy'
                    : assignment?.mode === 'multi' ? 'No base server · Multi-Path' : 'Choose a server or No VPN or Proxy', selectedServer);
                const serverEditable = state.canManage && !networkDraft && !paused && canUseInterface &&
                    (!assignment || ['full', 'full_multi', 'default', 'disabled'].includes(assignment.mode)) &&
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
                } else if (!tailnet && device?.addressConflict) {
                    statusDetail.push('Check the device’s DHCP lease and reservation in OPNsense.');
                }
                if (!networkDraft && !paused && assignment?.killSwitch) {
                    statusDetail.push(blocked ? 'Kill Switch blocking internet' : 'Kill Switch on');
                }
                if (!networkDraft && !tailnet && unboundInterfaces.includes(interfaceId)) {
                    statusDetail.push('Internet is blocked on this interface until the protected device has a confirmed IPv4 address.');
                }
                cell(row, rule, 'Routing', [ruleNote, status, ...statusDetail].filter(Boolean).join(' · '));
                const ping = cell(row, '—', 'Ping');
                const actions = row.insertCell();
                actions.setAttribute('role', 'cell');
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
                        if (!selected || selected === currentServer) {
                            return;
                        }
                        const payload = deviceServerPayload(assignment, discovered, tailnet ? 'tailnet' : 'lan', selected);
                        if (payload.reserveIp && !window.confirm('Reserve this IP address and save the rule? OPNsense will reload the DHCP service.')) {
                            return;
                        }
                        void mutate(event.currentTarget, async () => {
                            const result = await api('assign', payload);
                            return {...result, message: result.applied ? 'Device server applied.'
                                : result.message || 'Device server saved. Enable device routing to apply it.'};
                        }, 'Device server saved.', () => {
                            state.deviceServerDrafts.delete(row.dataset.deviceKey);
                            if (assignment) {
                                state.tests.delete('device:' + assignment.id);
                            }
                        });
                    }, 'Save server for ' + name);
                    save.classList.replace('btn-default', 'btn-primary');
                    const cancel = button('Cancel', () => {
                        state.deviceServerDrafts.delete(row.dataset.deviceKey);
                        server.value = currentServer;
                        save.disabled = true;
                        cancel.disabled = true;
                        server.focus();
                    }, 'Cancel server change for ' + name);
                    const updateDraft = () => {
                        const changed = serverEditable && server.value !== '' && server.value !== currentServer;
                        if (changed) {
                            state.deviceServerDrafts.set(row.dataset.deviceKey, server.value);
                        } else {
                            state.deviceServerDrafts.delete(row.dataset.deviceKey);
                        }
                        save.disabled = !changed;
                        cancel.disabled = !changed;
                    };
                    server.addEventListener('change', updateDraft);
                    updateDraft();
                    actions.append(save, cancel);
                    if (networkDraft && !tailnet) {
                        const eligible = !tailnet && !transit.includes(interfaceId) && canUseInterface && (assignment ||
                            (!device?.addressConflict && device?.mac && ip && (reserved || (reserveIp && !offline))));
                        const showBypass = bypass || (eligible && allowNewBypass);
                        if (assignment || eligible) {
                            actions.append(button('Edit', () => openNetworkDevice(assignment, discovered, showBypass),
                                'Edit ' + name));
                        }
                        if (showBypass) {
                            const action = bypass ? 'Use network rule' : 'Bypass VPN';
                            actions.append(button(action, (event) => {
                                if (assignment) {
                                    void mutate(event.currentTarget,
                                        () => api('setNetworkDevice', {id: assignment.id, networkBypass: !bypass}),
                                        bypass ? 'Device bypass removed.' : 'Device bypass saved.', closeNetworkDevice);
                                } else {
                                    openNetworkDevice(null, discovered, true, true);
                                }
                            }, action + ' for ' + name));
                        }
                    } else if (networkDraft && tailnet && assignment) {
                        actions.append(button('Edit', () => openNetworkDevice(assignment, discovered, false), 'Edit ' + name));
                    } else if (!networkDraft && assignment) {
                        actions.append(button('Edit', editIndividual, 'Edit ' + name));
                        if (policy?.enabled && !paused && usesBaseServer(assignment.mode) && assignment.profile) {
                            ping.textContent = '';
                            appendConnectionTest(ping, 'testDeviceRoute', assignment.id, name, {ping});
                        }
                        if (tailnet) {
                            const action = paused ? 'Enable' : 'Disable';
                            actions.append(button(action, (event) => {
                                if (!paused && assignment.killSwitch &&
                                    !window.confirm('Disable this Tailscale rule? Its Kill Switch will also pause.')) {
                                    return;
                                }
                                void mutate(event.currentTarget,
                                    () => api('setTailnetRuleEnabled', {id: assignment.id, enabled: paused}),
                                    paused ? 'Tailscale rule enabled.' : 'Tailscale rule disabl…29897 tokens truncated…     notice(errorMessage(error, 'Account information is unavailable.'), 'danger');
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
        byId('device-on-demand').addEventListener('change', updateFailure);
            byId('device-bind-mac').addEventListener('change', updateDeviceIdentity);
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
                ipv6: byId('ipv6').value.trim(),
                kind: byId('device-kind').value,
                mode,
                label: byId('device-label').value.trim(),
                profile: byId('profile').value,
                backup: byId('backup').required ? byId('backup').value : '',
                killSwitch: mode === 'full_multi' || (!byId('device-kill').disabled && byId('device-kill').checked),
                onDemand: !byId('device-on-demand').disabled && byId('device-on-demand').checked,
                failure: byId('device-kill').checked || mode !== 'full' ? 'block' : byId('failure').value
            };
            if (payload.kind === 'lan') {
                payload.bindMac = deviceMacBinding();
            }
            void mutate(event.submitter, () => api('assign', payload), 'Device assignment saved.', () => {
                const key = payload.kind === 'tailnet' ? 'tailnet/' + payload.ip
                    : payload.interface + '/' + payload.mac;
                state.deviceServerDrafts.delete(key);
                if (state.editing) {
                    state.tests.delete('device:' + state.editing.id);
                }
                byId('assignment').hidden = true;
                state.editing = null;
            });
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
                byId('myst-type').value = provider === 'mysterium' ? locationFilter || 'hosting' : 'hosting';
                byId('provider-server-status').textContent = '';
                byId('provider-manual').open = !state.vpnProviders[provider].login ||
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
            } else if (!state.providerLocations.has(provider)) {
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
            const payload = {profile, config: byId('proton-replace-config').value, ...protonConfigOptions('replace')};
            byId('proton-replace-error').textContent = '';
            void mutate(byId('proton-replace-save'), async () => {
                try {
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
            const payload = {
                provider, server: byId('provider-server').value, name: byId('provider-name').value.trim(),
                country: byId('provider-country').disabled ? '' : byId('provider-country').value.trim().toUpperCase()
            };
            const operation = provider === 'mysterium' ? () => api('addMystExit', {
                server: payload.server, name: payload.name, ipType: byId('myst-type').value, dns: byId('myst-dns').value.trim()
            }) : provider === 'ivpn' ? () => api('addIvpnExit', {server: payload.server, name: payload.name, country: payload.country})
                : () => api('addProviderExit', payload);
            void mutate(event.submitter, operation, 'VPN server added.', () => {
                byId('provider-name').value = '';
                byId('provider-server').value = '';
            }).then(renderProvider);
        });
        function bindConfigFile(inputId, configId) {
            const input = byId(inputId);
            const field = byId(configId);
            input.addEventListener('change', async () => {
                const file = input.files[0];
                const provider = state.provider;
                if (!file) return;
                field.value = '';
                if (file.size > 16384) {
                    notice('Choose a WireGuard configuration under 16 KiB.', 'danger');
                    return;
                }
                try {
                    const config = await file.text();
                    if (state.provider === provider && input.files[0] === file && !field.value) field.value = config;
                } catch (error) {
                    notice(errorMessage(error, 'The configuration file could not be read.'), 'danger');
                }
            });
        }
        bindConfigFile('import-file', 'import-config');
        bindConfigFile('proton-replace-file', 'proton-replace-config');
        byId('provider-import').addEventListener('submit', (event) => {
            event.preventDefault();
            const payload = {provider: state.provider, name: byId('import-name').value.trim(),
                dns: byId('import-dns').value.trim(), config: byId('import-config').value,
                ...(state.provider === 'proton' ? protonConfigOptions('import') : {})};
            let added;
            void mutate(event.submitter, () => api('importProfile', payload), 'WireGuard tunnel saved.', (result) => {
                byId('provider-import').reset();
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
        byId('use-lan').addEventListener('click', () => {
            showSection('network');
            selectRoutingScope('local');
            const port = byId('managed').querySelector('[value="lan"]');
            if (!port) {
                return;
            }
            port.checked = true;
            if (byId('coverage').value === 'network') {
                byId('network-mode').value = 'multi';
            } else {
                byId('interface-rules').querySelector('[data-interface="lan"] select').value = 'smart';
                byId('smart-assigned').checked = true;
                byId('advanced').open = true;
            }
            state.settingsDirty = true;
            updateCoverage();
            port.focus();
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
        byId('service-form').addEventListener('submit', (event) => {
            event.preventDefault();
            const payload = {
                id: state.editingService || '',
                name: byId('service-name').value.trim(),
                profile: byId('service-profile').value,
                scope: byId('service-scope').value,
                domains: byId('service-domains').value.trim()
            };
            const message = payload.profile ? 'Multi-Path list saved with ' + profileName(payload.profile) + '.'
                : 'Multi-Path list saved. Choose a destination when ready.';
            void mutate(event.submitter, () => api('saveService', payload), message, () => {
                state.serviceDestinations.delete(payload.id);
                editService();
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
                status.textContent = 'Choose a list file up to 128 KiB.';
                input.value = '';
                return;
            }
            try {
                const content = await file.text();
                if (state.domainRead !== read) {
                    return;
                }
                byId('service-domains').value = content;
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
                const group = {id: result.id, name: draft.name, members: [...draft.members]};
                const index = state.groups.findIndex((item) => item.id === group.id);
                if (index < 0) state.groups.push(group);
                else state.groups[index] = group;
                // Keep the saved identity and members in the editor. The next
                // Save updates this group instead of creating a duplicate, and
                // the user can see that the group did not disappear.
                state.groupDraft = {id: group.id, name: group.name, members: [...group.members]};
                saved = true;
                renderRoutingChoices();
            }).then(() => {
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
                const parallel = kind === 'proxies' ? bulkProxyPingConcurrency
                    : items.every(isFastVpnRoute) ? bulkVpnPingConcurrency : 1;
                let nextIndex = 0;
                const runWorker = async () => {
                    while (!state.bulkPing.stop) {
                        const index = nextIndex++;
                        if (index >= items.length) {
                            return;
                        }
                        const item = items[index];
                        status.textContent = 'Testing ' + (index + 1) + ' of ' + items.length + ' servers…';
                        const exit = kind === 'vpns' ? item : state.profiles.find((profile) => profile.node === item.id);
                        const dormant = kind === 'vpns' && item.node && item.id.startsWith('proxy-');
                        const fast = kind === 'vpns' && parallel > 1;
                        const action = kind === 'proxies' ? 'testProxyNode'
                            : fast ? 'pingExit' : (!exit || dormant ? 'testProxyNode' : 'testExit');
                        const id = action === 'testProxyNode' ? item.node || item.id : exit.id;
                        const key = kind === 'proxies' || item.node ? 'proxy:' + (item.node || item.id) : 'exit:' + item.id;
                        await testConnection(action, id, key, kind === 'proxies' || Boolean(item.node));
                        checked++;
                        const outcome = state.tests.get(key)?.kind;
                        if (outcome === 'pass') passed++;
                        else if (outcome === 'fail') failed++;
                        else unverified++;
                    }
                };
                await Promise.all(Array.from({length: Math.min(parallel, items.length)}, runWorker));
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
                    (stopped ? '' : sort ? ' Lowest HTTPS latency first; failed tests last.' : ' Order unchanged.');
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
        byId('toggle-tailnet-routing').addEventListener('click', (event) => {
            if (coverageSettings(true)?.enabled && window.confirm('Disable Tailscale routing and its Kill Switch?')) {
                event.preventDefault();
                void mutate(event.currentTarget, () => api('tailnetRouting', {enabled: false}), 'Tailscale VPN routing disabled.', () => {
                    state.tailnetRoutingDirty = false;
                });
            } else if (coverageSettings(true)?.enabled) {
                event.preventDefault();
            }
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
        byId('backup-check').addEventListener('click', async (event) => {
            const control = event.currentTarget;
            const file = byId('backup-file').files[0];
            if (!file || file.size > 2097152) {
                notice('Choose a settings backup file up to 2 MiB.', 'danger');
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

        const appearance = byId('appearance');
        try {
            const saved = localStorage.getItem('blankvpn-appearance');
            if (['system', 'day', 'night'].includes(saved)) {
                appearance.value = saved;
            }
        } catch {
            appearance.value = 'system';
        }
        root.dataset.appearance = appearance.value;
        appearance.addEventListener('change', () => {
            root.dataset.appearance = appearance.value;
            try {
                localStorage.setItem('blankvpn-appearance', appearance.value);
            } catch {
                // The current theme still applies when browser storage is unavailable.
            }
        });
        byId('dashboard-retry').addEventListener('click', () => void refreshDashboard());
        void refreshDashboard();
        window.setInterval(() => {
            if (document.hidden || state.busy) {
                return;
            }
            if (state.section === 'network' && root.contains(document.activeElement)) {
                void refreshDeviceAvailability();
            } else if (byId('assignment').hidden && !root.contains(document.activeElement)) {
                void refreshDashboard();
            }
        }, 30000);
    }

    window.jQuery(start);
})();

const requests = [];
let settingsError = null;
let dashboardFailure = {ok:false, error:'Log reference fixture.'};
const recoveryAccess = {canManageUpdates:true, canWriteUpdates:false};
let exitTestError = null;
let proxyTestSuccess = false;
let proxyRequestError = false;
let bulkProxyErrorId = '';
let bulkRemoveError = null;
let registerError = null;
let mystCatalogOverride = null;
let coreStatusError = false;
let coreCheckError = false;
let holdServiceSave = null;
let holdServiceDashboard = null;
let dropServiceDestinationResponse = false;
let serviceOverlapError = false;
let packageCoreMode = false;
let inlineAssignError = false;
let tailnetTraffic = 'unseen';
let activeBulkPingRequests = 0;
let peakBulkPingRequests = 0;
let activeProxyPingRequests = 0;
let peakProxyPingRequests = 0;
const ambiguousSignIns = new Set(['account', 'providerLogin', 'mystBeginAuth', 'mystPollAuth', 'ivpnLogin']);
const updateStatus = {ok:true, supported:true, enabled:false, running:false, installed:'0.1.39',
    available:'', message:'Blank VPN amp Proxy is up to date.'};
const torUpdateStatus = {ok:true, installed:{'os-tor':'1.10', tor:'0.4.9.17'},
    available:{}, running:false, phase:'idle', message:'Tor components are up to date.'};
const installedCores = [
    {id:'mihomo',version:'1.19.34',installed:true,source:'Bundled',
        available:{version:'1.19.35',sha256:'a'.repeat(64)},update:true,rollback:false},
    {id:'tun2socks',version:'2.7.0',installed:true,source:'Bundled',
        available:{version:'2.7.0',sha256:'b'.repeat(64)},update:false,rollback:false},
    {id:'xray',version:'26.11.9',installed:true,source:'Bundled',
        available:{version:'26.11.9',sha256:'c'.repeat(64)},update:false,rollback:false},
    {id:'sing-box',version:'1.14.4',installed:true,source:'Bundled',
        available:{version:'1.14.4',sha256:'d'.repeat(64)},update:false,rollback:false}
];
const routingBackup = {schema:1, version:1, routing:{enabled:false}, assignments:[], services:[]};
let updatePolls = 0;
const reply = {
    dashboard: {
        language: {locale:'fr_FR', available:{en_US:'English', fr_FR:'Français'},
            translations:{'Sign in':'Connexion', 'Sign in and save':'Se connecter et enregistrer'}},
        devices: [{ipv4: '10.0.0.20', ipv4Addresses: ['10.0.0.20', '10.0.0.21'], ipv6: ['fd00::20'], mac:'02:00:00:00:00:20', interface:'lan', interfaceName:'LAN', name:'<b>Device</b>', lastSeen:'2026-11-12T13:30:00Z', stable:true, online:true},
            {ipv4:'10.0.0.199', mac:'02:00:00:00:00:99', interface:'lan', name:'Test iPad', online:false, leaseProvider:'Dnsmasq DHCP', macBindingSupported:true}],
        tailnetDevices: [{kind:'tailnet', name:'Remote iPad', ipv4:'100.101.102.104', ipv6:['fd7a:115c:a1e0::104'], online:true}],
        tailnetStatusAvailable: true,
        profiles: [{id:'vpn1', name:'Canada', relay:'ca-test-wg-001', port:51820, interface:'wg1', dns:['10.64.0.1'], latestHandshake:1794490200, status:'Recent handshake', receivedBytes:4096, sentBytes:2048}],
        groups: [],
        assignments: [{id:'device1',ip:'10.0.0.20',mac:'02:00:00:00:00:20',interface:'lan',
            label:'<b>Device rule</b>',mode:'disabled',profile:'',kind:'lan'}],
        services: [],
        canManageCores: true,
        mullvadSignedIn: false,
        vpnProviders: {mullvad:{name:'Mullvad',login:'mullvad'}, pia:{name:'Private Internet Access',login:'password'},
            hide:{name:'hide.me'}, azire:{name:'AzireVPN',login:'token'}, nord:{name:'NordVPN',login:'token'},
            mysterium:{name:'Mysterium VPN',login:'browser'}, ivpn:{name:'IVPN',login:'account'},
            proton:{name:'Proton VPN',login:'profile'}, urnetwork:{name:'URnetwork',login:'profile'},
            openvpn:{name:'OpenVPN'}},
        providerAccounts: {pia:false,azire:true},
        proxyCores: {mihomo:true,tun2socks:true,xray:true,"sing-box":true},
        servicePresets: {Hulu:['hulu.com','hulustream.com','huluim.com'],
            WhatsApp:['whatsapp.com','whatsapp.net','wa.me']},
        settings: {dashboardAddresses:{lan:'10.0.0.1',tailnet:'100.101.102.103'},dashboardMagicDns:'opnsense.tailnet.ts.net',enabled:false, interfaces:['lan','opt2'], availableInterfaces:[{id:'opt1', name:'VLAN 2', device:'vlan02'},
            {id:'opt2', name:'LAN 6', device:'igc5'}, {id:'lan', name:'LAN 1', device:'igc0'}],
            tailscaleInterfaces:['opt2'], tailscaleInstalled:true, tailscaleExitAdvertised:true, strictInterfaces:[], localNetworks:[],
            devicePinsSaved:true, devicePins:[]},
        warnings: []
    },
    relays: {relays:[{id:'ca-test-wg-001',country:'Canada',countryCode:'ca',cityCode:'yyz',city:'Test',hostname:'ca-test-wg-001',active:true},{id:'ca-test-wg-002',country:'Canada',countryCode:'ca',cityCode:'yyz',city:'Test',hostname:'ca-test-wg-002',active:false},
        {id:'jp-test-wg-001',country:'Japan',countryCode:'jp',cityCode:'nrt',city:'Test',hostname:'jp-test-wg-001',active:true}], stale:false, fetchedAt:1794490200},
    connections: {connections:[{protocol:'tcp', source:'10.0.0.20', sourcePort:1234, destination:'2001:db8::25', destinationPort:443, age:'00:00:10', bytes:[1024,1024]}]},
    status: {ok:true, cores:installedCores,
        storage:{freeBytes:1073741824,coreBytes:0,catalogBytes:1024,reserveBytes:134217728}},
    check: {ok:true, cores:installedCores,
        storage:{freeBytes:1073741824,coreBytes:0,catalogBytes:1024,reserveBytes:134217728}},
    account: {ok:true, devices:[{name:'Test router'}], maxDevices:5, expiresAt:'2027-01-01'},
    proxyCatalog: {subscriptionTunnel:{enabled:false,id:''}, nodes:[{id:'proxy-1', name:'Example proxy', serverName:'Example proxy', host:'192.0.2.9', port:1080, core:'mihomo',
        protocol:'socks5', legacy:true, sources:['feed-1'], options:{udp:true, tls:{serverName:'proxy.example.test'}}}], feeds:[{id:'feed-1', name:'Test feed', count:1, auto:true, usage:{upload:1024,download:1024,total:1048576,expire:1798761600}}]},
    torStatus: {ok:true, installed:true, clientEnabled:false, hostEnabled:false, running:false,
        bootstrapProgress:null, orReachable:null, socksPort:9050, orPort:9001, exitCountry:'', exitCountryApplied:false,
        nickname:'', contact:'', address:'', bandwidth:2048,
        lanSocksConfigured:false, lanSocksEnabled:false, lanSocksHost:'192.0.2.1',
        lanSocksNetwork:'192.0.2.0/24', lanSocksPort:9050, lanLinkUp:true,
        tailnetSocksEnabled:false, tailnetSocksHost:'100.64.0.42', tailnetSocksPort:19050},
    checkTor: {ok:true, connected:true, exitIp:'198.51.100.25', message:'Tor connection confirmed.'},
    importProxies: {ok:true, imported:1, skipped:0},
    mullvadAccountStatus: {ok:true, devices:[{name:'Test router'}], maxDevices:5, availableSlots:1, canAddDevices:true},
    providerServers: {ok:true, servers:[{id:'chicago',name:'Chicago'}]},
    testRelay: {ok:true, replied:true, milliseconds:12.345},
    testExit: {ok:true, reachable:true, milliseconds:45.2},
    testProxyNode: {ok:true, reachable:false, detail:'The proxy connection timed out.'},
    refreshRelays: {ok:true, relays:[{id:'ca-test-wg-003',country:'Canada',countryCode:'ca',cityCode:'yyz',city:'Test',hostname:'ca-test-wg-003',active:true}], stale:true, error:'Provider unavailable'}
};
window.confirm = () => true;
window.setInterval = (callback, interval) => {
    if (interval === 30000) window.blankvpnAvailabilityTick = callback;
    return 1;
};
// OPNsense and third-party WebGUI code can intercept form submissions globally.
document.addEventListener('submit', (event) => {
    if (['bv-login-form', 'bv-provider-login', 'bv-ivpn-login'].includes(event.target.id)) {
        event.preventDefault();
        event.stopImmediatePropagation();
    }
    if (event.target.closest('dialog')) event.preventDefault();
}, true);
window.jQuery = (ready) => document.addEventListener('DOMContentLoaded', ready);
window.jQuery.ajax = async (request) => {
    const [, , , controller, action] = request.url.split('/');
    const data = request.data ? JSON.parse(request.data) : null;
    requests.push({controller, action, method:request.method, data, timeout:request.timeout});
    if (action === 'dashboard' && dashboardFailure) return dashboardFailure;
    if (action === 'routerAddress') return {ok:true, address:'198.51.100.42', scope:'public'};
    if (action === 'routerDns') return {ok:true, status:'fallback', server:'1.1.1.1',
        configured:['9.9.9.9', '1.1.1.1'], dnsMs:21, pingMs:19};
    if (action === 'dashboard' && holdServiceDashboard) {
        await new Promise(resolve => { holdServiceDashboard.resume = resolve; });
        holdServiceDashboard = null;
    }
    if (action === 'setDevicePins') {
        reply.dashboard.settings.devicePins = data.pins;
        reply.dashboard.settings.devicePinsSaved = true;
        return {ok:true, devicePins:data.pins};
    }
    if (action === 'setTorClient') {
        reply.torStatus.clientEnabled = data.enabled;
        reply.torStatus.lanSocksConfigured = data.enabled;
        reply.torStatus.lanSocksEnabled = data.enabled;
        reply.torStatus.exitCountry = data.exitCountry;
        reply.torStatus.exitCountryApplied = data.enabled;
        reply.torStatus.running = data.enabled || reply.torStatus.hostEnabled;
        reply.torStatus.tailnetSocksEnabled = data.enabled;
        reply.torStatus.bootstrapProgress = reply.torStatus.running ? 100 : null;
        reply.proxyCatalog.nodes = reply.proxyCatalog.nodes.filter(node => node.provider !== 'tor');
        reply.dashboard.profiles = reply.dashboard.profiles.filter(profile => profile.provider !== 'tor');
        if (data.enabled) {
            reply.proxyCatalog.nodes.push({id:'tor-node', name:'Tor network', provider:'tor', core:'mihomo',
                protocol:'socks5', host:'127.0.0.1', port:9050});
            reply.dashboard.profiles.push({id:'proxy-tor-node', name:'Tor network', provider:'tor', kind:'proxy', node:'tor-node'});
        }
        return {ok:true};
    }
    if (action === 'setTorHost') {
        Object.assign(reply.torStatus, {hostEnabled:data.enabled, running:data.enabled || reply.torStatus.clientEnabled,
            orReachable:data.enabled ? false : null,
            nickname:data.nickname, contact:data.contact, address:data.address, orPort:Number(data.port),
            bandwidth:Number(data.bandwidth)});
        return {ok:true};
    }
    if (action === 'dashboardUpdateAccess') return {ok:true, ...recoveryAccess};
    if (controller === 'core' && action === 'status' && coreStatusError) {
        coreStatusError = false;
        return {ok:false, error:'Core status temporarily unavailable.'};
    }
    if (controller === 'core' && action === 'check' && coreCheckError) {
        coreCheckError = false;
        return {ok:false, error:'Core catalog temporarily unavailable.'};
    }
    if (controller === 'core' && action === 'install') {
        const core = installedCores.find(item => item.id === data.core);
        if (core && core.available?.sha256 === data.digest) {
            core.version = core.available.version;
            core.update = false;
        }
        return {ok:true, cores:installedCores,
            storage:{freeBytes:1073741824,coreBytes:0,catalogBytes:1024,reserveBytes:134217728}};
    }
    if (controller === 'core' && action === 'status' && packageCoreMode) {
        return {ok:true, mode:'opnsense-packages', cores:installedCores.map(core => ({...core,
            package:{mihomo:'mihomo',tun2socks:'tun2socks',xray:'xray-core','sing-box':'sing-box'}[core.id],
            packageVersion:core.version, packageLatestVersion:core.id === 'mihomo' ? '1.19.35' : core.version,
            catalogAvailable:true, packageUpdate:core.id === 'mihomo', update:false, rollback:false})),
            storage:{freeBytes:1073741824,coreBytes:0,catalogBytes:1024,reserveBytes:134217728}};
    }
    if (controller === 'update') {
        if (action === 'torCheck') {
            Object.assign(torUpdateStatus, {available:{tor:'0.4.9.18'},
                message:'A Tor component update is available.'});
        }
        if (action === 'torApply') {
            Object.assign(torUpdateStatus, {installed:{'os-tor':'1.10',tor:'0.4.9.18'},
                available:{}, phase:'succeeded', message:'Tor components updated.'});
        }
        if (action.startsWith('tor')) return structuredClone(torUpdateStatus);
        if (action === 'check') {
            await new Promise(resolve => setTimeout(resolve, 5));
            Object.assign(updateStatus, {enabled:true, available:'0.1.40', message:'An update is ready to install.'});
        }
        if (action === 'apply') {
            Object.assign(updateStatus, {running:true, phase:'installing', message:'Installing package.'});
        }
        if (action === 'status' && updateStatus.running && ++updatePolls === 2) {
            Object.assign(updateStatus, {running:false, phase:'done', installed:'0.1.40',
                available:'', message:'Blank VPN &amp; Proxy 0.1.40 installed. Reload the WebGUI to use the updated dashboard.'});
        }
        return structuredClone(updateStatus);
    }
    if (controller === 'backup') {
        if (action === 'export') {
            return {ok:true, backup:structuredClone(routingBackup)};
        }
        if (action === 'preview') {
            return {ok:true, confirmation:'fixture-confirmation', preview:{assignments:0, services:0,
                existingAssignments:2, existingServices:1}};
        }
        if (action === 'restore') {
            return {ok:true};
        }
    }
    if (action === 'saveGroup') {
        const group = {id:data.id || 'group-3f785570-f1fc-4212-918f-4747deadbeef', name:data.name,
            members:JSON.parse(data.members)};
        const existing = reply.dashboard.groups.findIndex(item => item.id === group.id);
        if (existing >= 0) reply.dashboard.groups[existing] = group;
        else reply.dashboard.groups.push(group);
        return {ok:true, id:group.id, members:group.members};
    }
    if (action === 'removeGroup') {
        reply.dashboard.groups = reply.dashboard.groups.filter(group => group.id !== data.id);
        return {ok:true};
    }
    if (action === 'defaultConnection') {
        Object.assign(reply.dashboard.settings, {
            defaultMode:data.mode, defaultProfile:data.profile,
            defaultBackupProfile:data.backup, defaultKillSwitch:data.killSwitch
        });
        return {ok:true, message:'Default connection saved.'};
    }
    if (action === 'updateChinaRules') {
        reply.dashboard.chinaRules = {available:true, domains:12000, ipv4:5000, ipv6:700, geoDomains:8000,
            geoNetworks:900, unsupportedGeoRules:12, exactGeoDomains:4, regexSuffixDomains:8, matcherMode:'shadow',
            updated:1794792807, nextUpdateAt:1795200000,
            sources:[{url:'https://rules.example.test/domains.txt', entries:12000}]};
        const china = reply.dashboard.services.find(service => service.id === '030a8fd7-4a18-4a2b-9b82-a4e67c397102');
        if (china) Object.assign(china, {domains:['china.example'], entryCount:1});
        return {ok:true, chinaRules:structuredClone(reply.dashboard.chinaRules)};
    }
    if (action === 'testServiceRoute') {
        return data.id === 'unavailable-demo'
            ? {ok:true, host:'www.example.net', results:{lan:'Selected server unavailable. Matching traffic is blocked'}}
            : {ok:true, host:'www.youtube.com', results:{lan:'DNS and firewall match New York'}};
    }
    if (action === 'account') {
        reply.dashboard.mullvadSignedIn = true;
        reply.dashboard.mullvadLoginSaved = data.saveLogin;
        if (ambiguousSignIns.delete(action)) throw {status:0};
        return structuredClone({...reply.account, saved:data.saveLogin});
    }
    if (action === 'restoreMullvad') {
        reply.dashboard.mullvadSignedIn = true;
        return structuredClone({...reply.account, saved:true});
    }
    if (action === 'logoutMullvad') {
        reply.dashboard.mullvadSignedIn = false;
        reply.dashboard.mullvadLoginSaved = false;
    }
    if (action === 'providerLogin' || action === 'providerLogout') {
        reply.dashboard.providerAccounts[data.provider] = action === 'providerLogin';
        if (ambiguousSignIns.delete(action)) throw {status:0};
    }
    if (action === 'mystBeginAuth') {
        reply.dashboard.mystAuth = {pending:true, status:'pending',
            approvalUrl:'https://app.mysteriumvpn.com/oauth/authorize?request_id=test'};
        if (ambiguousSignIns.delete(action)) throw {status:0};
        return {ok:true, ...reply.dashboard.mystAuth};
    }
    if (action === 'mystPollAuth') {
        reply.dashboard.mystAuth = {authenticated:true, status:'authenticated'};
        reply.dashboard.providerAccounts.mysterium = true;
        if (ambiguousSignIns.delete(action)) throw {status:0};
        return {ok:true, ...reply.dashboard.mystAuth};
    }
    if (action === 'mystLocations') {
        if (mystCatalogOverride) return mystCatalogOverride;
        return {ok:true, locations:data.ipType === 'residential'
            ? [{id:'myst-res', name:'Canada · Toronto Residential'}]
            : [{id:'myst-loc', name:'United States · New York Hosting'}]};
    }
    if (action === 'ivpnLogin') {
        const authorized = data.confirmation === '123456';
        reply.dashboard.ivpnAuth = authorized ? {authenticated:true, saved:true, status:'authenticated'}
            : {authenticated:false, status:'pending', challenge:'totp', message:'Enter your authenticator code.'};
        reply.dashboard.providerAccounts.ivpn = authorized;
        if (ambiguousSignIns.delete(action)) throw {status:0};
        return {ok:true, ...reply.dashboard.ivpnAuth};
    }
    if (action === 'ivpnServers') {
        return {ok:true, servers:[{id:'ivpn-loc', name:'Canada · Toronto'}]};
    }
    if (action === 'importProfile' && data.provider === 'proton') {
        const id = reply.dashboard.profiles.some(profile => profile.id === 'proton-wg') ? 'proton-wg2' : 'proton-wg';
        reply.dashboard.profiles.push({id, name:data.name, provider:'proton', dns:['10.2.0.1'],
            interface: id === 'proton-wg' ? 'wg8' : 'wg9'});
        return {ok:true, profile:id};
    }
    if (action === 'addOpenVpn') {
        const id = 'openvpn-' + reply.dashboard.profiles.filter(profile => profile.kind === 'native').length;
        reply.dashboard.profiles.push({id, name:data.name, provider:data.provider,
            kind:'native', protocol:'OpenVPN', interface:'ovpnc5', dns:[data.dns || '10.8.0.1']});
        return {ok:true, profile:id};
    }
    if (action === 'replaceProtonProfile') {
        if (data.config === 'invalid') return {ok:false, error:'Enter a valid Proton configuration.'};
        const profile = reply.dashboard.profiles.find(row => row.id === data.profile);
        delete profile.providerLocation;
        delete profile.providerServer;
        profile.protonCanRestore = false;
        return {ok:true, profile:profile.id};
    }
    if (action === 'switchProtonServer') {
        const profile = reply.dashboard.profiles.find((row) => row.id === data.profile);
        if (data.server !== 'original') return {ok:false, error:'Upload a new Proton config.'};
        delete profile.providerLocation;
        delete profile.providerServer;
        profile.protonCanRestore = false;
        return {ok:true, profile:profile.id};
    }
    if (action === 'addMystExit' || action === 'addIvpnExit') {
        const provider = action === 'addMystExit' ? 'mysterium' : 'ivpn';
        const additionalMyst = provider === 'mysterium' && reply.dashboard.profiles.some(x => x.provider === 'mysterium');
        const profile = additionalMyst ? 'proxy-myst-node-2' : provider + '1';
        reply.dashboard.profiles.push({id:profile, name:data.name,
            provider, providerLocation:data.server, interface:additionalMyst ? 'tun202' : 'wg4',
            kind:additionalMyst ? 'proxy' : 'wireguard', node:additionalMyst ? 'myst-node-2' : undefined,
            dns:['9.9.9.9']});
        if (provider === 'mysterium') {
            return {ok:true, profile, message:'Mysterium verified and saved.',
                preTest:{reachable:true, milliseconds:10.1},
                postTest:{reachable:true, milliseconds:additionalMyst ? 40.5 : 30.4}};
        }
    }
    if (action === 'addProviderExit') {
        reply.dashboard.profiles.push({id:'pia1',name:data.name,provider:data.provider,providerLocation:data.server,
            interface:'wg2',dns:['10.0.0.2']});
    }
    if (action === 'register') {
        if (registerError) return {ok:false, error:registerError};
        reply.dashboard.profiles.push({id:'vpn2',name:data.name,provider:'mullvad',relay:data.relay,
            interface:'wg3',port:data.port,dns:['10.64.0.1']});
        return {ok:true, profile:'vpn2'};
    }
    if (action === 'removeProfiles' || action === 'removeProxyNodes') {
        if (bulkRemoveError) return {ok:false, error:bulkRemoveError};
        const selected = JSON.parse(data.selection);
        if (action === 'removeProfiles') {
            reply.dashboard.profiles = reply.dashboard.profiles.filter(profile =>
                !selected.profiles.includes(profile.id) && !selected.nodes.includes(profile.node));
            reply.proxyCatalog.nodes = reply.proxyCatalog.nodes.filter(node => !selected.nodes.includes(node.id));
            return {ok:true, removed:selected.profiles.length + selected.nodes.length};
        }
        reply.proxyCatalog.nodes = reply.proxyCatalog.nodes.filter(node => !selected.includes(node.id));
        return {ok:true, removed:selected.length};
    }
    if (action === 'removeProfile') {
        reply.dashboard.profiles = reply.dashboard.profiles.filter(profile => profile.id !== data.id);
    }
    if (action === 'setServiceDestination') {
        if (data.id === 'test-myst-service' && data.profile === 'proxy-managed-test') {
            reply.dashboard.profiles.find(x => x.id === data.profile).id = 'assigned-myst-route';
            reply.dashboard.services.find(x => x.id === data.id).profile = 'assigned-myst-route';
            return {ok:true, assignedProfile:'assigned-myst-route', liveTest:{reachable:true, milliseconds:43.2, retested:true}};
        }
        if (serviceOverlapError) {
            serviceOverlapError = false;
            return {ok:false, error:'A Multi-Path entry overlaps another routed list. Open Details to see the conflict.',
                overlap:[{kind:'domain', list:'British TV', entry:'.uk', otherList:'Netflix', otherEntry:'netflix.co.uk'}]};
        }
        reply.dashboard.services.find(x => x.id === data.id).profile = data.profile;
        if (dropServiceDestinationResponse) {
            dropServiceDestinationResponse = false;
            throw {status:0};
        }
    }
    if (action === 'renameProfile') {
        reply.dashboard.profiles.find(x => x.id === data.id).name = data.name;
    }
    if (action === 'setMullvadEnabled') {
        reply.dashboard.profiles.find(x => x.id === data.id).disabled = !data.enabled;
    }
    if (action === 'setMullvadPort') {
        reply.dashboard.profiles.find(x => x.id === data.id).port = data.port;
        return {ok:true, port:data.port};
    }
    if (action === 'assign' && data.switchNow === true) {
        if (inlineAssignError) {
            inlineAssignError = false;
            return {ok:false, error:'The selected device server could not be applied.'};
        }
        const existing = reply.dashboard.assignments.find(row => row.id === data.id ||
            (data.kind === 'lan' ? row.mac === data.mac && row.interface === data.interface
                : row.kind === 'tailnet' && row.ip === data.ip));
        if (existing) Object.assign(existing, data);
        else reply.dashboard.assignments.push({id:'inline-device-' + reply.dashboard.assignments.length, ...data});
        return {ok:true, applied:true};
    }
    if (action === 'assign' && data.kind === 'tailnet') {
        const existing = reply.dashboard.assignments.find(row => row.id === 'tailnet1');
        const fields = {...data, label: data.label || 'Remote iPad', ipv6: data.ipv6 || 'fd7a:115c:a1e0::104'};
        if (existing) Object.assign(existing, fields);
        else reply.dashboard.assignments.push({id:'tailnet1', ...fields});
    }
    if (action === 'assign' && data.kind === 'lan' && data.mac === '02:00:00:00:00:31') {
        const existing = reply.dashboard.assignments.find(row => row.id === 'mac-device');
        const fields = {...data, effectiveIp:existing?.effectiveIp ?? data.ip};
        if (existing) Object.assign(existing, fields);
        else reply.dashboard.assignments.push({id:'mac-device', ...fields});
    }
    if (action === 'setNetworkDevice') {
        const existing = reply.dashboard.assignments.find(row => row.id === data.id);
        const status = data.networkBypass === undefined ? {} : {networkBypassStatus:data.networkBypass ? 'direct' : ''};
        if (existing) {
            Object.assign(existing, data, status);
        } else {
            reply.dashboard.assignments.push({id:'network-device1', kind:'lan', mode:'default',
                profile:'', networkBypass:false, ...data, ...status});
        }
    }
    if (action === 'setTailnetRuleEnabled') {
        reply.dashboard.assignments.find(row => row.id === data.id).paused = !data.enabled;
    }
    if (action === 'pingTailnetBase') {
        return {ok:true, reachable:true, milliseconds:22.4};
    }
    if (action === 'pingDeviceRoute') {
        return tailnetTraffic === 'failed' && data.id === 'tailnet1'
            ? {ok:true, reachable:false, detail:'The base tunnel is not the active device route.'}
            : {ok:true, reachable:true, milliseconds:22.4};
    }
    if (action === 'testExit' && exitTestError) {
        return {ok:true, reachable:false, detail:exitTestError};
    }
    if (action === 'pingExit') {
        activeBulkPingRequests++;
        peakBulkPingRequests = Math.max(peakBulkPingRequests, activeBulkPingRequests);
        await new Promise(resolve => setTimeout(resolve, 15));
        activeBulkPingRequests--;
        return data.id === 'vpn2' ? {ok:true, reachable:true, milliseconds:9.6}
            : {ok:true, reachable:true, milliseconds:45.2};
    }
    if (action === 'testExit' && data.id === 'vpn2') {
        return {ok:true, reachable:true, milliseconds:9.6};
    }
    if (action === 'testProxyNode') {
        activeProxyPingRequests++;
        peakProxyPingRequests = Math.max(peakProxyPingRequests, activeProxyPingRequests);
        await new Promise(resolve => setTimeout(resolve, 15));
        activeProxyPingRequests--;
        if (data.id === bulkProxyErrorId) return {ok:false, error:'Temporary test failure for this server.'};
        if (proxyRequestError) return {ok:false, error:'A Blank VPN & Proxy change is running. Try again shortly.'};
        if (data.id === 'managed-node') return {ok:true, reachable:null,
            detail:'Unstable: one HTTPS check passed, but the repeat failed. TLS timed out.'};
        return data.id === 'sort-fast' ? {ok:true, reachable:true, milliseconds:8.4}
            : data.id === 'proxy-1' && proxyTestSuccess ? {ok:true, reachable:true, milliseconds:18.6}
            : {ok:true, reachable:false, detail:'The proxy connection timed out.'};
    }
    if (action === 'renameProxyNode') {
        reply.proxyCatalog.nodes.find(x => x.id === data.id).name = data.name;
    }
    if (action === 'setProxyDnsMode') {
        const node = reply.proxyCatalog.nodes.find(x => x.id === data.id);
        node.dnsMode = data.mode;
        if (data.mode === 'custom') node.dnsCustom = data.custom;
    }
    if (action === 'allowDashboardHostname') {
        reply.dashboard.settings.dashboardMagicDnsAllowed = true;
    }
    if (action === 'saveService') {
        if (holdServiceSave) {
            await new Promise(resolve => { holdServiceSave.resume = resolve; });
            holdServiceSave = null;
        }
        reply.dashboard.services = [{id:'list1', name:data.name, profile:data.profile,
            domains:data.domains.split(/[,\s]+/), scope:'both'}];
        return {ok:true, service:structuredClone(reply.dashboard.services[0])};
    }
    if (action === 'saveManagedService') {
        const service = reply.dashboard.services.find(x => x.id === data.id);
        service.include = data.include ? data.include.split(/[\s,]+/) : [];
        service.exclude = data.exclude ? data.exclude.split(/[\s,]+/) : [];
        return {ok:true};
    }
    if (action === 'serviceEntries') {
        return {ok:true, id:data.id, domains:['large.example.net', 'second.example.net']};
    }
    if (action === 'disable') {
        reply.dashboard.settings.enabled = false;
    }
    if (action === 'tailnetRouting') {
        for (const [key, value] of Object.entries(data)) {
            reply.dashboard.settings['tailnet' + key[0].toUpperCase() + key.slice(1)] = value;
        }
    }
    if (action === 'settings' && settingsError) {
        return {ok:false, error:settingsError};
    }
    if (action === 'settings') {
        Object.assign(reply.dashboard.settings, data);
    }
    if (action === 'setSubscriptionAuto') reply.proxyCatalog.feeds[0].auto = data.auto;
    if (action === 'setSubscriptionTunnel') reply.proxyCatalog.subscriptionTunnel = {enabled:data.enabled,id:data.id};
    if (action === 'disableProxyNode' || action === 'enableProxyExit') {
        reply.proxyCatalog.nodes.find(x => x.id === data.id).disabled = action === 'disableProxyNode';
    }
    if (action === 'discoverDevices') {
        if (!reply.dashboard.devices.some(device => device.ipv4 === '10.0.0.30')) {
            reply.dashboard.devices.push({ipv4:'10.0.0.30', interface:'lan',
                name:'New console', mac:'02:00:00:00:00:30', stable:false, arpConfirmed:false, leaseProvider:'Dnsmasq DHCP'});
            reply.dashboard.devices.push({ipv4:'10.0.2.45', interface:'opt1',
                name:'Guest phone', mac:'02:00:00:00:00:45', stable:false, arpConfirmed:false, leaseProvider:'Dnsmasq DHCP'});
            reply.dashboard.devices.push({ipv4:'10.0.0.46', interface:'lan', name:'Changed reservation',
                mac:'02:00:00:00:00:46', stable:false, arpConfirmed:true, addressConflict:true, reservationIpv4:'10.0.0.16'});
            reply.dashboard.devices.push({ipv4:'10.0.0.31', currentIpv4:'10.0.0.31', interface:'lan',
                name:'Laptop', mac:'02:00:00:00:00:31', stable:false, leaseProvider:'Kea DHCPv4', macBindingSupported:true});
        }
    }
    if (action === 'deviceAvailability') {
        return {devices:reply.dashboard.devices.map(({interface:port, mac, online}) => ({interface:port, mac, online})),
            tailnetDevices:reply.dashboard.tailnetDevices.map(({ipv4, ipv6, online}) => ({ipv4, ipv6, online})),
            truncated:false, lanStatusAvailable:true, tailnetStatusAvailable:true};
    }
    return structuredClone(reply[action] || {ok:true});
};

const bv = (id) => document.getElementById('bv-'+id);
const wait = () => new Promise(resolve => setTimeout(resolve, 20));
const assert = (value, message) => { if (!value) throw Error(message); };
document.addEventListener('DOMContentLoaded', async () => {
  try {
    assert(bv('dashboard-status').hidden && bv('dashboard-detail').textContent === '',
        'Initial page must not show a saved-settings splash.');
    await wait();
    assert(!bv('dashboard-status').hidden && bv('dashboard-detail').textContent.includes('Log reference fixture.') &&
        !bv('dashboard-retry').hidden && bv('tunnels').hidden, 'Failed first load must hide default forms and show the error.');
    const sectionButton = section => document.querySelector('[data-bv-section="' + section + '"]');
    sectionButton('network').click();
    assert(bv('network-page').hidden, 'Navigation must never expose empty settings before a successful load.');
    sectionButton('system').click();
    await wait();
    assert(!bv('system-page').hidden && !bv('system-updates').hidden && bv('update-check').hidden &&
        bv('system-backups').hidden, 'Update status should remain available to an authorized read-only user.');
    recoveryAccess.canWriteUpdates = true;
    sectionButton('system').click();
    await wait();
    assert(!bv('update-check').hidden && !bv('update-check').disabled, 'Recovery must expose the authorized updater.');
    recoveryAccess.canManageUpdates = false;
    sectionButton('system').click();
    await wait();
    assert(bv('system-updates').hidden && !requests.some(row => row.method === 'POST'),
        'Recovery must hide unprivileged updates and opening the page must never write settings.');
    sectionButton('vpns').click();
    dashboardFailure = null;
    bv('dashboard-retry').click();
    await wait();
    assert(bv('dashboard-status').hidden && !bv('tunnels').hidden && !bv('tunnels').inert,
        'Retry must restore the selected page after a successful configuration read.');
    assert(bv('router-address').textContent === '(198.51.100.42)' &&
        bv('router-address').title === 'Router WAN public IP',
        'The dashboard title must show the router public IP when it is available.');
    dashboardFailure = {ok:true};
    window.blankvpnAvailabilityTick();
    await wait();
    assert(!bv('dashboard-status').hidden && bv('dashboard-detail').textContent.includes('incomplete dashboard') &&
        bv('tunnels').inert && bv('device-list').textContent.includes('<b>Device rule</b>'),
        'An incomplete refresh must preserve the last loaded settings and pause changes.');
    dashboardFailure = null;
    bv('dashboard-retry').click();
    await wait();
    requests.length = 0;
    sectionButton('network').click();
    assert(!bv('default-connection').hidden && bv('default-mode').value === 'disabled',
        'Local Network must show the saved Default Connection before device rules.');
    bv('default-mode').value = 'full';
    bv('default-mode').dispatchEvent(new Event('input', {bubbles:true}));
    bv('default-profile').value = 'vpn1';
    bv('default-kill').checked = true;
    bv('default-connection-form').requestSubmit();
    await wait();
    assert(requests.some(row => row.action === 'defaultConnection' && row.data.mode === 'full' &&
        row.data.profile === 'vpn1' && row.data.killSwitch === true),
        'Default Connection must save its selected base server and Kill Switch.');
    bv('default-mode').value = 'multi';
    bv('default-mode').dispatchEvent(new Event('input', {bubbles:true}));
    bv('default-connection-form').requestSubmit();
    await wait();
    assert(reply.dashboard.settings.defaultMode === 'multi' && bv('default-mode').value === 'multi',
        'A saved Multi-Path Default Connection must survive the router response.');
    bv('default-mode').value = 'disabled';
    bv('default-mode').dispatchEvent(new Event('input', {bubbles:true}));
    bv('default-connection-form').requestSubmit();
    await wait();
    sectionButton('vpns').click();
    bv('vpn-page-title').querySelector('[data-bv-choose-routing]').click();
    assert(!bv('network-page').hidden, 'VPN Choose routing must open Local Network.');
    sectionButton('proxies').click();
    bv('proxies').querySelector('[data-bv-choose-routing]').click();
    assert(!bv('network-page').hidden, 'Proxy Choose routing must open Local Network.');
    bv('device-list').closest('table').querySelector('[data-bv-mode-help="torrent"]').click();
    assert(bv('mode-help-dialog').open && bv('mode-help-detail').textContent.includes('Bypass and Multi-Path lists are ignored') &&
        bv('mode-help-detail').textContent.includes('public IPv6 is blocked'),
        'Torrent Mode help must explain that only the selected tunnel handles public traffic.');
    bv('close-mode-help').click();
    bv('device-list').closest('table').querySelector('[data-bv-mode-help="kill"]').click();
    assert(bv('mode-help-dialog').open && bv('mode-help-detail').textContent.includes('cannot fall back'),
        'Kill Switch help must explain its fail-closed behavior.');
    bv('close-mode-help').click();
    sectionButton('vpns').click();
    assert(bv('system-page').contains(bv('appearance')) &&
        !document.querySelector('.bv-hero').contains(bv('appearance')) && bv('system-page').hidden,
        'Theme must be located in System Settings.');
    sectionButton('system').click();
    assert(!bv('system-page').hidden && bv('appearance').value === 'system' &&
        bv('theme-shortcut').hidden, 'The original system theme must be the default.');
    assert(bv('device-list').textContent.includes('<b>Device rule</b>'), 'device name should remain literal text');
    assert(!bv('device-list').querySelector('b'), 'device name injected HTML');
    assert(bv('device-list').textContent.includes('10.0.0.21') &&
        bv('tailnet-device-list').textContent.includes('100.101.102.104') &&
        bv('tailnet-device-list').textContent.includes('Online'), 'LAN and Tailscale addresses must be shown in separate lists');
    bv('appearance').value = 'night';
    bv('appearance').dispatchEvent(new Event('change'));
    assert(getComputedStyle(document.getElementById('blankvpn')).colorScheme === 'dark', 'original dark theme did not apply');
    bv('appearance').value = 'day';
    bv('appearance').dispatchEvent(new Event('change'));
    assert(getComputedStyle(document.getElementById('blankvpn')).colorScheme === 'light', 'original light theme did not apply');
    bv('appearance').value = 'lookout';
    bv('appearance').dispatchEvent(new Event('change'));
    const themedRoot = document.getElementById('blankvpn');
    assert(themedRoot.dataset.appearance === 'lookout' && !bv('theme-shortcut').hidden &&
        !bv('system-page').hidden && localStorage.getItem('blankvpn-theme-v2') === 'lookout' &&
        getComputedStyle(themedRoot).colorScheme === 'light' &&
        getComputedStyle(document.querySelector('.bv-navigation')).display === 'flex',
        'Lookout must keep the open page and its navigation.');
    sectionButton('vpns').click();
    const providerControl = bv('provider').getBoundingClientRect();
    const applyControl = bv('provider-picker').querySelector('button[type="submit"]').getBoundingClientRect();
    const accountControl = bv('account').getBoundingClientRect();
    const signInControl = bv('inspect-account').getBoundingClientRect();
    const alignedIfAdjacent = (a, b) =>
        a.top >= b.bottom || b.top >= a.bottom || Math.abs(a.bottom - b.bottom) <= 2;
    assert(providerControl.width > 0 && accountControl.width > 0 &&
        alignedIfAdjacent(providerControl, applyControl) &&
        alignedIfAdjacent(accountControl, signInControl),
        'Lookout must align adjacent inputs and buttons.');
    assert(document.documentElement.scrollWidth <= window.innerWidth,
        'Lookout must not create page-level horizontal overflow.');
    for (const section of ['vpns', 'proxies', 'tor', 'groups', 'smart', 'network', 'tailscale', 'system']) {
        const button = sectionButton(section);
        button.click();
        const panel = section === 'vpns' ? bv('tunnels') :
            section === 'proxies' ? bv('proxies') :
            section === 'tor' ? bv('tor-page') :
            section === 'groups' ? bv('groups-page') :
            section === 'smart' ? bv('smart-page') :
            section === 'network' ? bv('network-page') :
            section === 'tailscale' ? bv('tailscale-page') : bv('system-page');
        assert(!panel.hidden && button.getAttribute('aria-pressed') === 'true',
            'Lookout must keep ' + section + ' available from navigation.');
        assert(document.documentElement.scrollWidth <= window.innerWidth + 1,
            'Lookout ' + section + ' must fit the viewport without sideways scrolling.');
        for (const scroll of panel.querySelectorAll('.bv-scroll')) {
            if (scroll.getBoundingClientRect().width > 0) {
                assert(scroll.scrollWidth <= scroll.clientWidth + 1,
                    'Lookout ' + section + ' must not require sideways scrolling.');
            }
        }
        if (section === 'vpns') {
            const surfaces = [...panel.querySelectorAll(':scope > .bv-panel')].map(item => getComputedStyle(item));
            assert(surfaces.length === 2 && surfaces.every(style =>
                style.borderTopWidth === '4px' && style.borderTopLeftRadius === '14px') &&
                surfaces[0].backgroundColor !== surfaces[1].backgroundColor &&
                getComputedStyle(bv('provider-picker')).borderTopWidth === '4px',
                'Lookout VPN Login must use distinct service, provider, and saved-server widgets.');
        }
        if (section === 'proxies') {
            const forms = ['proxy-import', 'subscription-form', 'subscription-tunnel-form']
                .map(id => bv(id).getBoundingClientRect());
            const firstControls = ['proxy-import-name', 'subscription-name', 'subscription-tunnel']
                .map(id => bv(id).getBoundingClientRect());
            assert(forms.every(rect => rect.width > 0) &&
                (window.innerWidth <= 1100 ||
                    (forms.every(rect => Math.abs(rect.top - forms[0].top) <= 2) &&
                    firstControls.every(rect => Math.abs(rect.bottom - firstControls[0].bottom) <= 2))),
                'Lookout Proxy forms and their first controls must align when space allows.');
            assert(forms.every((_, index) => getComputedStyle(
                ['proxy-import', 'subscription-form', 'subscription-tunnel-form'].map(id => bv(id))[index]
            ).borderTopWidth === '4px'),
                'Lookout Proxy Login forms must use the shared widget styling.');
        }
        if (section === 'tor') {
            const widgets = [...panel.querySelectorAll('.bv-tor-widget')];
            const surfaces = widgets.map(widget => getComputedStyle(widget));
            assert(widgets.length === 2 && widgets.every(widget => widget.getBoundingClientRect().width > 0) &&
                surfaces.every(style => style.borderTopWidth === '4px' && style.borderTopLeftRadius === '14px') &&
                surfaces[0].backgroundColor === surfaces[1].backgroundColor &&
                surfaces[0].borderTopColor === surfaces[1].borderTopColor &&
                surfaces[0].backgroundColor !== getComputedStyle(widgets[0].closest('.bv-panel:not(.bv-tor-widget)')).backgroundColor &&
                (widgets[0].getBoundingClientRect().top !== widgets[1].getBoundingClientRect().top ||
                    Math.abs(widgets[0].getBoundingClientRect().height - widgets[1].getBoundingClientRect().height) <= 2),
                'Lookout Local Wi-Fi and Tailscale Tor access must use matching blue widgets on the purple panel.');
        }
        if (section === 'groups') {
            const widgets = [...bv('group-form').querySelectorAll('.bv-group-columns > section')];
            const surfaces = widgets.map(widget => getComputedStyle(widget));
            assert(widgets.length === 3 && surfaces.every(style =>
                style.borderTopWidth === '4px' && style.borderTopLeftRadius === '14px') &&
                new Set(surfaces.map(style => style.backgroundColor)).size === 3 &&
                surfaces[2].backgroundColor === 'rgb(255, 247, 232)',
                'Lookout Group Lists must present VPN, proxy, and editor as shaped colored widgets.');
        }
        if (section === 'smart') {
            assert(getComputedStyle(panel).borderTopWidth === '4px' &&
                getComputedStyle(bv('service-form')).borderTopWidth === '4px' &&
                getComputedStyle(bv('service-form')).borderTopLeftRadius === '14px',
                'Lookout Multi-Path editor must use the same colored widget styling.');
        }
        if (section === 'network' || section === 'tailscale') {
            const table = section === 'network' ? bv('device-list').closest('table') :
                bv('tailnet-device-list').closest('table');
            const scroll = table.closest('.bv-scroll');
            assert(scroll.scrollWidth <= scroll.clientWidth + 1 && table.scrollWidth <= scroll.clientWidth + 1,
                'Lookout ' + section + ' devices must fit without sideways scrolling.');
            const nameCell = table.querySelector('tbody td[data-label="Device"]');
            const name = section === 'network' ? '<b>Device rule</b>' : 'Remote iPad';
            assert(nameCell?.querySelector('.bv-device-card-title')?.textContent === name &&
                getComputedStyle(nameCell, '::before').content === 'none' &&
                nameCell.querySelector('.bv-device-card-title').getBoundingClientRect().top <=
                    nameCell.getBoundingClientRect().top + 24,
                'Lookout ' + section + ' must show each device name as the card heading.');
            const routePanel = section === 'network' ? bv('local-routing') : bv('tailnet-coverage-panel');
            const deviceCard = nameCell.closest('tr');
            assert(getComputedStyle(routePanel).borderTopWidth === '4px' &&
                getComputedStyle(deviceCard).borderTopWidth === '4px' &&
                getComputedStyle(deviceCard).backgroundColor !== 'rgb(255, 255, 255)',
                'Lookout ' + section + ' must use colored routing and device widgets.');
            const amberPanel = section === 'network' ? bv('default-connection') : routePanel;
            assert(getComputedStyle(amberPanel).backgroundColor === 'rgb(255, 247, 232)' &&
                getComputedStyle(amberPanel).borderTopColor === 'rgb(184, 117, 34)',
                'Lookout ' + section + ' must include a contrasting amber widget.');
        }
        if (section === 'system') {
            const settingsWidget = panel.querySelector(':scope > .bv-panel');
            assert(getComputedStyle(settingsWidget).borderTopWidth === '4px' &&
                getComputedStyle(settingsWidget).borderTopLeftRadius === '14px',
                'Lookout System Settings must use colored widgets.');
        }
    }
    if (window.innerWidth > 1320 && document.documentElement.scrollHeight > window.innerHeight + 200) {
        window.scrollTo(0, 500);
        await wait();
        const navTop = document.querySelector('.bv-navigation').getBoundingClientRect().top;
        assert(navTop >= 0 && navTop <= 20, 'The Lookout sidebar must stay visible while the page scrolls.');
        window.scrollTo(0, 0);
    }
    const refreshCount = requests.filter(request => request.action === 'routerDns').length;
    bv('theme-shortcut').click();
    await wait();
    assert(!bv('system-page').hidden && sectionButton('system').getAttribute('aria-pressed') === 'true' &&
        requests.filter(request => request.action === 'routerDns').length > refreshCount &&
        bv('router-dns').textContent.includes('1.1.1.1') &&
        bv('router-dns').textContent.includes('ping 19 ms') &&
        sessionStorage.getItem('blankvpn-section-v1') === 'system',
        'Lookout Refresh must update DNS without leaving the open page.');
    bv('appearance').value = 'system';
    bv('appearance').dispatchEvent(new Event('change'));
    assert(themedRoot.dataset.appearance === 'system' && bv('theme-shortcut').hidden &&
        localStorage.getItem('blankvpn-theme-v2') === 'system',
        'The original system theme must remain available.');
    bv('appearance').value = 'day';
    bv('appearance').dispatchEvent(new Event('change'));
    sectionButton('vpns').click();
    assert(!bv('tunnels').hidden, 'Switching themes must preserve the working dashboard.');
    assert(!bv('tunnels').hidden && !bv('login-form').hidden && bv('register-form').hidden, 'login is not the starting page');
    assert(document.querySelector('[data-bv-section="vpns"]').textContent === 'VPN Login' &&
        bv('vpn-page-title').textContent.trim() === 'VPN Service (Choose routing)' &&
        bv('provider').labels[0].classList.contains('sr-only') &&
        bv('vpn-page-title').closest('section').contains(bv('register-form')) &&
        bv('vpn-page-title').closest('section').contains(bv('provider-server-form')) &&
        bv('saved-vpn-title').textContent === 'Saved VPN servers' &&
        bv('saved-vpn-title').closest('section').contains(bv('profile-list')) &&
        bv('saved-vpn-title').nextElementSibling.textContent.includes('Local Network or Tailscale Network'),
        'Adding and managing saved servers must appear in separate VPN Login sections.');
    assert([...document.querySelectorAll('.bv-navigation [data-bv-section]')].map(button => button.textContent.trim()).join(',') ===
        'VPN Login,Proxy Login,TOR Login,Group Lists,Multi-Path Settings,Local Network,Tailscale Network,System Settings' &&
        bv('routing-scope').hidden,
        'Navigation order and the separate Local and Tailscale pages must match the requested layout.');
    document.querySelector('[data-bv-section="tor"]').click();
    await wait();
    assert(!bv('tor-page').hidden && !bv('tor-client').checked && !bv('tor-host').checked &&
        requests.some(x => x.action === 'torStatus' && x.controller === 'service') &&
        requests.some(x => x.action === 'torStatus' && x.controller === 'update') &&
        bv('tor-update-versions').textContent.includes('os-tor 1.10'),
        'TOR Login must load its service and component versions independently.');
    bv('tor-update-check').click();
    await wait();
    assert(requests.some(x => x.controller === 'update' && x.action === 'torCheck') &&
        bv('tor-update-versions').textContent.includes('tor 0.4.9.18') &&
        !bv('tor-update-apply').disabled, 'Tor update checks must live on TOR Login.');
    bv('tor-update-apply').click();
    await wait();
    assert(requests.some(x => x.controller === 'update' && x.action === 'torApply') &&
        bv('tor-update-status').textContent.includes('updated'),
        'TOR Login must offer the isolated Tor update action.');
    bv('tor-client').click();
    bv('tor-exit-country').value = 'ca';
    bv('tor-save').click();
    await wait();
    assert(requests.some(x => x.action === 'setTorClient' && x.data.enabled === true && x.data.exitCountry === 'ca') &&
        bv('tor-client').checked && !bv('tor-host').checked && bv('tor-status').textContent.includes('100% bootstrapped'),
        'Enabling Tor routing must leave exit hosting off and show bootstrap progress.');
    assert(bv('tor-exit-country').value === 'ca', 'Tor exit country preference must survive a status refresh.');
    const statusChecks = requests.filter(x => x.action === 'torStatus').length;
    bv('tor-refresh').click();
    await wait();
    assert(requests.filter(x => x.action === 'torStatus').length > statusChecks,
        'TOR Login must allow a fresh bootstrap check without reloading the page.');
    bv('tor-check').click();
    await wait();
    assert(bv('tor-check-status').textContent.includes('198.51.100.25'), 'The Tor connection check must report the verified exit IP.');
    assert(bv('tor-lan-status').textContent === 'Enabled' &&
        bv('tor-lan-host').value === '192.0.2.1' && bv('tor-lan-port').value === '9050' &&
        bv('tor-lan-network').textContent.includes('192.0.2.0/24') &&
        bv('tor-tailnet-status').textContent.includes('tailnet only') &&
        bv('tor-tailnet-host').value === '100.64.0.42' && bv('tor-tailnet-port').value === '19050' &&
        bv('tor-internal-endpoint').textContent === '127.0.0.1:9050',
        'Tor browser setup must identify LAN, Tailscale and router-only SOCKS endpoints separately.');
    for (const network of ['lan', 'tailnet']) {
        const host = bv('tor-' + network + '-host');
        const port = bv('tor-' + network + '-port');
        const hostLabel = host.closest('label').getBoundingClientRect();
        const portLabel = port.closest('label').getBoundingClientRect();
        assert(Math.abs(hostLabel.top - portLabel.top) < 2 &&
            Math.abs(host.getBoundingClientRect().top - port.getBoundingClientRect().top) < 2 &&
            hostLabel.right <= portLabel.left + 2,
            'Tor ' + network + ' SOCKS5 host and port labels must align with their values directly below.');
    }
    assert(!bv('tor-lan-enable') && !bv('tor-lan-save') &&
        !requests.some(x => x.action === 'setTorLanAccess'),
        'One Tor switch must control LAN and Tailscale SOCKS access.');
    document.querySelector('[data-bv-section="groups"]').click();
    await wait();
    assert(![...document.querySelectorAll('#bv-group-vpn-list [data-group-choice], #bv-group-proxy-list [data-group-choice]')]
        .some(item => item.value === 'proxy-tor-node'),
        'Tor must remain an independent route outside Group Lists.');
    document.querySelector('[data-bv-section="tor"]').click();
    await wait();
    assert(!bv('tor-page').hidden && bv('tor-host').closest('[data-bv-panel]').id === 'bv-tor-page',
        'Tor exit hosting must remain on TOR Login.');
    bv('tor-host').click();
    assert(!bv('tor-host-fields').hidden, 'Exit hosting settings must be visible only when selected.');
    bv('tor-nickname').value = 'TestExit';
    bv('tor-contact').value = 'operator@example.test';
    bv('tor-address').value = '198.51.100.5';
    bv('tor-acknowledged').click();
    bv('tor-host-save').click();
    await wait();
    assert(requests.some(x => x.action === 'setTorHost' && x.data.enabled === true && x.data.acknowledged === true) &&
        bv('tor-client').checked && bv('tor-host').checked &&
        bv('tor-host-activity').textContent.includes('not confirmed'),
        'Exit hosting must be independent from Tor client routing and report reachability honestly.');
    bv('tor-host').click();
    bv('tor-host-save').click();
    await wait();
    bv('tor-client').click();
    bv('tor-save').click();
    await wait();
    assert(bv('tor-lan-status').textContent === 'Disabled' &&
        bv('tor-tailnet-status').textContent === 'Disabled',
        'Disabling Tor must close both network SOCKS endpoints.');
    assert(!requests.some(x => x.action === 'relays'), 'server list loaded before sign-in');
    assert(getComputedStyle(bv('appearance')).backgroundImage === 'none', 'host select decoration was not suppressed');
    document.querySelector('[data-bv-section="groups"]').click();
    assert(!bv('groups-page').hidden && document.querySelector('[data-bv-section="groups"]').textContent === 'Group Lists' &&
        bv('groups-title').textContent === 'Group Lists' && bv('group-vpn-list') && bv('group-proxy-list') && bv('saved-groups'),
        'The Group Lists tab must open with VPN, proxy, and saved-list columns.');
    const groupColumns = getComputedStyle(bv('group-vpn-list').parentElement.parentElement).gridTemplateColumns.split(' ').length;
    assert(groupColumns === (innerWidth > 900 ? 3 : 1), 'Groups must use three columns on wide screens and stack on narrow screens.');
    await wait();
    const originalGroupProfiles = structuredClone(reply.dashboard.profiles);
    reply.dashboard.profiles.push(
        {id:'proton-group', name:'Proton Netherlands', provider:'proton', kind:'wireguard'},
        {id:'mysterium-group', name:'Mysterium Montreal', provider:'mysterium', kind:'proxy', node:'myst-node'},
        {id:'nord-group', name:'Nord Chicago', provider:'nord', kind:'proxy', node:'nord-node'},
        {id:'generic-proxy-group', name:'Generic proxy', kind:'proxy', node:'generic-node'}
    );
    bv('dashboard-retry').click();
    await wait();
    const vpnGroupIds = [...bv('group-vpn-list').querySelectorAll('[data-group-choice]')].map(item => item.value);
    const proxyGroupIds = [...bv('group-proxy-list').querySelectorAll('[data-group-choice]')].map(item => item.value);
    assert(['vpn1', 'proton-group', 'mysterium-group', 'nord-group'].every(id => vpnGroupIds.includes(id)) &&
        !vpnGroupIds.includes('generic-proxy-group') &&
        ['proxy-proxy-1', 'generic-proxy-group'].every(id => proxyGroupIds.includes(id)) &&
        !proxyGroupIds.includes('proton-group') && !proxyGroupIds.includes('mysterium-group') &&
        !proxyGroupIds.includes('nord-group'),
        'Group Lists must classify Proton, Mysterium and Nord with VPN Login, including proxy-backed VPNs.');
    const groupChoiceLabel = (list, id) => list.querySelector('[data-group-choice][value="' + id + '"]').parentElement.textContent.trim();
    assert(groupChoiceLabel(bv('group-vpn-list'), 'vpn1') === 'Canada (Mullvad)' &&
        groupChoiceLabel(bv('group-vpn-list'), 'proton-group') === 'Proton Netherlands (Proton VPN)' &&
        groupChoiceLabel(bv('group-vpn-list'), 'mysterium-group') === 'Mysterium Montreal (Mysterium VPN)' &&
        groupChoiceLabel(bv('group-vpn-list'), 'nord-group') === 'Nord Chicago (NordVPN)' &&
        groupChoiceLabel(bv('group-proxy-list'), 'proxy-proxy-1') === 'Example proxy',
        'Group Lists must identify each VPN company without changing proxy labels.');
    const servicesBeforeAssignedGroup = structuredClone(reply.dashboard.services);
    reply.dashboard.services.push({id:'assigned-myst-service', name:'Assigned Mysterium',
        profile:'mysterium-group', scope:'both', domains:['myst.example']});
    bv('dashboard-retry').click();
    await wait();
    assert([...bv('group-vpn-list').querySelectorAll('[data-group-choice]')].some(choice =>
        choice.value === 'mysterium-group'),
        'A Mysterium server already assigned to Multi-Path must still be available for a group.');
    reply.dashboard.services = servicesBeforeAssignedGroup;
    reply.dashboard.profiles = originalGroupProfiles;
    bv('dashboard-retry').click();
    await wait();
    const groupVpn = bv('group-vpn-list').querySelector('[data-group-choice][value="vpn1"]');
    const groupProxy = bv('group-proxy-list').querySelector('[data-group-choice][value="proxy-proxy-1"]');
    assert(groupVpn && groupProxy, 'Groups must load selectable saved VPN and proxy servers.');
    groupVpn.checked = true;
    groupProxy.checked = true;
    bv('group-add').click();
    assert([...bv('group-members').children].map(row => row.firstElementChild.textContent).join(',') ===
        'Canada (Mullvad),Example proxy', 'Selected servers must appear in the group in their chosen order.');
    bv('group-name').value = 'Test failover';
    bv('group-name').dispatchEvent(new Event('input'));
    bv('group-form').requestSubmit(bv('group-save'));
    await wait();
    assert(requests.some(x => x.action === 'saveGroup' && x.data.name === 'Test failover' &&
        JSON.parse(x.data.members).join(',') === 'vpn1,proxy-proxy-1'),
        'Saving a group must persist its selected servers in order.');
    const savedGroup = reply.dashboard.groups.find(group => group.name === 'Test failover');
    assert(savedGroup && bv('saved-groups').textContent.includes('Test failover') &&
        bv('saved-groups').textContent.includes('Canada (Mullvad) → Example proxy') &&
        bv('group-save-status').textContent.includes('available in routing') &&
        [...bv('network-profile').options].some(option => option.value === savedGroup.id) &&
        bv('group-editor-title').textContent === 'Edit Group' && bv('group-name').value === 'Test failover' &&
        bv('group-members').children.length === 2,
        'A saved group must remain in the editor, appear in Groups, and enter routing selections immediately.');
    const appearanceBeforeSavedWidget = bv('appearance').value;
    bv('appearance').value = 'lookout';
    bv('appearance').dispatchEvent(new Event('change'));
    const savedWidget = bv('saved-groups').querySelector('.bv-group-saved');
    assert(savedWidget && getComputedStyle(savedWidget).borderTopWidth === '4px' &&
        getComputedStyle(savedWidget).borderTopLeftRadius === '14px' &&
        getComputedStyle(savedWidget).backgroundColor !== 'rgba(0, 0, 0, 0)',
        'Lookout saved groups must be shaped widgets with their own background.');
    bv('appearance').value = appearanceBeforeSavedWidget;
    bv('appearance').dispatchEvent(new Event('change'));
    assert(!bv('profile-list').textContent.includes('Test failover') &&
        !bv('proxy-list').textContent.includes('Test failover'),
        'Groups must stay out of VPN Login and Proxy Login server lists.');
    const groupTest = bv('saved-groups').querySelector('[aria-label="Test Test failover"]');
    const firstGroupTestStart = requests.length;
    groupTest.click();
    await wait();
    assert(requests.slice(firstGroupTestStart).filter(x => ['testExit', 'testProxyNode'].includes(x.action))
        .map(x => x.action + ':' + x.data.id).join(',') === 'testExit:vpn1' &&
        bv('saved-groups').querySelector('.bv-service-ping').textContent === 'Canada · 45.2 ms',
        'Group Test must stop at the first working server.');
    const groupTestStart = requests.length;
    exitTestError = 'First server failed';
    proxyTestSuccess = true;
    groupTest.click();
    await wait();
    assert(requests.slice(groupTestStart).filter(x => ['testExit', 'testProxyNode'].includes(x.action))
        .map(x => x.action + ':' + x.data.id).join(',') === 'testExit:vpn1,testProxyNode:proxy-1' &&
        bv('saved-groups').querySelector('.bv-service-ping').textContent === 'Example proxy · 18.6 ms',
        'Group Test must continue in order after a failed first server and show the working server.');
    proxyTestSuccess = false;
    groupTest.click();
    await wait();
    assert(bv('saved-groups').querySelector('.bv-service-ping').textContent === 'Fail',
        'Group Test must show Fail after every member fails.');
    exitTestError = null;
    bv('group-form').requestSubmit(bv('group-save'));
    await wait();
    assert(reply.dashboard.groups.filter(group => group.name === 'Test failover').length === 1 &&
        requests.filter(x => x.action === 'saveGroup').at(-1).data.id === savedGroup.id &&
        bv('saved-groups').textContent.includes('Test failover') && bv('group-members').children.length === 2,
        'Saving again must update the same group and keep its members visible.');
    document.querySelector('[data-bv-section="network"]').click();
    assert(!bv('network-page').hidden && !bv('local-routing').hidden && bv('tailnet-coverage-panel').hidden &&
        !bv('lan-devices').hidden && bv('tailnet-devices').hidden && bv('tailscale-page').hidden &&
        !document.getElementById('bv-settings-title') && !document.getElementById('bv-local-dashboard-address') &&
        !bv('tunnels').textContent.includes('NymVPN') && !bv('tunnels').textContent.includes('Orchid'),
        'Local Network must show only the local routing controls and device list.');
    document.querySelector('[data-bv-section="tailscale"]').click();
    const tailscaleGuide = bv('tailscale-page').querySelector('details');
    assert(!bv('network-page').hidden && bv('local-routing').hidden && !bv('tailnet-coverage-panel').hidden &&
        bv('lan-devices').hidden && !bv('tailnet-devices').hidden && !bv('tailscale-page').hidden &&
        !tailscaleGuide.open &&
        (bv('tailscale-page').compareDocumentPosition(bv('network-page')) & Node.DOCUMENT_POSITION_FOLLOWING) &&
        bv('tailscale-page').querySelectorAll(':scope > .bv-panel').length === 1 &&
        bv('tailscale-title').closest('.bv-panel').contains(bv('tailnet-address-row')) &&
        bv('tailscale-title').closest('.bv-panel').contains(tailscaleGuide) &&
        (bv('tailnet-address-row').compareDocumentPosition(bv('tailnet-coverage-panel')) & Node.DOCUMENT_POSITION_FOLLOWING) &&
        (bv('tailnet-coverage-panel').compareDocumentPosition(bv('tailnet-devices')) & Node.DOCUMENT_POSITION_FOLLOWING) &&
        getComputedStyle(tailscaleGuide.querySelector('summary')).textDecorationLine.includes('underline'),
        'Tailscale Network must show its heading and addresses before routing, peers, and the underlined closed guide.');
    document.querySelector('[data-bv-section="network"]').click();
    assert([...bv('device-list').querySelector('[aria-label="Edit <b>Device rule</b>"]').closest('tr').querySelector('.bv-device-server').options]
        .some(option => option.value === savedGroup.id),
        'A saved group must be selectable for a local device routing rule.');
    const expectedDeviceColumns = 'Device,Address,Availability,Server,Routing,Torrent Mode,Kill Switch,Settings';
    for (const table of [bv('device-list'), bv('tailnet-device-list')]) {
        assert([...table.closest('table').tHead.rows[0].cells].map(column => column.textContent.trim().replace(/ [↑↓]$/, '')).join(',') ===
            expectedDeviceColumns, 'Local and Tailscale device tables must share the requested columns.');
    }
    if (window.innerWidth >= 768) {
        const tables = [bv('device-list'), bv('tailnet-device-list')].map(body => body.closest('table'));
        const widths = (table) => [...table.tHead.rows[0].cells].map(cell => cell.getBoundingClientRect().width);
        const alignment = (table) => {
            const heading = table.tHead.rows[0].cells[7].querySelector('.bv-device-settings-head > span').getBoundingClientRect();
            const controls = table.tBodies[0].querySelector('.bv-device-edit-actions').getBoundingClientRect();
            return (heading.left + heading.right) / 2 - (controls.left + controls.right) / 2;
        };
        const localWidths = widths(tables[0]);
        assert(Math.abs(alignment(tables[0])) < 4, 'Local Settings alignment delta: ' + alignment(tables[0]));
        sectionButton('tailscale').click();
        const tailWidths = widths(tables[1]);
        assert(Math.abs(alignment(tables[1])) < 4, 'Tailscale Settings alignment delta: ' + alignment(tables[1]));
        for (let column = 0; column < 8; column++) {
            assert(Math.abs(localWidths[column] - tailWidths[column]) < 1,
            'Local and Tailscale device columns must use the same widths.');
        }
        sectionButton('network').click();
    }
    const initialRule = bv('device-list').querySelector('[aria-label="Edit <b>Device rule</b>"]').closest('tr');
    for (const table of [bv('device-list'), bv('tailnet-device-list')]) {
        const choices = [...table.querySelector('.bv-device-server').options];
        assert(choices[0]?.textContent === 'Local ISP (No VPN or Proxy)' &&
            choices[1]?.textContent === 'Block internet' &&
            !choices.some(option => option.textContent === 'Choose a server'),
        'Local and Tailscale server menus must begin with one Local ISP choice, then Block internet.');
        assert([...table.closest('table').tHead.rows[0].cells].slice(0, 7)
            .map(cell => cell.textContent.trim().replace(/\s*↑$/, '')).join('|') ===
            'Device|Address|Availability|Server|Routing|Torrent Mode|Kill Switch' &&
            table.rows[0].cells[5].dataset.label === 'Torrent Mode' &&
            table.rows[0].cells[6].dataset.label === 'Kill Switch',
        'Local and Tailscale device columns must align with their settings.');
        if (window.innerWidth >= 768) {
            for (const column of [2, 5, 6]) {
                assert(getComputedStyle(table.closest('table').tHead.rows[0].cells[column]).textAlign === 'center' &&
                    getComputedStyle(table.rows[0].cells[column]).textAlign === 'center',
                'Local and Tailscale checkbox headings must sit over their controls.');
            }
        }
    }
    assert(initialRule.cells[3].querySelector('select[aria-label="Server for <b>Device rule</b>"]') &&
        initialRule.cells[6].querySelector('input[type="checkbox"][aria-label="Kill Switch for <b>Device rule</b>"]') &&
        initialRule.cells[5].querySelector('input[type="checkbox"][aria-label="Torrent Mode for <b>Device rule</b>"]') &&
        [...initialRule.cells[7].querySelectorAll('button')].slice(0, 3).map(control => control.textContent).join(',') ===
            'Save,Edit,Cancel' && !bv('device-list').textContent.includes('Select'),
        'Device rows need an inline server selector and compact Save, Edit, Cancel actions.');
    initialRule.querySelector('[aria-label="Pin <b>Device rule</b>"]').click();
    await wait();
    bv('refresh').click();
    await wait();
    assert(reply.dashboard.settings.devicePins.includes('lan/02:00:00:00:00:20') &&
        bv('device-list').querySelector('[aria-label="Unpin <b>Device rule</b>"]') &&
        requests.some(request => request.action === 'setDevicePins' &&
            request.data.pins.includes('lan/02:00:00:00:00:20')),
    'Pinned devices must be saved to router configuration and survive dashboard refresh.');
    const disconnectedIpad = bv('device-list').querySelector('[aria-label="Edit Test iPad"]').closest('tr');
    assert(disconnectedIpad.cells[0].querySelector('.bv-offline')?.textContent === 'Offline' &&
        disconnectedIpad.querySelector('[aria-label="Edit Test iPad"]') &&
        disconnectedIpad.classList.contains('bv-offline-divider'),
        'A discovered but unassigned offline LAN device must stay visible and selectable.');
    const lanIpadSelect = disconnectedIpad.querySelector('[aria-label="Edit Test iPad"]');
    lanIpadSelect.focus();
    reply.dashboard.devices.find(device => device.name === 'Test iPad').online = true;
    window.blankvpnAvailabilityTick();
    await wait();
    assert(disconnectedIpad.isConnected && document.activeElement === lanIpadSelect &&
        !disconnectedIpad.cells[0].querySelector('.bv-offline') && disconnectedIpad.cells[2].textContent === 'Online' &&
        !disconnectedIpad.classList.contains('bv-offline-divider'),
        'A LAN device coming online must update without rebuilding the focused row.');
    reply.dashboard.devices.find(device => device.name === 'Test iPad').online = false;
    window.blankvpnAvailabilityTick();
    await wait();
    assert(disconnectedIpad.cells[0].querySelector('.bv-offline')?.textContent === 'Offline' &&
        disconnectedIpad.cells[2].textContent === 'Offline' &&
        disconnectedIpad.classList.contains('bv-offline-divider'),
        'A LAN device going offline must update without a manual refresh.');
    bv('routing-scope').value = 'tailscale';
    bv('routing-scope').dispatchEvent(new Event('change'));
    const ipadSelect = bv('tailnet-device-list').querySelector('[aria-label="Edit Remote iPad"]');
    const ipadRow = ipadSelect.closest('tr');
    ipadSelect.focus();
    reply.dashboard.tailnetDevices[0].online = false;
    window.blankvpnAvailabilityTick();
    await wait();
    assert(requests.some(x => x.action === 'deviceAvailability') && ipadRow.isConnected &&
        document.activeElement === ipadSelect && ipadRow.cells[2].textContent === 'Offline' &&
        ipadRow.cells[0].querySelector('.bv-offline')?.textContent === 'Offline' &&
        bv('observed').textContent.endsWith('0 online'),
        'A focused device row must update from Online to Offline without losing its controls or focus.');
    ipadSelect.click();
    assert(!bv('assignment').hidden, 'An offline Tailscale device must remain editable.');
    bv('close-assignment').click();
    reply.dashboard.tailnetDevices[0].online = true;
    window.blankvpnAvailabilityTick();
    await wait();
    assert(ipadRow.cells[2].textContent === 'Online' && !ipadRow.cells[0].querySelector('.bv-offline') &&
        bv('observed').textContent.endsWith('1 online'),
        'Availability polling must restore Online after the peer reconnects.');
    reply.dashboard.tailnetDevices.push({kind:'tailnet', name:'Online peer', ipv4:'100.101.102.105',
        ipv6:['fd7a:115c:a1e0::105'], online:true});
    reply.dashboard.tailnetDevices[0].online = false;
    bv('refresh').click();
    await wait();
    const splitPeer = bv('tailnet-device-list').querySelector('[data-device-key="tailnet/100.101.102.104"]');
    assert(splitPeer.classList.contains('bv-offline-divider') &&
        splitPeer.previousElementSibling?.cells[2].textContent === 'Online',
        'The Tailscale table needs the same blue online/offline divider as Local.');
    reply.dashboard.tailnetDevices.pop();
    reply.dashboard.tailnetDevices[0].online = true;
    bv('refresh').click();
    await wait();
    bv('routing-scope').value = 'local';
    bv('routing-scope').dispatchEvent(new Event('change'));
    const ports = bv('managed').querySelectorAll('input');
    const checked = ports[0].closest('label');
    assert(getComputedStyle(checked).color === 'rgb(21, 79, 154)' &&
        getComputedStyle(checked).backgroundColor === 'rgb(230, 240, 255)', 'day interface highlight lost contrast');
    bv('save-routing').focus();
    assert(getComputedStyle(bv('save-routing')).backgroundColor === 'rgb(28, 95, 189)', 'host theme overrode the focused day button');
    bv('appearance').value = 'night';
    bv('appearance').dispatchEvent(new Event('change'));
    assert(getComputedStyle(checked).color === 'rgb(220, 233, 255)' &&
        getComputedStyle(checked).backgroundColor === 'rgb(25, 58, 96)' &&
        getComputedStyle(bv('save-routing')).color === 'rgb(12, 32, 64)', 'night controls lost contrast');
    const luminance = (value) => {
        const rgb = value.startsWith('#')
            ? [1, 3, 5].map((index) => parseInt(value.slice(index, index + 2), 16))
            : value.match(/\d+/g).slice(0, 3).map(Number);
        const channels = rgb.map((channel) => {
            const unit = channel / 255;
            return unit <= 0.04045 ? unit / 12.92 : ((unit + 0.055) / 1.055) ** 2.4;
        });
        return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
    };
    const contrast = (foreground, background) => {
        const [lighter, darker] = [luminance(foreground), luminance(background)].sort((a, b) => b - a);
        return (lighter + 0.05) / (darker + 0.05);
    };
    const sample = (className, result = '') => {
        const element = document.createElement('span');
        element.className = className;
        if (result) element.dataset.result = result;
        document.getElementById('blankvpn').append(element);
        return element;
    };
    const warning = sample('alert alert-warning');
    const failure = sample('bv-service-ping', 'fail');
    const danger = sample('text-danger');
    const nightRoot = getComputedStyle(document.getElementById('blankvpn'));
    const nightWarning = getComputedStyle(warning);
    const nightFailure = getComputedStyle(failure);
    const nightDanger = getComputedStyle(danger);
    assert(contrast(nightRoot.color, nightRoot.backgroundColor) >= 7 &&
        contrast(nightWarning.color, nightWarning.backgroundColor) >= 4.5 &&
        contrast(nightFailure.color, nightRoot.getPropertyValue('--bv-surface').trim()) >= 4.5 &&
        contrast(nightDanger.color, nightRoot.getPropertyValue('--bv-surface').trim()) >= 4.5 &&
        contrast(nightRoot.getPropertyValue('--bv-control-line').trim(),
            nightRoot.getPropertyValue('--bv-surface').trim()) >= 3,
        'Night text, warning, or failure colors are not readable.');
    warning.remove();
    failure.remove();
    danger.remove();
    bv('appearance').value = 'day';
    bv('appearance').dispatchEvent(new Event('change'));
    assert(ports.length === 3 && ports[0].value === 'lan' && ports[0].parentElement.textContent.includes('igc0') &&
        bv('managed').textContent.includes('vlan02'), 'Ethernet ports and VLANs should be listed with the main port first');
    bv('device-list').querySelector('[aria-label="Edit <b>Device rule</b>"]').click();
    assert(bv('ip').value === '10.0.0.20' && bv('interface').value === 'lan', 'saved rule did not populate');
    bv('mode').value = 'full';
    bv('profile').value = 'vpn1';
    bv('profile').dispatchEvent(new Event('change'));
    bv('assign-form').requestSubmit(bv('assign-form').querySelector('button[type=submit]'));
    await wait();
    assert(requests.some(x => x.action === 'assign' && x.method === 'POST' && x.data.profile === 'vpn1' &&
        x.data.failure === 'block' && x.data.killSwitch === true && x.data.onDemand === true && x.data.bindMac === false),
        'Legacy reservation rules must keep their identity and default to On Demand.');
    assert(bv('assignment').hidden, 'successful assignment did not close');
    bv('add-device').click();
    bv('device-kind').value = 'tailnet';
    bv('device-kind').dispatchEvent(new Event('change'));
    bv('mode').value = 'blocked';
    bv('mode').dispatchEvent(new Event('change'));
    assert(bv('ipv6').required && bv('profile-field').hidden && bv('mac-field').hidden &&
        bv('route-note').textContent.includes('router Tor proxy access are blocked'),
        'Tailscale Block Internet must hide server fields and explain proxy blocking.');
    bv('close-assignment').click();
    assert(!bv('device-list').textContent.includes('Connections') && !bv('connections'),
        'Connection inspection must be removed from Network Settings.');
    document.querySelector('[data-bv-section="vpns"]').click();
    assert(!bv('tunnels').hidden && bv('register-form').hidden, 'VPN login did not open');
    bv('account').value = '1234567890123456';
    assert(document.getElementById('blankvpn').lang === 'fr-FR' && bv('inspect-account').textContent === 'Connexion',
        'The dashboard must apply the OPNsense locale to sign-in controls.');
    bv('save-login').checked = true;
    bv('inspect-account').click();
    await wait();
    assert(bv('account-status').textContent.includes('1 of 5') && bv('login-form').hidden &&
        !bv('register-form').hidden, 'successful sign-in did not switch to server selection');
    assert(requests.some(x => x.action === 'account' && x.data.saveLogin === true) &&
        bv('account-status').textContent.includes('Login saved'), 'saved login did not round-trip');
    reply.dashboard.mullvadSignedIn = false;
    bv('refresh').click();
    await wait();
    assert(requests.some(x => x.action === 'restoreMullvad' && !Object.hasOwn(x.data, 'account')) &&
        !bv('register-form').hidden, 'saved login did not restore the server picker');
    assert(bv('relay').options.length === 4 && bv('relay').options[2].disabled, 'server availability not enforced');
    assert(!bv('mullvad-batches') && !bv('relay-list') && bv('profile-list').rows.length === 1,
        'Mullvad must list configured tunnels and offer individual server selection.');
    bv('country').value = 'Canada';
    bv('country').dispatchEvent(new Event('change'));
    assert(bv('relay').options.length === 3 && bv('relay').options[2].disabled,
        'The country filter must keep the individual server picker usable.');
    bv('relay').value = 'ca-test-wg-001';
    bv('relay').dispatchEvent(new Event('change'));
    assert(bv('relay-choice').textContent.includes('Canada') && bv('register').disabled &&
        bv('register').textContent === 'Already added', 'an already saved server must show Already added');
    bv('test-relay').click();
    await wait();
    assert(bv('relay-test').textContent.includes('12.345 ms') &&
        requests.some(x => x.action === 'testRelay' && x.data.relay === 'ca-test-wg-001'), 'per-relay ping missing');
    const vpnRow = bv('profile-list').rows[0];
    const vpnTest = vpnRow.querySelector('[data-test-key]');
    const vpnStatus = (id) => bv('profile-list').querySelector('[data-vpn-status="' + id + '"]')?.textContent;
    const vpnPing = vpnRow.querySelector('[data-test-result]');
    assert(vpnTest.textContent === 'Test' && vpnStatus('vpn1') === 'Standby' &&
        bv('profile-list').closest('table').tHead.rows[0].cells[3].textContent === 'Status' &&
        bv('profile-list').closest('table').tHead.rows[0].cells[4].textContent === 'Port' &&
        bv('profile-list').closest('table').tHead.rows[0].cells[5].textContent === 'Test result' &&
        vpnRow.cells[4].textContent.includes('51820') &&
        vpnPing.closest('td') !== vpnTest.closest('td') && vpnPing.firstElementChild.textContent === '',
        'The VPN result column must be separate from Test and empty before testing.');
    const geometry = (row) => [row, ...row.cells, row.querySelector('[data-test-key]')].map((element) => {
        const {x, y, width, height} = element.getBoundingClientRect();
        // Keyboard focus may scroll an offscreen control into view; compare document geometry.
        return [x + window.scrollX, y + window.scrollY, width, height];
    });
    const steady = (row, before) => geometry(row).every((rect, index) =>
        rect.every((value, dimension) => Math.abs(value - before[index][dimension]) < .5));
    const textFitsOnOneLine = (element) => {
        const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
        const range = document.createRange();
        for (let node = walker.nextNode(); node; node = walker.nextNode()) {
            if (node.textContent.trim()) {
                range.selectNodeContents(node);
                const lines = [...range.getClientRects()].filter((rect) => rect.width > 0);
                const cell = element.getBoundingClientRect();
                return lines.length === 1 && lines[0].left >= cell.left - 1 && lines[0].right <= cell.right + 1;
            }
        }
        return false;
    };
    const checkServerLayout = (row, name, status) => {
        const table = row.closest('table');
        const tableBounds = table.getBoundingClientRect();
        const frame = table.parentElement.getBoundingClientRect();
        const actions = row.querySelector('[data-test-key]').closest('td');
        const buttons = [...actions.querySelectorAll('button')].map(button => button.getBoundingClientRect());
        assert(tableBounds.width <= frame.width + 1 &&
            buttons.every(button => button.width > 0 && button.left >= frame.left - 1 && button.right <= frame.right + 1),
            name + ' must fit the available space with all actions visible.');
        if (status) {
            assert(textFitsOnOneLine(status), 'VPN status must stay on a single line.');
        }
        const presentation = getComputedStyle(table).display;
        if (presentation === 'table') {
            const alignment = getComputedStyle(row.cells[1]).textAlign;
            assert(['left', 'start'].includes(alignment),
                name + ' must align server names with their desktop table heading.');
            assert(buttons.every(button => Math.abs(button.top - buttons[0].top) < 1),
                name + ' must keep its desktop actions in one row.');
            const identityStyle = getComputedStyle(row.cells[1]);
            const detailStyle = getComputedStyle(row.querySelector('small'));
            const expectedContent = parseFloat(identityStyle.lineHeight) + parseFloat(detailStyle.lineHeight) +
                parseFloat(detailStyle.marginTop);
            const expectedHeight = Math.max(buttons[0].height, expectedContent) +
                parseFloat(identityStyle.paddingTop) + parseFloat(identityStyle.paddingBottom);
            assert(row.getBoundingClientRect().height <= expectedHeight + 4,
                name + ' must keep its desktop row compact (' +
                Math.round(row.getBoundingClientRect().height) + 'px, expected up to ' + Math.ceil(expectedHeight + 4) + 'px).');
        } else {
            const identity = row.cells[1].getBoundingClientRect();
            assert(presentation !== 'table' && buttons[0].top >= identity.bottom - 1,
                name + ' must stack its details and actions when the available space is narrow.');
        }
        if (name === 'Proxy servers') {
            assert(buttons.every(button => Math.abs(button.top - buttons[0].top) < 1),
                'Proxy Test, Edit, and Remove must stay on one line at every viewport.');
        }
    };
    checkServerLayout(vpnRow, 'Saved VPN servers', vpnRow.querySelector('[data-vpn-status]'));
    const beforeVpn = geometry(vpnRow);
    vpnTest.click();
    assert(vpnTest.disabled && vpnPing.firstElementChild.textContent === 'Testing…' && steady(vpnRow, beforeVpn),
        'Starting the VPN test must preserve the layout.');
    await wait();
    assert(vpnStatus('vpn1') === 'Ready' && vpnPing.firstElementChild.textContent === '45.2 ms' && steady(vpnRow, beforeVpn),
        'The VPN ping result must preserve layout and set Ready status.');
    const editMullvad = (name) => bv('profile-list').querySelector('[aria-label="Edit name and WireGuard port for ' + name + '"]');
    editMullvad('Canada').click();
    const vpnName = bv('profile-list').querySelector('.bv-name-editor');
    vpnName.querySelector('input').value = 'Canada home';
    vpnName.requestSubmit(vpnName.querySelector('button[type=submit]'));
    await wait();
    assert(requests.some(x => x.action === 'renameProfile' && x.data.id === 'vpn1' && x.data.name === 'Canada home') &&
        bv('profile-list').textContent.includes('Canada home') &&
        bv('profile-list').querySelector('[data-test-result]').textContent.includes('45.2 ms'), 'VPN rename lost the row or its result');
    exitTestError = 'The HTTPS test did not complete through the tunnel. '.repeat(14);
    const renamedVpn = bv('profile-list').rows[0];
    const renamedGeometry = geometry(renamedVpn);
    renamedVpn.querySelector('[data-test-key]').click();
    await wait();
    const vpnError = renamedVpn.querySelector('.bv-ping-error');
    assert(vpnStatus('vpn1') === 'Error' && !vpnError.hidden && vpnError.title === exitTestError &&
        steady(renamedVpn, renamedGeometry), 'A long error must stay in the Ping column without expanding the VPN row.');
    vpnError.click();
    assert(bv('ping-dialog').open && bv('ping-dialog-detail').textContent === exitTestError,
        'The Ping result must retain the complete error details.');
    bv('close-ping-dialog').click();
    assert(!bv('ping-dialog').open, 'The route details Close button must dismiss its modal.');
    renamedVpn.querySelector('.bv-test-dismiss').click();
    assert(vpnError.hidden && renamedVpn.querySelector('[data-test-result] span').textContent === '' &&
        vpnStatus('vpn1') === 'Error' && steady(renamedVpn, renamedGeometry),
        'Dismissing the error details must preserve the server status and layout. ' +
        JSON.stringify({hidden:vpnError.hidden, status:vpnStatus('vpn1'), before:renamedGeometry, after:geometry(renamedVpn)}));
    reply.dashboard.profiles[0].provider = 'mullvad';
    reply.dashboard.profiles[0].reachability = 'router probe succeeded';
    reply.dashboard.profiles[0].checkedAt = Math.floor(Date.now() / 1000) + 10;
    bv('refresh').click();
    await wait();
    assert(vpnStatus('vpn1') === 'Ready' && !bv('profile-list').querySelector('.bv-ping-error:not([hidden])'),
        'A newer protected background probe must clear an old Mullvad Ping failure.');
    reply.dashboard.profiles[0].reachability = 'unverified or stale';
    delete reply.dashboard.profiles[0].checkedAt;
    bv('profile-list').querySelector('[data-test-key]').click();
    await wait();
    assert(vpnStatus('vpn1') === 'Error', 'A new failed probe must still be visible after an earlier recovery.');
    const rulesBeforeRestore = structuredClone(reply.dashboard.assignments);
    editMullvad('Canada home').click();
    bv('profile-list').querySelector('[aria-label="Restore this saved WireGuard key in Mullvad if its registration was removed"]').click();
    await wait();
    assert(requests.some(x => x.action === 'restoreMullvadDevice' && x.data.id === 'vpn1') &&
        JSON.stringify(reply.dashboard.assignments) === JSON.stringify(rulesBeforeRestore) &&
        !bv('profile-list').querySelector('.bv-ping-error:not([hidden])'),
        'Restoring a removed Mullvad device must keep its saved routing assignment and clear the stale Ping failure.');
    exitTestError = null;
    assert(![...bv('profile-list').querySelectorAll('button')].some(button =>
        ['Disable', 'Enable'].includes(button.textContent)),
        'Saved VPN servers must have no Disable or Enable action.');
    bv('profile-list').querySelector('[data-test-key]').click();
    await wait();
    editMullvad('Canada home').click();
    const portForm = bv('profile-list').querySelector('.bv-mullvad-port');
    const portChoice = portForm.querySelector('select');
    const savePort = portForm.querySelector('button');
    assert(portChoice.value === '51820' && [...portChoice.options].map(x => x.value).join(',') === '51820,53' && savePort.disabled,
        'Existing Mullvad tunnels must show the default port and the supported alternate.');
    portChoice.value = '53';
    portChoice.dispatchEvent(new Event('change'));
    assert(!savePort.disabled && requests.every(x => x.action !== 'setMullvadPort'),
        'Changing the port selector must wait for explicit save.');
    const assignmentBeforePort = JSON.stringify(reply.dashboard.assignments);
    portForm.requestSubmit(savePort);
    await wait();
    assert(requests.some(x => x.action === 'setMullvadPort' && x.data.id === 'vpn1' && x.data.port === 53) &&
        bv('profile-list').querySelector('.bv-mullvad-port select').value === '53' &&
        bv('profile-list').rows[0].cells[4].textContent.includes('53') &&
        bv('profile-list').querySelector('[data-test-result]').firstElementChild.textContent === '' &&
        JSON.stringify(reply.dashboard.assignments) === assignmentBeforePort,
        'Saving a Mullvad port must keep the assigned tunnel and clear its old Ping result.');
    [...bv('profile-list').querySelector('.bv-name-editor').querySelectorAll('button')]
        .find(button => button.textContent === 'Cancel').click();
    assert(bv('account').value === '', 'successful sign-in retained account input');
    bv('country').value = 'Japan';
    bv('country').dispatchEvent(new Event('change'));
    bv('relay').value = 'jp-test-wg-001';
    bv('relay').dispatchEvent(new Event('change'));
    bv('register-name').value = 'Japan home';
    assert(bv('register-port').value === '51820', 'New Mullvad tunnels must default to the standard WireGuard port.');
    bv('register-port').value = '53';
    assert(bv('register').textContent === 'Add server' && !bv('register').disabled && !bv('retarget'),
        'Mullvad should offer an independent Add server action.');
    const routingBeforeAdd = structuredClone({assignments:reply.dashboard.assignments, settings:reply.dashboard.settings});
    registerError = 'Test Mullvad registration failure';
    bv('register-form').requestSubmit(bv('register'));
    await wait();
    assert(bv('register-status').textContent.includes('not added') &&
        bv('message-detail').textContent.includes(registerError),
        'A rejected Mullvad server add must show both an inline result and the router error.');
    registerError = null;
    const requestCountBeforeAdd = requests.length;
    bv('register-form').requestSubmit(bv('register'));
    await wait();
    const addRequests = requests.slice(requestCountBeforeAdd).filter(request => request.method === 'POST');
    assert(addRequests.length === 1 && addRequests[0].action === 'register' &&
        Object.keys(addRequests[0].data).sort().join(',') === 'name,port,relay' && addRequests[0].data.port === 53 &&
        addRequests[0].data.relay === 'jp-test-wg-001' && addRequests[0].data.name === 'Japan home' &&
        bv('register-port').value === '51820',
        'Add server must send the selected UDP port and reset the port selector for the next tunnel.');
    assert(bv('register-status').textContent.includes('Server added'),
        'A successful Mullvad server add must confirm that the server was saved.');
    assert(reply.dashboard.profiles[0].relay === 'ca-test-wg-001' &&
        bv('profile-list').textContent.includes('Japan home') &&
        [...bv('network-profile').options].some(option => option.value === 'vpn2') &&
        JSON.stringify(routingBeforeAdd) === JSON.stringify({assignments:reply.dashboard.assignments, settings:reply.dashboard.settings}),
        'Adding a server must preserve the prior server and routing assignments.');
    bv('vpn-ping-all').click();
    await wait();
    assert(bv('vpn-ping-status').textContent.includes('Tested 2 of 2') &&
        bv('profile-list').rows[0].cells[1].textContent.includes('Canada home') &&
        requests.some(x => x.action === 'pingExit' && x.data.id === 'vpn2') && peakBulkPingRequests === 2,
        'VPN Ping All must test saved servers concurrently without sorting them.');
    for (let id = 3; id <= 6; id++) {
        reply.dashboard.profiles.push({...reply.dashboard.profiles[0], id:'vpn' + id,
            name:'Extra VPN ' + id, interface:'wg' + id});
    }
    reply.dashboard.profiles.push({id:'proxy-managed-test', node:'managed-node', kind:'proxy',
        name:'Managed VPN proxy', provider:'mysterium', reachability:'proxy probe succeeded', checkedAt:1});
    bv('refresh').click();
    await wait();
    peakBulkPingRequests = 0;
    bv('vpn-ping-all').click();
    await new Promise(resolve => setTimeout(resolve, 80));
    assert(bv('vpn-ping-status').textContent.includes('Tested 7 of 7') &&
        peakBulkPingRequests === 6 &&
        requests.some(x => x.action === 'testProxyNode' && x.data.id === 'managed-node'),
        'A mixed VPN list must test six native tunnels concurrently before its managed proxy lane: ' +
            bv('vpn-ping-status').textContent + ' peak=' + peakBulkPingRequests);
    const unstable = bv('profile-list').querySelector('[data-test-result="proxy:managed-node"] .bv-ping-error');
    assert(vpnStatus('proxy-managed-test') === 'Unstable' && !unstable.hidden && unstable.textContent === 'Unstable',
        'A failed HTTPS repeat must be visible and supersede a previous Ready status.');
    unstable.click();
    assert(bv('ping-dialog').open && bv('ping-dialog-title').textContent.includes('Unstable') &&
        bv('ping-dialog-detail').textContent.includes('TLS timed out.'), 'Unstable must open the full probe detail.');
    bv('close-ping-dialog').click();
    reply.dashboard.services.push({id:'test-myst-service', name:'Trial list', domains:['trial.example'], profile:'proxy-managed-test'});
    bv('refresh').click();
    await wait();
    sectionButton('smart').click();
    const trialRow = () => bv('service-list').querySelector('[aria-label="Destination for Trial list"]').closest('tr');
    const trialStart = requests.length;
    trialRow().querySelector('[aria-label="Test server for Trial list"]').click();
    await wait();
    assert(requests.slice(trialStart).some(item => item.action === 'testProxyNode' && item.data.id === 'managed-node') &&
        trialRow().querySelector('.bv-service-ping').textContent === 'Unstable',
        'A managed catalog ID must be tested as a node and report mixed results in Multi-Path.');
    for (const target of ['vpn1','proxy-managed-test']) {
        const select = trialRow().querySelector('select');
        select.value = target;
        select.dispatchEvent(new Event('change'));
        select.form.querySelector('button').click();
        await wait();
    }
    assert(trialRow().querySelector('.bv-service-ping').textContent.includes('43.2 ms (retry)'),
        'Multi-Path must show the test of the assigned route, including a recovery retry.');
    reply.dashboard.services = reply.dashboard.services.filter(item => item.id !== 'test-myst-service');
    sectionButton('vpns').click();
    reply.dashboard.profiles = reply.dashboard.profiles.filter(profile =>
        !['vpn3', 'vpn4', 'vpn5', 'vpn6', 'assigned-myst-route'].includes(profile.id));
    bv('refresh').click();
    await wait();
    bv('vpn-ping-sort').click();
    await wait();
    assert(bv('vpn-ping-status').textContent.includes('Sorted 2 of 2') &&
        bv('profile-list').rows[0].cells[1].textContent.includes('Japan home') &&
        bv('profile-list').rows[0].querySelector('[data-test-result]').textContent.includes('9.6 ms'),
        'VPN Ping & Sort must place the lowest successful HTTPS latency first.');
    bv('vpn-ping-all').click();
    await wait();
    assert(bv('profile-list').rows[0].cells[1].textContent.includes('Japan home'),
        'VPN Ping All must retain the current order even after a prior sort.');
    bv('profile-list').querySelector('[aria-label="Remove Japan home"]').click();
    await wait();
    assert(requests.some(x => x.action === 'removeProfile' && x.data.id === 'vpn2') &&
        !bv('profile-list').textContent.includes('Japan home') && bv('profile-list').textContent.includes('Canada home'),
        'Removing a saved server must keep the other saved server.');
    document.querySelector('[data-bv-section="smart"]').click();
    const formatHelp = bv('service-format').textContent;
    assert(['*.example.com', '*.example.*', '*.cn', '203.0.113.42/32', '198.51.100.0/24', '2001:db8::/32']
        .every(example => formatHelp.includes(example)) && formatHelp.includes('invalid'),
        'Multi-Path must show domain wildcard and IP syntax.');
    assert(![...bv('service-preset').options].some(option => /Netflix|YouTube/i.test(option.value)),
        'Managed YouTube and Netflix lists must not appear as custom presets.');
    bv('service-preset').value = 'Hulu';
    bv('service-preset').dispatchEvent(new Event('change'));
    assert(bv('service-domains').value === 'hulu.com\nhulustream.com\nhuluim.com',
        'Custom preset domains not populated');
    const originalProfiles = reply.dashboard.profiles;
    reply.dashboard.profiles = [];
    bv('refresh').click();
    await wait();
    const importedEntries = 'netflix.com\n*.nflxvideo.net\nnflximg.net,198.51.100.0/24\n203.0.113.5\n2001:db8::/32';
    const data = new DataTransfer();
    data.items.add(new File([importedEntries], 'Media.txt'));
    bv('service-file').files = data.files;
    // Headless Chrome can exhaust its virtual time budget before native file IO returns.
    const nativeText = File.prototype.text;
    File.prototype.text = async function () {
        assert(this.name === 'Media.txt', 'wrong domain file was read');
        return importedEntries;
    };
    try {
        bv('service-file').dispatchEvent(new Event('change'));
        await wait();
    } finally {
        File.prototype.text = nativeText;
    }
    assert(bv('domain-file-status').textContent.includes('Media.txt') && !bv('download-domains').disabled,
        'domain file was not loaded');
    bv('service-name').value = 'Media';
    const serviceSave = {resume:null};
    const serviceDashboard = {resume:null};
    holdServiceSave = serviceSave;
    holdServiceDashboard = serviceDashboard;
    bv('service-form').requestSubmit(bv('save-service'));
    assert(bv('service-list').textContent.includes('Media') &&
        bv('service-list').textContent.includes('Saving to router'),
        'Multi-Path must show a pending list while the router saves it.');
    await wait();
    assert(typeof serviceSave.resume === 'function', 'The fixture did not pause the Multi-Path save.');
    serviceSave.resume();
    await wait();
    assert(bv('service-list').textContent.includes('Media') &&
        bv('service-list').textContent.includes('6 entries') &&
        bv('service-list').textContent.includes('Saved · checking routing') &&
        !bv('service-list').textContent.includes('Saving to router') &&
        !bv('save-service').disabled &&
        typeof serviceDashboard.resume === 'function',
        'A saved Multi-Path list and available editor must appear before the full dashboard refresh completes.');
    serviceDashboard.resume();
    await wait();
    assert(requests.some(x => x.action === 'saveService' && x.data.profile === '' &&
        x.data.domains === importedEntries) && bv('service-list').querySelector('select').value === '' &&
        bv('service-list').textContent.includes('6 entries'),
        'Multi-Path must keep mixed domain and IP entries before a destination is assigned.');
    const appearanceBeforeServiceWidget = bv('appearance').value;
    bv('appearance').value = 'lookout';
    bv('appearance').dispatchEvent(new Event('change'));
    sectionButton('smart').click();
    const serviceWidget = bv('service-list').rows[0];
    assert(serviceWidget.cells[0].querySelector('.bv-service-card-title')?.textContent === 'Media' &&
        getComputedStyle(serviceWidget).display === 'grid' &&
        getComputedStyle(serviceWidget).borderTopWidth === '4px' &&
        getComputedStyle(serviceWidget.cells[0], '::before').content === 'none' &&
        serviceWidget.closest('.bv-scroll').scrollWidth <= serviceWidget.closest('.bv-scroll').clientWidth + 1,
        'Lookout Multi-Path rules must be named widgets that fit without sideways scrolling.');
    bv('appearance').value = appearanceBeforeServiceWidget;
    bv('appearance').dispatchEvent(new Event('change'));
    sectionButton('smart').click();
    const originalServices = reply.dashboard.services;
    reply.dashboard.services = [{id:'large-list',name:'Large list',profile:'',scope:'both',
        stored:true,entryCount:10000,domains:[]}];
    bv('refresh').click();
    await wait();
    assert(/10[,\s\u00a0\u202f]?000 entries/.test(bv('service-list').textContent) &&
        !bv('service-list').textContent.includes('large.example.net'),
        'The dashboard must show a stored list count without including its entries.');
    const largeDownload = bv('service-list').querySelector('[aria-label="Download Large list list"]');
    const downloadStart = requests.filter(x => x.action === 'serviceEntries').length;
    largeDownload.click();
    largeDownload.click();
    assert(largeDownload.textContent === 'Preparing…' && largeDownload.getAttribute('aria-busy') === 'true',
        'A stored list download must acknowledge the click immediately.');
    await wait();
    assert(requests.filter(x => x.action === 'serviceEntries').length === downloadStart + 1 &&
        largeDownload.textContent === 'Download' && !largeDownload.hasAttribute('aria-busy'),
        'A repeated download click must share one fetch and restore the action when ready.');
    bv('service-list').querySelector('[aria-label="Edit Large list"]').click();
    await wait();
    assert(requests.some(x => x.action === 'serviceEntries' && x.data.id === 'large-list') &&
        bv('service-domains').value === 'large.example.net\nsecond.example.net',
        'Editing a stored list must fetch its full entries only on demand.');
    bv('cancel-service').click();
    reply.dashboard.services = originalServices;
    reply.dashboard.profiles = originalProfiles;
    bv('refresh').click();
    await wait();
    bv('service-list').querySelector('[aria-label="Edit Media"]').click();
    assert([...bv('service-profile').options].some(option => option.value === savedGroup.id),
        'A saved group must be selectable as a Multi-Path destination.');
    bv('service-profile').value = savedGroup.id;
    bv('service-form').requestSubmit(bv('save-service'));
    await wait();
    assert(requests.some(x => x.action === 'saveService' && x.data.id === 'list1' && x.data.profile === savedGroup.id),
        'Multi-Path must persist a selected group as the domain list destination.');
    let groupDestination = bv('service-list').querySelector('select');
    assert(groupDestination.value === savedGroup.id,
        'The saved Multi-Path destination must remain the selected group after refresh.');
    const groupPingRow = bv('service-list').rows[0];
    const groupPing = groupPingRow.querySelector('[aria-label="Test group for Media"]');
    const groupPingStart = requests.length;
    exitTestError = 'First server failed';
    proxyTestSuccess = true;
    groupPing.click();
    await wait();
    assert(requests.slice(groupPingStart).filter(x => ['testExit', 'testProxyNode'].includes(x.action))
        .map(x => x.action + ':' + x.data.id).join(',') === 'testExit:vpn1,testProxyNode:proxy-1' &&
        groupPingRow.querySelector('.bv-service-ping').textContent === 'Example proxy · 18.6 ms',
        'Multi-Path group Ping must continue to the next server and show its name and latency.');
    proxyTestSuccess = false;
    groupPing.click();
    await wait();
    assert(groupPingRow.querySelector('.bv-service-ping').textContent === 'Fail',
        'Multi-Path group Ping must show Fail when every server fails.');
    exitTestError = null;
    groupDestination.value = 'vpn1';
    groupDestination.dispatchEvent(new Event('change'));
    groupDestination.form.querySelector('button').click();
    await wait();
    assert(requests.some(x => x.action === 'setServiceDestination' && x.data.profile === 'vpn1'),
        'Multi-Path must allow changing a group destination back to a single server.');
    document.querySelector('[data-bv-section="groups"]').click();
    await wait();
    const profilesBeforeGroupRemoval = reply.dashboard.profiles.map(profile => profile.id).join(',');
    const proxiesBeforeGroupRemoval = reply.proxyCatalog.nodes.map(node => node.id).join(',');
    [...bv('saved-groups').querySelectorAll('button')].find(button => button.textContent === 'Remove').click();
    await wait();
    assert(!reply.dashboard.groups.some(group => group.id === savedGroup.id) &&
        reply.dashboard.profiles.map(profile => profile.id).join(',') === profilesBeforeGroupRemoval &&
        reply.proxyCatalog.nodes.map(node => node.id).join(',') === proxiesBeforeGroupRemoval &&
        bv('group-name').value === '' && bv('group-members').children.length === 0,
        'Removing a group must remove only its group selection and preserve saved VPN and proxy servers.');
    bv('service-list').querySelector('[aria-label="Edit Media"]').click();
    bv('service-profile').value = 'vpn1';
    bv('service-form').requestSubmit(bv('save-service'));
    await wait();
    assert(requests.some(x => x.action === 'saveService' && x.data.id === 'list1' && x.data.profile === 'vpn1' &&
        x.data.domains.includes('*.nflxvideo.net') && x.data.domains.includes('198.51.100.0/24') &&
        x.data.domains.includes('203.0.113.5') && x.data.domains.includes('2001:db8::/32')),
        'The saved mixed list could not be edited or bound to an exit.');
    const destination = bv('service-list').querySelector('select');
    const destinationSaveCount = requests.filter(x => x.action === 'setServiceDestination').length;
    destination.value = 'bypass';
    destination.dispatchEvent(new Event('change'));
    assert(requests.filter(x => x.action === 'setServiceDestination').length === destinationSaveCount &&
        reply.dashboard.services[0].profile === 'vpn1', 'Changing a destination must wait for Save.');
    destination.form.querySelector('button').click();
    await wait();
    assert(requests.some(x => x.action === 'setServiceDestination' && x.data.id === 'list1' &&
        x.data.profile === 'bypass' && !Object.hasOwn(x.data, 'domains')) &&
        reply.dashboard.services[0].domains.includes('*.nflxvideo.net') &&
        reply.dashboard.services[0].domains.includes('198.51.100.0/24') &&
        bv('service-list').querySelector('select').value === 'bypass',
        'The list destination must change without submitting or altering the domains.');
    const switchBack = bv('service-list').querySelector('select');
    switchBack.value = 'vpn1';
    switchBack.dispatchEvent(new Event('change'));
    switchBack.form.querySelector('button').click();
    await wait();
    const ambiguousSwitch = bv('service-list').querySelector('select');
    ambiguousSwitch.value = 'bypass';
    ambiguousSwitch.dispatchEvent(new Event('change'));
    dropServiceDestinationResponse = true;
    ambiguousSwitch.form.querySelector('button').click();
    await new Promise(resolve => setTimeout(resolve, 80));
    assert(reply.dashboard.services[0].profile === 'bypass' &&
        bv('service-list').querySelector('select').value === 'bypass' &&
        bv('message').textContent.includes('Destination saved'),
        'An interrupted WebGUI response must recover the saved destination without a manual refresh.');
    assert(bv('smart-status').textContent === 'Routing: Local / Tailscale' &&
        !bv('use-lan') && !bv('service-scope'),
        'Multi-Path must have one fixed routing scope without a LAN shortcut or scope selector.');
    document.querySelector('[data-bv-section="proxies"]').click();
    await wait();
    assert(requests.some(x => x.controller === 'core' && x.action === 'status') &&
        bv('core-list').rows.length === 4, 'entering Proxies must load installed core versions before expansion');
    assert(bv('core-list').querySelector('[data-core="mihomo"] [data-core-usage]')?.textContent === '1 saved server',
        'the core table must show how many saved proxy servers use each core');
    const proxyWidthBeforeCore = document.documentElement.scrollWidth;
    bv('core-manager').open = true;
    await wait();
    assert(bv('core-manager').querySelector('summary').classList.contains('bv-disclosure-link') &&
        bv('proxy-manual').closest('details').querySelector('summary').classList.contains('bv-disclosure-link') &&
        bv('core-check').textContent === 'Check for update',
        'Core updates and manual proxy disclosures must be blue and underlined, with one update check action.');
    assert(['1.19.34', '2.7.0', '26.11.9', '1.14.4'].every(version =>
        bv('core-list').textContent.includes(version)) &&
        bv('core-list').querySelectorAll('.bv-core-version').length === 4 &&
        bv('core-storage').textContent.includes('1.0 GiB free') &&
        bv('core-storage').textContent.includes('128.0 MiB reserved as free space'),
    'each installed core version and storage must be visible');
    assert(Number(getComputedStyle(bv('core-list').querySelector('.bv-core-version')).fontWeight) >= 700,
        'installed core versions must have prominent type');
    assert(document.documentElement.scrollWidth <= Math.max(window.innerWidth, proxyWidthBeforeCore),
        'the expanded core manager must not overflow the page');
    coreStatusError = true;
    bv('core-reload').click();
    await wait();
    assert(bv('core-list').textContent.includes('Core status temporarily unavailable.') &&
        bv('core-storage').textContent.includes('Core status temporarily unavailable.'),
    'core status failures must display an error instead of an empty table');
    bv('core-reload').click();
    await wait();
    assert(bv('core-list').rows.length === 4 && bv('core-list').textContent.includes('26.11.9'),
        'Reload status must restore the installed core versions');
    bv('core-check').click();
    await wait();
    assert(requests.some(x => x.action === 'check' && x.method === 'POST') &&
        bv('core-list').rows.length === 4 &&
        bv('core-update-status').textContent.includes('Update available: mihomo 1.19.35'),
        'approved catalog check must show installed versions and an explicit available update');
    installedCores[0].update = false;
    bv('core-check').click();
    await wait();
    assert(bv('core-update-status').textContent === 'No update available.' &&
        bv('core-list').rows.length === 4,
        'a core check with current versions must explicitly say no update is available.');
    coreCheckError = true;
    bv('core-check').click();
    await wait();
    assert(bv('core-update-status').textContent.includes('Core catalog temporarily unavailable.') &&
        bv('core-list').rows.length === 4,
        'a failed core check must explain the error and keep installed versions visible.');
    installedCores[0].update = true;
    packageCoreMode = true;
    bv('core-reload').click();
    await wait();
    const mihomoCoreRow = bv('core-list').querySelector('[data-core="mihomo"]');
    assert(mihomoCoreRow?.textContent.includes('1.19.34') &&
        mihomoCoreRow.textContent.includes('1.19.35 · update in Firmware') &&
        mihomoCoreRow.textContent.includes('1 saved server') &&
        bv('core-check').hidden && bv('core-upload').hidden &&
        !mihomoCoreRow.querySelector('button') &&
        bv('core-update-status').textContent.includes('Update available in Firmware'),
    'OPNsense package mode must show installed/latest versions and core use while routing updates through Firmware');
    packageCoreMode = false;
    bv('core-reload').click();
    await wait();
    bv('core-list').querySelector('[data-core="mihomo"] button').click();
    await wait();
    assert(requests.some(x => x.controller === 'core' && x.action === 'install' && x.data.core === 'mihomo' &&
        x.data.digest === 'a'.repeat(64)) &&
        bv('core-list').querySelector('[data-core="mihomo"] .bv-core-version').textContent.startsWith('1.19.35') &&
        bv('core-update-status').textContent === 'No update available.',
        'An approved core update must enable Install and refresh the installed version after installation.');
    installedCores[0].version = '1.19.34';
    installedCores[0].update = true;
    bv('core-reload').click();
    await wait();
    assert(bv('proxy-list').textContent.includes('Example proxy'), 'proxy catalog not displayed');
    const proxyRow = bv('proxy-list').rows[0];
    assert([...proxyRow.closest('table').tHead.rows[0].cells].slice(1).map(cell => cell.textContent.trim()).join(',') ===
        'Name / Group,Server,Protocol,Core,Client DNS,Test result,Action' &&
        proxyRow.cells[1].textContent.includes('Test feed') &&
        proxyRow.cells[1].querySelector('small').textContent === 'Example proxy' &&
        proxyRow.cells[2].textContent.includes('192.0.2.9:1080') && proxyRow.cells[2].textContent.includes('Legacy'),
        'A subscribed proxy must show its group, server name, endpoint, and transport warning.');
    const proxyTest = proxyRow.querySelector('[data-test-key]');
    const proxyPing = proxyRow.querySelector('[data-test-result]');
    checkServerLayout(proxyRow, 'Proxy servers');
    const beforeProxy = geometry(proxyRow);
    proxyTest.click();
    assert(proxyPing.firstElementChild.textContent === 'Testing…' && steady(proxyRow, beforeProxy),
        'Starting the proxy test must preserve the layout.');
    await wait();
    const failedTest = proxyPing.querySelector('.bv-ping-error');
    assert(requests.some(x => x.action === 'testProxyNode' && x.data.id === 'proxy-1') &&
        !failedTest.hidden && failedTest.title.includes('The proxy connection timed out.') &&
        failedTest.textContent === 'Fail' && steady(proxyRow, beforeProxy),
        'The proxy failure should remain in the Ping column without moving buttons.');

    assert([...proxyTest.closest('td').querySelectorAll('button')].map(button => button.textContent).join(',') === 'Test,Edit,Remove',
        'proxy row actions must use simple labels');
    assert(getComputedStyle(failedTest).color === 'rgb(142, 39, 60)',
        'Failed test result lost its warning color.');
    proxyRequestError = true;
    proxyTest.click();
    await wait();
    assert(proxyPing.dataset.result === 'unverified' &&
        proxyPing.querySelector('.bv-ping-error').textContent === 'Error' &&
        proxyPing.querySelector('.bv-ping-error').title.includes('change is running'),
        'A router request error must not claim the proxy itself failed.');
    proxyRequestError = false;
    proxyTest.click();
    await wait();
    const proxySettingsBeforeRename = structuredClone(reply.proxyCatalog.nodes[0]);
    bv('proxy-list').querySelector('[aria-label="Edit name for Example proxy"]').click();
    const proxyName = bv('proxy-list').querySelector('.bv-name-editor');
    proxyName.querySelector('input').value = 'SOCKS5 office';
    proxyName.requestSubmit(proxyName.querySelector('button[type=submit]'));
    await wait();
    assert(requests.some(x => x.action === 'renameProxyNode' && x.data.id === 'proxy-1' && x.data.name === 'SOCKS5 office') &&
        bv('proxy-list').textContent.includes('SOCKS5 office') &&
        bv('proxy-list').rows[0].cells[1].textContent.includes('Test feed') &&
        bv('proxy-list').querySelector('.bv-ping-error').title.includes('timed out'), 'Proxy rename lost the row or its result');
    const renamedProxyRequest = requests.findLast(x => x.action === 'renameProxyNode');
    assert(Object.keys(renamedProxyRequest.data).sort().join(',') === 'id,name' &&
        JSON.stringify({...reply.proxyCatalog.nodes[0], name:proxySettingsBeforeRename.name}) === JSON.stringify(proxySettingsBeforeRename) &&
        bv('proxy-list').rows[0].cells[1].textContent.includes('SOCKS5 office') &&
        bv('proxy-list').rows[0].cells[2].textContent.includes('Example proxy') &&
        bv('proxy-list').rows[0].cells[2].textContent.includes('192.0.2.9:1080'),
        'Renaming must change only the display name and retain original server identity, endpoint, transport, sources, and options.');
    const dnsButton = bv('proxy-list').querySelector('.bv-dns-chip');
    assert(dnsButton.textContent === 'Automatic',
        'The current client DNS choice must be visible on the saved proxy row.');
    dnsButton.click();
    const dnsEditor = bv('proxy-dns-dialog');
    assert(dnsEditor.open, 'The client DNS editor must open for the chosen proxy.');
    const dnsChoice = bv('proxy-dns-mode');
    assert(dnsChoice.value === 'auto' && [...dnsChoice.options].map(x => x.value).join(',') ===
        'auto,quad9,google,alibaba,custom', 'All supported proxy DNS choices must be available.');
    dnsChoice.value = 'alibaba';
    dnsChoice.dispatchEvent(new Event('change', {bubbles:true}));
    bv('proxy-dns-form').dispatchEvent(new Event('submit', {bubbles:true, cancelable:true}));
    await wait();
    assert(requests.some(x => x.action === 'setProxyDnsMode' && x.data.id === 'proxy-1' &&
        x.data.mode === 'alibaba') && reply.proxyCatalog.nodes[0].dnsMode === 'alibaba',
        'Alibaba DNS must be a manual per-proxy choice.');
    bv('proxy-list').querySelector('.bv-dns-chip').click();
    const customChoice = bv('proxy-dns-mode');
    customChoice.value = 'custom';
    customChoice.dispatchEvent(new Event('change', {bubbles:true}));
    const customInput = bv('proxy-dns-custom');
    assert(!customInput.parentElement.hidden && customInput.required,
        'The custom URL input must appear only for Custom DNS.');
    customInput.value = 'https://1.1.1.1/dns-query';
    bv('proxy-dns-form').dispatchEvent(new Event('submit', {bubbles:true, cancelable:true}));
    await wait();
    assert(requests.some(x => x.action === 'setProxyDnsMode' && x.data.mode === 'custom' &&
        x.data.custom === 'https://1.1.1.1/dns-query'),
        'Custom DNS must send the entered address to the router.');
    assert(bv('subscription-list').textContent.includes('Test feed'), 'proxy subscription not displayed');
    assert(bv('subscription-list').textContent.includes('2.0 KiB used / 1.0 MiB'), 'subscription quota not displayed');
    assert(bv('subscription-auto').checked, 'auto-refresh should default on for new subscriptions');
    assert([...bv('subscription-tunnel').options].some(option => option.value === 'vpn1'),
        'saved VPNs must be selectable for protected subscription refreshes');
    const subscriptionVpn = [...bv('subscription-tunnel').options].find(option => option.value === 'vpn1');
    assert(subscriptionVpn.parentElement.tagName === 'OPTGROUP' &&
        subscriptionVpn.parentElement.label === 'Mullvad' && subscriptionVpn.textContent.includes('Canada'),
        'Subscription tunnel choices must use the provider and server names shown in routing selectors.');
    assert([...bv('subscription-tunnel').options].some(option => option.value === 'proxy-proxy-1'),
        'Unassigned saved proxy servers must be available for protected subscriptions.');
    const urSubscriptionId = 'a'.repeat(64);
    reply.proxyCatalog.nodes.push({id: urSubscriptionId, name: 'URnetwork · New York', provider: 'urnetwork',
        host: 'Private endpoint', port: 443, protocol: 'https', core: 'mihomo', sources: []});
    bv('subscription-list').querySelectorAll('button')[0].click();
    await wait();
    const urSubscription = [...bv('subscription-tunnel').options].find(option => option.value === 'proxy-' + urSubscriptionId);
    assert(urSubscription?.parentElement.tagName === 'OPTGROUP' &&
        urSubscription.parentElement.label === 'URnetwork' && urSubscription.textContent === 'New York (Proxy)',
        'URnetwork and its server name must appear even without an assigned device route.');
    reply.proxyCatalog.nodes = reply.proxyCatalog.nodes.filter(node => node.id !== urSubscriptionId);
    bv('subscription-list').querySelectorAll('button')[0].click();
    await wait();
    bv('subscription-tunnel').value = 'vpn1';
    bv('subscription-tunnel-enabled').checked = true;
    bv('subscription-tunnel-form').requestSubmit();
    await wait();
    assert(requests.some(x => x.action === 'setSubscriptionTunnel' && x.data.enabled && x.data.id === 'vpn1') &&
        bv('subscription-tunnel-enabled').checked, 'subscription tunnel selection was not saved');
    bv('subscription-list').querySelectorAll('button')[1].click();
    await wait();
    assert(requests.some(x => x.action === 'setSubscriptionAuto' && x.data.id === 'feed-1' && x.data.auto === false),
        'existing subscription refresh schedule did not update');
    bv('manual-name').value = 'Manual example';
    bv('manual-host').value = '192.0.2.8';
    bv('manual-port').value = '1080';
    bv('proxy-manual').requestSubmit(bv('proxy-manual').querySelector('button'));
    await wait();
    assert(requests.some(x => x.action === 'addProxyNode' && x.data.protocol === 'socks5'), 'manual proxy was not submitted');
    const buttonByText = (id, label) => [...bv(id).querySelectorAll('button')].find((button) => button.textContent === label);
    assert(!buttonByText('proxy-list', 'Disable') && !buttonByText('proxy-list', 'Enable'),
        'Saved proxy servers must have no Disable or Enable action.');
    reply.proxyCatalog.nodes.unshift(...Array.from({length:55}, (_, index) => ({
        id:'bulk-' + index, name:'Server ' + index, host:'192.0.2.6', port:1080, protocol:'vless', core:'mihomo'
    })));
    buttonByText('subscription-list', 'Refresh').click();
    await wait();
    assert(!bv('proxy-search') && !bv('proxy-filter'), 'Proxy search and protocol filtering controls should be absent.');
    assert(bv('proxy-count').textContent.includes('1–50 of 56'), 'large catalog page count is incorrect');
    bv('proxy-next').click();
    assert(bv('proxy-count').textContent.includes('51–56 of 56') && bv('proxy-next').disabled &&
        bv('proxy-list').textContent.includes('SOCKS5 office'), 'later pages must include all servers');
    bv('proxy-prev').click();
    assert(bv('proxy-prev').disabled && bv('proxy-count').textContent.includes('1–50 of 56'), 'back navigation must restore the first page');
    reply.proxyCatalog.nodes.splice(0, 55);
    bv('proxy-body').value = 'socks5://192.0.2.9:1080';
    bv('proxy-import-name').value = 'Private SOCKS';
    bv('proxy-import').requestSubmit(bv('proxy-import').querySelector('button'));
    await wait();
    assert(requests.some(x => x.action === 'importProxies' && x.data.name === 'Private SOCKS') &&
        bv('proxy-body').value === '' && bv('proxy-import-name').value === '', 'proxy import was not submitted and cleared');
    reply.proxyCatalog.nodes.push({id:'sort-fast', name:'Fast proxy', host:'192.0.2.7', port:1080,
        protocol:'socks5', core:'mihomo'});
    for (const id of ['extra-one', 'extra-two']) {
        reply.proxyCatalog.nodes.push({id, name:id, host:'192.0.2.8', port:1080,
            protocol:'socks5', core:'mihomo'});
    }
    reply.dashboard.profiles.push({id:'proxy-route', node:'proxy-1', kind:'proxy', name:'Example proxy',
        provider:'', status:'Ready', interface:'', dns:[]});
    bv('refresh').click();
    await wait();
    buttonByText('subscription-list', 'Refresh').click();
    await wait();
    const proxyOrder = [...bv('proxy-list').rows].map(row => row.cells[1].textContent);
    bv('proxy-ping-all').click();
    await wait();
    await wait();
    assert(bv('proxy-ping-status').textContent.includes('Tested 4 of 4 servers. 1 passed · 3 failed.') &&
        peakProxyPingRequests === 2 &&
        JSON.stringify([...bv('proxy-list').rows].map(row => row.cells[1].textContent)) === JSON.stringify(proxyOrder),
        'Proxy Test All must test two at once even when a proxy has a saved route.');
    bulkProxyErrorId = 'extra-one';
    const beforeIsolatedTest = requests.length;
    bv('proxy-ping-all').click();
    await wait();
    await wait();
    assert(bv('proxy-ping-status').textContent.includes('Tested 4 of 4 servers.') &&
        bv('proxy-ping-status').textContent.includes('1 unverified') &&
        requests.slice(beforeIsolatedTest).some(x => x.action === 'testProxyNode' && x.data.id === 'extra-two'),
        'A proxy request error must not stop later tests in the same concurrent batch.');
    bulkProxyErrorId = '';
    reply.proxyCatalog.nodes = reply.proxyCatalog.nodes.filter(node =>
        !['extra-one', 'extra-two'].includes(node.id));
    buttonByText('subscription-list', 'Refresh').click();
    await wait();
    bv('proxy-ping-sort').click();
    await wait();
    assert(requests.some(x => x.action === 'testProxyNode' && x.data.id === 'sort-fast') &&
        bv('proxy-list').rows[0].cells[1].textContent.includes('Fast proxy') &&
        bv('proxy-list').rows[0].querySelector('[data-test-result]').textContent.includes('8.4 ms') &&
        bv('proxy-ping-status').textContent.includes('Sorted 2 of 2'),
        'Ping & Sort must test every proxy and put the lowest successful latency first.');
    bv('proxy-ping-all').click();
    await wait();
    assert(bv('proxy-list').rows[0].cells[1].textContent.includes('Fast proxy'),
        'Proxy Ping All must retain the current order even after a prior sort.');
    for (const id of ['sort-third', 'sort-fourth', 'sort-fifth']) {
        reply.proxyCatalog.nodes.push({id, name:id, host:'192.0.2.8', port:1080,
            protocol:'socks5', core:'mihomo'});
    }
    buttonByText('subscription-list', 'Refresh').click();
    await wait();
    bv('proxy-ping-sort').click();
    assert(bv('proxy-ping-sort').textContent === 'Stop Test & Sort', 'A running sort needs a stop control.');
    bv('proxy-ping-sort').click();
    await wait();
    assert(bv('proxy-ping-status').textContent.includes('Stopped after 2 of 5') &&
        !requests.some(x => x.action === 'testProxyNode' && x.data.id === 'sort-fifth'),
        'Stopping proxy Test & Sort must finish two active tests and start no additional tests.');
    reply.proxyCatalog.nodes = reply.proxyCatalog.nodes.filter(node =>
        !['sort-fast', 'sort-third', 'sort-fourth', 'sort-fifth'].includes(node.id));
    reply.dashboard.profiles = reply.dashboard.profiles.filter(profile => profile.id !== 'proxy-route');
    bv('refresh').click();
    await wait();
    buttonByText('subscription-list', 'Refresh').click();
    await wait();
    document.querySelector('[data-bv-section="tailscale"]').click();
    assert(!bv('tailscale-page').hidden && bv('tailscale-status').textContent.includes('Exit node advertised') &&
        !bv('tailscale-status').textContent.includes('100.101.102.103') &&
        !bv('native-tailscale').hidden, 'Tailscale page or native status missing');
    assert(!bv('tailnet-allow-hostname').hidden, 'MagicDNS hostname must require an explicit action.');
    bv('tailnet-allow-hostname').click();
    await wait();
    assert(requests.some(x => x.action === 'allowDashboardHostname') &&
        bv('tailnet-allow-hostname').hidden, 'MagicDNS hostname permission did not save.');
    assert(bv('tailnet-address-link').hostname === '100.101.102.103' &&
        bv('tailnet-magic-link').hostname === 'opnsense.tailnet.ts.net' &&
        !bv('tailnet-address-row').hidden &&
        !bv('tailnet-magic-row').hidden && !document.getElementById('bv-dashboard-link') &&
        !document.getElementById('bv-tailscale-form') &&
        !document.getElementById('bv-local-dashboard-address') &&
        !bv('tailscale-page').textContent.includes('home.arpa'),
        'Tailscale page must show only the guide and working OPNsense addresses.');
    document.querySelector('[data-bv-section="network"]').click();
    bv('routing-scope').value = 'local';
    bv('routing-scope').dispatchEvent(new Event('change'));
    bv('managed').querySelector('[value="lan"]').checked = true;
    bv('interface-rules').querySelector('[data-interface="lan"] select').value = 'smart';
    bv('smart-assigned').checked = true;
    assert(bv('save-routing').textContent === 'Save' && bv('toggle-routing').textContent === 'Enable VPN' &&
        getComputedStyle(bv('toggle-routing')).backgroundColor === 'rgb(24, 116, 73)' && bv('routing-enabled').hidden &&
        bv('network-kill-field').hidden, 'Disabled routing did not show the enable action.');
    bv('settings-form').requestSubmit(bv('settings-form').querySelector('button[type=submit]'));
    await wait();
    assert(requests.some(x => x.action === 'settings' && x.data.enabled === false) &&
        !reply.dashboard.settings.enabled && bv('toggle-routing').textContent === 'Enable VPN',
        'Save must keep Local VPN routing disabled.');
    bv('settings-form').requestSubmit(bv('toggle-routing'));
    await wait();
    assert(requests.some(x => x.action === 'settings' && x.data.interfaces.includes('lan') &&
      x.data.smartInterfaces.includes('lan') && x.data.enabled === true &&
      !Object.hasOwn(x.data, 'dashboardBind')), 'network save was not scoped');
    assert(bv('save-routing').textContent === 'Save' && bv('toggle-routing').textContent === 'Disable VPN' &&
        getComputedStyle(bv('toggle-routing')).backgroundColor === 'rgb(177, 40, 60)' &&
        !bv('routing-enabled').hidden, 'Enabled Local routing must show a red disable action beside blue Save.');
    bv('refresh').click();
    await wait();
    assert(requests.some(x => x.action === 'discoverDevices') && bv('device-list').textContent.includes('New console'),
        'Manual refresh must discover and display LAN devices.');
    const discoveryRows = [...bv('device-list').rows];
    const consoleRow = discoveryRows.find(row => row.cells[0].textContent.includes('New console'));
    const outsideRow = discoveryRows.find(row => row.cells[0].textContent.includes('Guest phone'));
    const changedRow = discoveryRows.find(row => row.cells[0].textContent.includes('Changed reservation'));
    assert(consoleRow.cells[0].textContent.includes('DHCP lease') && !consoleRow.textContent.includes('Online'),
        'A lease-only device must be identified without claiming it is online.');
    assert(outsideRow.textContent.includes('Interface outside coverage') &&
        outsideRow.textContent.includes('Select this interface in Routing coverage and save') &&
        outsideRow.querySelector('[aria-label="Save routing for Guest phone"]').disabled &&
        !outsideRow.querySelector('[aria-label="Edit Guest phone"]'),
        'Devices on unmanaged LANs should be visible without allowing a rule until coverage is saved.');
    assert(changedRow.cells[1].textContent.startsWith('10.0.0.46') &&
        changedRow.textContent.includes('DHCP reservation is 10.0.0.16') &&
        changedRow.querySelector('[aria-label="Save routing for Changed reservation"]').disabled &&
        changedRow.querySelector('[aria-label="Edit Changed reservation"]'),
        'Show the conflicting address and let the user inspect it without allowing an inline assignment.');
    changedRow.querySelector('[aria-label="Edit Changed reservation"]').click();
    assert(bv('save-device').disabled && bv('identity').textContent.includes('conflicting DHCP leases'),
        'An unresolved address conflict must block the advanced save.');
    bv('close-assignment').click();
    const savedInterfaces = [...reply.dashboard.settings.interfaces];
    const vlan = bv('managed').querySelector('[value="opt1"]');
    vlan.click();
    assert(!bv('device-list').querySelector('[aria-label="Edit Guest phone"]'),
        'Marking the VLAN in a draft must leave the guest device unavailable for assignment.');
    bv('settings-form').requestSubmit(bv('save-routing'));
    await wait();
    bv('device-list').querySelector('[aria-label="Edit Guest phone"]').click();
    assert(bv('ip').value === '10.0.2.45' && bv('interface').value === 'opt1',
        'After saving VLAN coverage, selecting its DHCP device should fill its observed address and interface.');
    bv('close-assignment').click();
    reply.dashboard.settings.interfaces = savedInterfaces;
    bv('refresh').click();
    await wait();
    bv('device-list').querySelector('[aria-label="Edit New console"]').click();
    assert(bv('ip').value === '10.0.0.30' && bv('mac').value === '02:00:00:00:00:30' &&
        bv('interface').value === 'lan' && bv('device-kill').checked && bv('device-on-demand').checked &&
        !bv('device-bind-mac-field').hidden, 'Selecting a LAN device must fill the reservation fallback rule.');
    bv('mode').value = 'full';
    bv('mode').dispatchEvent(new Event('change'));
    bv('profile').value = 'proxy-proxy-1';
    bv('profile').dispatchEvent(new Event('change'));
    assert(!bv('save-device').disabled && bv('save-device').textContent === 'Reserve IP and save rule',
        'A detected DHCP lease must offer one-step reservation and routing.');
    bv('assign-form').requestSubmit(bv('save-device'));
    await wait();
    assert(requests.some(x => x.action === 'assign' && x.data.ip === '10.0.0.30' &&
        x.data.reserveIp && x.data.profile === 'proxy-proxy-1' && x.data.killSwitch && x.data.onDemand && !x.data.bindMac),
        'New proxies must be ready to assign without a separate enable action.');
    bv('device-list').querySelector('[aria-label="Edit Laptop"]').click();
    assert(bv('device-bind-mac').checked && !bv('device-bind-mac-field').hidden &&
        bv('device-on-demand').checked && bv('device-kill').checked &&
        bv('save-device').textContent === 'Reserve IP and save rule' && bv('identity').textContent.includes('Saving reserves the current address'),
        'Supported LAN devices must default to MAC binding and explain the initial DHCP reservation.');
    bv('device-bind-mac').click();
    assert(bv('save-device').textContent === 'Reserve IP and save rule',
        'Turning off MAC binding must offer DHCP reservation for a verified current lease.');
    bv('device-bind-mac').click();
    bv('device-on-demand').click();
    assert(bv('device-on-demand-note').textContent === 'Keep the tunnel ready while this rule is enabled.' &&
        bv('device-kill').checked, 'On Demand must be independent of Kill Switch.');
    bv('profile').value = 'vpn1';
    bv('profile').dispatchEvent(new Event('change'));
    bv('assign-form').requestSubmit(bv('save-device'));
    await wait();
    assert(requests.some(x => x.action === 'assign' && x.data.ip === '10.0.0.31' && x.data.bindMac === true &&
        x.data.onDemand === false && x.data.reserveIp === true && x.data.killSwitch === true),
        'MAC binding must save the initial DHCP reservation and persist the explicit On Demand setting.');
    const laptop = reply.dashboard.devices.find(device => device.mac === '02:00:00:00:00:31');
    const macRule = reply.dashboard.assignments.find(row => row.id === 'mac-device');
    laptop.ipv4 = laptop.currentIpv4 = laptop.reservationIpv4 = macRule.effectiveIp = '10.0.0.32';
    laptop.stable = true;
    bv('refresh').click();
    await wait();
    const laptopRow = bv('device-list').querySelector('[aria-label="Edit Laptop"]').closest('tr');
    assert(laptopRow.textContent.includes('10.0.0.32') && laptopRow.textContent.includes('Follows MAC address') &&
        !laptopRow.textContent.includes('On Demand'), 'The saved MAC rule must follow the address and show its saved On Demand setting.');
    laptopRow.querySelector('[aria-label="Edit Laptop"]').click();
    assert(bv('ip').value === '10.0.0.32' && bv('device-bind-mac').checked && !bv('device-on-demand').checked,
        'Editing a MAC-bound rule must use the effective address and preserve the saved controls.');
    bv('close-assignment').click();
    macRule.effectiveIp = '';
    laptop.online = false;
    bv('refresh').click();
    await wait();
    const waitingLaptop = bv('device-list').querySelector('[aria-label="Edit Laptop"]').closest('tr');
    assert(waitingLaptop.textContent.includes('Waiting for DHCP') && waitingLaptop.cells[1].textContent.includes('10.0.0.32') &&
        waitingLaptop.cells[1].textContent.includes('Saved IP 10.0.0.31') &&
        waitingLaptop.cells[0].querySelector('.bv-offline')?.textContent === 'Offline',
        'An offline MAC rule retains the previous saved IP and the most recent observed lease.');
    reply.dashboard.devices = reply.dashboard.devices.filter(device => device !== laptop);
    bv('refresh').click();
    await wait();
    const offlineLaptop = bv('device-list').querySelector('[aria-label="Edit Laptop"]').closest('tr');
    assert(offlineLaptop.cells[0].querySelector('.bv-offline') && offlineLaptop.cells[1].textContent.includes('10.0.0.31') &&
        offlineLaptop.cells[1].textContent.includes('Saved IP'),
        'An undiscovered device must keep its saved rule and IPv4 address visible.');
    offlineLaptop.querySelector('[aria-label="Edit Laptop"]').click();
    assert(bv('ip').value === '10.0.0.31' && !bv('device-on-demand').disabled,
        'A MAC rule waiting for DHCP must remain editable.');
    bv('device-kill').checked = false;
    bv('assign-form').requestSubmit(bv('save-device'));
    await wait();
    assert(requests.some(x => x.action === 'assign' && x.data.id === 'mac-device' && x.data.bindMac &&
        x.data.ip === '10.0.0.31' && x.data.killSwitch === false && x.data.reserveIp === false),
        'Editing an offline MAC rule must save the existing rule without attempting to reserve an old address.');
    assert(bv('tailnet-devices').hidden && !bv('local-routing').hidden,
        'Local coverage shows the local policy and LAN devices.');
    bv('routing-scope').value = 'tailscale';
    bv('routing-scope').dispatchEvent(new Event('change'));
    assert(!bv('tailnet-devices').hidden && bv('lan-devices').hidden && bv('local-routing').hidden &&
        !bv('tailnet-coverage-panel').hidden && !document.getElementById('bv-tailnet-count') &&
        bv('observed').textContent.includes('1 online') &&
        bv('tailnet-snat-note').textContent.includes('Disable SNAT'),
        'Tailscale coverage shows only its own policy and peers.');
    bv('tailnet-coverage').value = 'network';
    bv('tailnet-network-mode').value = 'multi';
    bv('tailnet-network-mode').dispatchEvent(new Event('input', {bubbles:true}));
    assert(bv('tailnet-network-kill').disabled && !bv('tailnet-network-kill').checked &&
        bv('tailnet-coverage-note').textContent.includes('Choose a base server to enable Kill Switch'),
        'Tailscale Multi-Path without a base server must not offer Kill Switch.');
    bv('tailnet-network-mode').value = 'full_multi';
    bv('tailnet-network-profile').value = 'vpn1';
    bv('tailnet-network-mode').dispatchEvent(new Event('input', {bubbles:true}));
    assert(bv('tailnet-network-profile').required && !bv('tailnet-network-kill-field').hidden &&
        bv('tailnet-network-profile-label').textContent === 'Base server',
        'Combined Tailscale coverage requires its own base server.');
    bv('tailnet-coverage-form').requestSubmit(bv('save-tailnet-routing'));
    await wait();
    assert(reply.dashboard.settings.tailnetEnabled === false && bv('toggle-tailnet-routing').textContent === 'Enable VPN' &&
        getComputedStyle(bv('toggle-tailnet-routing')).backgroundColor === 'rgb(24, 116, 73)',
        'Tailscale Save must not enable routing.');
    bv('tailnet-network-mode').value = 'disabled';
    bv('tailnet-network-mode').dispatchEvent(new Event('input', {bubbles:true}));
    bv('tailnet-coverage-form').requestSubmit(bv('save-tailnet-routing'));
    await wait();
    assert(requests.some(x => x.action === 'tailnetRouting' && x.data.coverage === 'network' &&
        x.data.networkMode === 'disabled' && x.data.networkProfile === ''),
        'Whole-Network Tailscale must save No VPN or Proxy without requiring a server.');
    bv('tailnet-network-mode').value = 'full_multi';
    bv('tailnet-network-profile').value = 'vpn1';
    bv('tailnet-network-mode').dispatchEvent(new Event('input', {bubbles:true}));
    bv('tailnet-coverage-form').requestSubmit(bv('save-tailnet-routing'));
    await wait();
    bv('tailnet-coverage-form').requestSubmit(bv('toggle-tailnet-routing'));
    await wait();
    assert(requests.some(x => x.action === 'tailnetRouting' && x.data.networkProfile === 'vpn1' &&
        !Object.hasOwn(x.data, 'interfaces')) && reply.dashboard.settings.coverage === 'device' &&
        reply.dashboard.settings.tailnetCoverage === 'network' && bv('toggle-tailnet-routing').hidden &&
        !bv('tailnet-routing-enabled').hidden && bv('tailnet-routing-enabled').textContent === 'VPN routing enabled',
        'Saving Whole-Network Tailscale coverage must not change Local device coverage.');
    bv('tailnet-base-test').querySelector('button').click();
    await wait();
    const baseResult = bv('tailnet-base-test').querySelector('[data-test-result]');
    assert(requests.some(x => x.action === 'pingTailnetBase') && baseResult.dataset.result === 'pass' &&
        baseResult.textContent.includes('22.4 ms'),
        'The Tailscale base Ping returns its latency without waiting for device traffic diagnostics.');
    bv('tailnet-coverage').value = 'device';
    bv('tailnet-coverage').dispatchEvent(new Event('input', {bubbles:true}));
    bv('tailnet-coverage-form').requestSubmit(bv('save-tailnet-routing'));
    await wait();
    assert(bv('toggle-tailnet-routing').hidden && reply.dashboard.settings.tailnetEnabled === true &&
        reply.dashboard.settings.enabled === true,
        'Active Tailscale routing shows status without a Disable button or changing Local routing.');
    assert(bv('tailnet-coverage-note').textContent.includes('Unassigned Tailscale peers use the local ISP') &&
        bv('tailnet-device-list').querySelector('[aria-label="Edit Remote iPad"]').closest('tr').textContent.includes('No VPN or Proxy · local ISP'),
        'Device coverage must show local ISP as the default for unassigned Tailscale peers.');
    bv('tailnet-device-list').querySelector('[aria-label="Edit Remote iPad"]').click();
    assert(bv('ip').value === '100.101.102.104' && bv('ipv6').value === 'fd7a:115c:a1e0::104' &&
        bv('interface').value === 'opt2' && bv('device-kind').value === 'tailnet', 'Existing gateway link rules must remain available.');
    bv('close-assignment').click();
    reply.dashboard.settings.tailscaleInterfaces = [];
    reply.dashboard.settings.tailscaleSetup = {ready:false, disableSnat:true, reason:'Apply Tailscale settings from the LAN.'};
    bv('refresh').click();
    await wait();
    bv('tailnet-device-list').querySelector('[aria-label="Edit Remote iPad"]').click();
    assert(bv('assignment-interface-field').hidden && bv('save-device').disabled &&
        bv('route-note').textContent.includes('Apply Tailscale settings'), 'Unconfigured exit node must give an actionable message.');
    bv('close-assignment').click();
    reply.dashboard.settings.tailscaleSetup = {ready:true, disableSnat:true, reason:''};
    bv('refresh').click();
    await wait();
    bv('tailnet-device-list').querySelector('[aria-label="Edit Remote iPad"]').click();
    assert(bv('assignment-interface-field').hidden && !bv('interface').required &&
        bv('interface').value === 'tailscale0' && !bv('switch-now') &&
        bv('device-on-demand').disabled && bv('device-on-demand-field').hidden && bv('device-bind-mac-field').hidden,
        'Native peer rules must select the Tailscale interface automatically without a reconnect toggle.');
    bv('profile').value = 'vpn1';
    bv('assign-form').requestSubmit(bv('save-device'));
    await wait();
    assert(requests.some(x => x.action === 'assign' && x.data.kind === 'tailnet' && x.data.interface === 'tailscale0' &&
        x.data.ip === '100.101.102.104' && x.data.profile === 'vpn1' && x.data.onDemand === false &&
        !Object.hasOwn(x.data, 'bindMac') && !Object.hasOwn(x.data, 'switchNow')),
        'Selecting a native exit peer must submit both the interface and the chosen VPN server.');
    reply.dashboard.tailnetDevices[0].online = false;
    bv('refresh').click();
    await wait();
    const offlinePeer = bv('tailnet-device-list').querySelector('[aria-label="Edit Remote iPad"]').closest('tr');
    assert(offlinePeer.cells[0].querySelector('.bv-offline')?.textContent === 'Offline' &&
        offlinePeer.textContent.includes('Always on'),
        'An offline Tailscale device keeps its VPN ready.');
    offlinePeer.querySelector('[aria-label="Edit Remote iPad"]').click();
    assert(bv('device-on-demand').disabled && bv('device-on-demand-field').hidden,
        'Tailscale peer rules keep the VPN ready even while the peer is offline.');
    bv('close-assignment').click();
    reply.dashboard.settings.tailscaleSetup = {ready:false, disableSnat:true, reason:'Tailscale is disconnected.'};
    bv('refresh').click();
    await wait();
    bv('tailnet-device-list').querySelector('[aria-label="Edit Remote iPad"]').click();
    assert(!bv('save-device').disabled && bv('identity').textContent.includes('Changes are saved'),
        'An existing native Tailscale rule can be edited while the exit node is offline.');
    bv('assign-form').requestSubmit(bv('save-device'));
    await wait();
    assert(requests.some(x => x.action === 'assign' && x.data.id === 'tailnet1' && x.data.interface === 'tailscale0' &&
        x.data.ip === '100.101.102.104'),
        'An offline Tailscale edit preserves the identity of the previously verified rule.');
    reply.dashboard.settings.tailscaleSetup = {ready:true, disableSnat:true, reason:''};
    reply.dashboard.tailnetDevices = [];
    bv('refresh').click();
    await wait();
    assert(!bv('add-tailnet-peer').hidden,
        'A missing peer needs a manual IP fallback in Network Settings.');
    bv('add-tailnet-peer').click();
    bv('ip').value = '100.101.102.104';
    bv('profile').value = 'vpn1';
    assert(bv('ipv6-field').hidden && !bv('ipv6').required && bv('assign-form').checkValidity(),
        'Manual native lookup only needs the Tailscale IPv4 address.');
    bv('assign-form').requestSubmit(bv('save-device'));
    await wait();
    assert(requests.some(x => x.action === 'assign' && x.data.kind === 'tailnet' &&
        x.data.ip === '100.101.102.104' && x.data.ipv6 === '' && x.data.profile === 'vpn1'),
        'A missing peer must be looked up by IPv4 when saving the chosen server.');
    const tailnetTable = bv('tailnet-device-list');
    const peerPing = tailnetTable.querySelector('[data-test-result="device:tailnet1"]').closest('td');
    assert(peerPing.dataset.label === 'Settings' && peerPing.querySelector('[role="status"]').textContent === '' &&
        [...peerPing.querySelectorAll('.bv-device-test-slot > button')].map(control => control.textContent).join(',') ===
            'Test' &&
        [...peerPing.querySelectorAll('.bv-device-edit-actions > button')].slice(-3).map(control => control.textContent).join(',') ===
            'Save,Edit,Cancel' && Boolean(peerPing.querySelector('.bv-device-ping')
                .compareDocumentPosition(peerPing.querySelector('[aria-label^="Save routing"]')) & Node.DOCUMENT_POSITION_FOLLOWING),
        'The Tailscale row must keep Test and its result separate from the right-aligned Save, Edit, and Cancel.');
    const editActionsBeforeTest = peerPing.querySelector('.bv-device-edit-actions').getBoundingClientRect();
    const testSlotBeforeTest = peerPing.querySelector('.bv-device-test-slot').getBoundingClientRect();
    tailnetTable.querySelector('[aria-label="Test Remote iPad"]').click();
    await wait();
    const latency = peerPing.querySelector('.bv-ping-error');
    assert(peerPing.querySelector('[role="status"]').textContent === '22.4 ms' && latency.hidden &&
        Math.abs(peerPing.querySelector('.bv-device-edit-actions').getBoundingClientRect().right -
            editActionsBeforeTest.right) < 1 &&
        Math.abs(peerPing.querySelector('.bv-device-test-slot').getBoundingClientRect().width -
            testSlotBeforeTest.width) < 1 &&
        requests.some(x => x.action === 'pingDeviceRoute' && x.data.id === 'tailnet1'),
        'Tailscale Test must update its result without moving Save, Edit, or Cancel.');
    tailnetTraffic = 'failed';
    tailnetTable.querySelector('[aria-label="Test Remote iPad"]').click();
    await wait();
    assert(latency.textContent === 'Fail' && !latency.hidden,
        'A failed fast Ping shows Fail without waiting for a full route diagnostic.');
    latency.click();
    assert(bv('ping-dialog-detail').textContent.includes('base tunnel is not the active device route'),
        'A failed fast Ping keeps the specific reason available.');
    bv('ping-dialog').close();
    tailnetTraffic = 'unseen';
    assert(!tailnetTable.querySelector('[aria-label="Disable Remote iPad"]'),
        'Active Tailscale device rules have no Disable button.');
    reply.dashboard.assignments.find(row => row.id === 'tailnet1').paused = true;
    bv('refresh').click();
    await wait();
    assert(tailnetTable.textContent.includes('Disabled') && !tailnetTable.querySelector('[aria-label="Test Remote iPad"]') &&
        reply.dashboard.assignments.find(row => row.id === 'tailnet1').profile === 'vpn1',
        'Pausing a Tailscale rule must retain the server and hide Ping.');
    tailnetTable.querySelector('[aria-label="Enable Remote iPad"]').click();
    await wait();
    assert(tailnetTable.querySelector('[aria-label="Test Remote iPad"]') &&
        requests.some(x => x.action === 'setTailnetRuleEnabled' && x.data.id === 'tailnet1' && x.data.enabled),
        'Re-enabling a Tailscale rule restores the saved route and Ping.');
    tailnetTable.querySelector('[aria-label="Edit Remote iPad"]').click();
    bv('mode').value = 'full_multi';
    bv('mode').dispatchEvent(new Event('change'));
    assert(bv('profile').required && bv('profile-label').textContent === 'Base server' &&
        bv('device-kill').checked && !bv('device-kill').disabled && bv('failure-field').hidden &&
        bv('route-note').textContent.includes('Explicit Bypass destinations use direct internet'),
        'Combined Tailscale rules offer an enabled Kill Switch with a base server.');
    bv('device-kill').click();
    assert(!bv('device-kill').checked && bv('route-note').textContent.includes('default traffic uses direct internet'),
        'A Tailscale combined rule explains ISP fallback when its Kill Switch is off.');
    bv('assign-form').requestSubmit(bv('save-device'));
    await wait();
    assert(requests.some(x => x.action === 'assign' && x.data.kind === 'tailnet' && x.data.mode === 'full_multi' &&
        x.data.profile === 'vpn1' && x.data.failure === 'wan' && x.data.killSwitch === false && x.data.onDemand === false) &&
        tailnetTable.querySelector('[aria-label="Test Remote iPad"]') && tailnetTable.textContent.includes('Base VPN + Multi-Path'),
        'A combined Tailscale rule saves Kill Switch off and retains its Ping test.');
    Object.assign(reply.dashboard.assignments[0], {mode:'full',profile:'vpn1'});
    bv('refresh').click();
    await wait();
    bv('device-list').querySelector('[aria-label="Test <b>Device rule</b>"]').click();
    await wait();
    assert(bv('device-list').querySelector('[data-test-result="device:device1"]').textContent.includes('22.4 ms') &&
        requests.some(x => x.action === 'pingDeviceRoute' && x.data.id === 'device1'), 'LAN rules use the same fast Ping check.');
    const deviceRuleRow = bv('device-list').querySelector('[aria-label="Edit <b>Device rule</b>"]').closest('tr');
    bv('local').dispatchEvent(new Event('input', {bubbles:true}));
    assert(bv('device-list').contains(deviceRuleRow), 'Typing a draft local network must not rebuild device rows.');
    bv('device-list').querySelector('[aria-label="Edit <b>Device rule</b>"]').click();
    bv('device-kill').checked = false;
    bv('mode').value = 'full_multi';
    bv('mode').dispatchEvent(new Event('change'));
    assert(!bv('device-kill').checked && !bv('device-kill').disabled &&
        bv('route-note').textContent.includes('default traffic uses direct internet'),
        'Combined LAN rule allows Kill Switch off and explains direct fallback.');
    bv('mode').value = 'full';
    bv('mode').dispatchEvent(new Event('change'));
    assert(!bv('device-kill').checked && !bv('device-kill').disabled, 'Switching away from combined mode should restore the draft preference.');
    bv('mode').value = 'multi';
    bv('mode').dispatchEvent(new Event('change'));
    assert(bv('device-kill').disabled && !bv('device-kill').checked &&
        bv('route-note').textContent.includes('Choose a base server to enable Kill Switch'),
        'A Multi-Path device without a base server must not offer Kill Switch.');
    bv('mode').value = 'full_multi';
    bv('mode').dispatchEvent(new Event('change'));
    bv('assign-form').requestSubmit(bv('save-device'));
    await wait();
    assert(requests.some(x => x.action === 'assign' && x.data.kind === 'lan' && x.data.mode === 'full_multi' &&
        x.data.profile === 'vpn1' && x.data.failure === 'wan' && x.data.killSwitch === false),
        'LAN rules submit a combined mode with Kill Switch off and direct fallback.');
    reply.dashboard.settings.killSwitchIpv6Interfaces = ['lan'];
    reply.dashboard.settings.killSwitchUnboundInterfaces = ['lan'];
    bv('refresh').click();
    await wait();
    assert(bv('current-routing').textContent.includes('Public IPv6 blocked on igc0') &&
        bv('current-routing').textContent.includes('until protected devices have confirmed IPv4 addresses') &&
        bv('device-list').textContent.includes('Internet is blocked on this interface until the protected device has a confirmed IPv4 address.'),
        'The dashboard must explain IPv6 coverage and the temporary IPv4 block for an unbound protected device.');
    delete reply.dashboard.settings.killSwitchIpv6Interfaces;
    delete reply.dashboard.settings.killSwitchUnboundInterfaces;
    bv('routing-scope').value = 'local';
    bv('routing-scope').dispatchEvent(new Event('change'));
    bv('coverage').value = 'network';
    bv('network-mode').value = 'full';
    bv('network-mode').dispatchEvent(new Event('input', {bubbles:true}));
    bv('network-profile').value = 'vpn1';
    bv('network-profile').dispatchEvent(new Event('input', {bubbles:true}));
    assert(!bv('network-kill-field').hidden && bv('network-kill').checked &&
        bv('network-kill-field').previousElementSibling.contains(bv('managed')),
        'Whole-Network coverage did not show Kill Switch below Interface.');
    assert(!bv('network-profile-field').hidden && bv('coverage-note').textContent.includes('Canada'),
        'network exit selection had no visible effect');
    reply.dashboard.profiles.push({id:'proxy1', name:'Chicago proxy', kind:'proxy', node:'proxy-1', interface:'tun200'});
    bv('refresh').click();
    await wait();
    bv('network-profile').value = 'proxy1';
    bv('network-profile').dispatchEvent(new Event('input', {bubbles:true}));
    settingsError = 'LAN needs a Static IPv4 address on the router.';
    bv('settings-form').requestSubmit(bv('save-routing'));
    await wait();
    assert(bv('message-detail').textContent === settingsError && !bv('message-title').hidden &&
        bv('message').dataset.kind === 'danger' && getComputedStyle(bv('message')).color === 'rgb(142, 39, 60)' &&
        parseFloat(getComputedStyle(bv('message')).borderLeftWidth) > 1, 'Day error style is unreadable');
    assert(bv('network-profile').value === 'proxy1' && reply.dashboard.settings.coverage === 'device',
        'Rejected proxy routing must retain the selection, report a readable error, and preserve saved routing.');
    bv('appearance').value = 'night';
    bv('appearance').dispatchEvent(new Event('change'));
    assert(getComputedStyle(bv('message')).color === 'rgb(255, 211, 221)', 'Night error text lost contrast.');
    const dismiss = bv('message-dismiss');
    assert(!dismiss.hidden && dismiss.textContent === '×' && dismiss.getAttribute('aria-label') === 'Dismiss error',
        'Errors need a visible and labeled dismiss control.');
    dismiss.focus();
    dismiss.click();
    assert(bv('message').hidden && dismiss.hidden && bv('network-profile').value === 'proxy1' &&
        document.activeElement === document.querySelector('[data-bv-section="network"]'),
        'Dismissing the error must preserve the form and move focus to the current page.');
    bv('settings-form').requestSubmit(bv('save-routing'));
    await wait();
    assert(!bv('message').hidden && !dismiss.hidden && bv('message-detail').textContent === settingsError,
        'A later failure must reopen the error banner.');
    bv('appearance').value = 'day';
    bv('appearance').dispatchEvent(new Event('change'));
    settingsError = null;
    bv('settings-form').requestSubmit(bv('save-routing'));
    await wait();
    assert(requests.some(x => x.action === 'settings' && x.data.coverage === 'network' &&
        x.data.networkMode === 'full' && x.data.networkProfile === 'proxy1' && x.data.networkKillSwitch === true) &&
        bv('add-device').hidden && reply.dashboard.settings.networkProfile === 'proxy1',
        'Whole-Network proxy coverage settings did not apply.');
    assert(!dismiss.hidden && dismiss.getAttribute('aria-label') === 'Dismiss message',
        'Successful changes need a dismiss control as well.');
    dismiss.click();
    assert(bv('message').hidden && dismiss.hidden, 'Dismissing a success notice must clear it.');
    bv('network-mode').value = 'disabled';
    bv('network-mode').dispatchEvent(new Event('input', {bubbles:true}));
    bv('settings-form').requestSubmit(bv('save-routing'));
    await wait();
    assert(requests.some(x => x.action === 'settings' && x.data.coverage === 'network' &&
        x.data.networkMode === 'disabled' && x.data.networkProfile === ''),
        'Whole-Network Local must save No VPN or Proxy without requiring a server.');
    bv('network-mode').value = 'full';
    bv('network-profile').value = 'proxy1';
    bv('network-mode').dispatchEvent(new Event('input', {bubbles:true}));
    bv('settings-form').requestSubmit(bv('save-routing'));
    await wait();
    const networkAssign = reply.dashboard.assignments[0];
    assert(bv('device-list').textContent.includes('New console') &&
        bv('device-list').textContent.includes('Covered by network rule') &&
        bv('device-list').querySelector('[aria-label="Edit New console"]') &&
        bv('device-guide').textContent.includes('Only Devices I choose'),
        'Whole-Network coverage must let users edit discovered devices and explain individual assignments.');
    assert(!bv('device-list').querySelector('[aria-label^="Bypass VPN"]') &&
        bv('coverage-note').textContent.includes('Explicit Bypass destinations still use direct internet.'),
        'Checked Whole-Network Kill Switch keeps device-wide exceptions separate from destination Bypass.');
    bv('network-kill').click();
    bv('settings-form').requestSubmit(bv('save-routing'));
    await wait();
    bv('device-list').querySelector('[aria-label="Edit <b>Device rule</b>"]').click();
    assert(!bv('network-device').hidden && !bv('network-device-bypass-field').hidden && bv('assignment').hidden,
        'Editing a Whole-Network device must offer Bypass without changing its individual rule.');
    bv('network-device-name').value = 'Renamed LAN device';
    bv('network-device-form').requestSubmit(bv('save-network-device'));
    await wait();
    assert(networkAssign.label === 'Renamed LAN device' && networkAssign.mode === 'full' && networkAssign.profile === 'vpn1' &&
        bv('device-list').querySelector('[aria-label="Edit Renamed LAN device"]'),
        'A Whole-Network name edit must preserve the saved mode and server.');
    bv('device-list').querySelector('[aria-label="Bypass VPN for Renamed LAN device"]').click();
    await wait();
    assert(networkAssign.networkBypass === true && bv('device-list').textContent.includes('Direct internet'),
        'A saved device can bypass Whole-Network coverage from its row and show a confirmed direct route.');
    networkAssign.networkBypassStatus = 'guard';
    bv('refresh').click();
    await wait();
    assert(bv('device-list').textContent.includes('Direct internet unavailable'),
        'A loaded guard must show the direct route unavailable.');
    bv('device-list').querySelector('[aria-label="Bypass VPN for New console"]').click();
    assert(bv('network-device-bypass').checked && bv('network-device-note').textContent.includes('DHCP address'),
        'A new device bypass must identify its DHCP reservation before saving.');
    bv('network-device-form').requestSubmit(bv('save-network-device'));
    await wait();
    assert(requests.some(x => x.action === 'setNetworkDevice' && x.data.label === 'New console' &&
        x.data.ip === '10.0.0.30' && x.data.reserveIp === true && x.data.networkBypass === true),
        'Saving a new device bypass must store the current identity and exception.');
    bv('network-kill').click();
    bv('settings-form').requestSubmit(bv('save-routing'));
    await wait();
    assert(networkAssign.networkBypass === true && bv('device-list').textContent.includes('Bypass paused by Kill Switch') &&
        bv('device-list').querySelector('[aria-label="Use network rule for Renamed LAN device"]'),
        'Checking the Kill Switch must pause existing bypass preferences while still allowing removal.');
    reply.dashboard.settings.networkRouting = {lan:{gateway:'wg1',outage:true}};
    bv('refresh').click();
    await wait();
    assert(bv('current-routing').textContent.includes('Kill Switch blocking internet') &&
        bv('device-list').textContent.includes('Kill Switch blocking internet'),
        'Reported Whole-Network outage must override stale base and bypass statuses.');
    delete reply.dashboard.settings.networkRouting;
    bv('network-kill').click();
    bv('settings-form').requestSubmit(bv('save-routing'));
    await wait();
    bv('routing-scope').value = 'tailscale';
    bv('routing-scope').dispatchEvent(new Event('change'));
    bv('tailnet-coverage').value = 'network';
    bv('tailnet-coverage').dispatchEvent(new Event('input', {bubbles:true}));
    assert(!bv('tailnet-device-list').querySelector('[aria-label^="Bypass VPN"]'),
        'Tailscale peers use the independently saved network policy.');
    bv('tailnet-device-list').querySelector('[aria-label="Edit Remote iPad"]').click();
    assert(bv('network-device-bypass-field').hidden,
        'A saved Tailscale device name must be editable without a Whole-Network bypass control.');
    bv('network-device-name').value = 'Renamed iPad';
    bv('network-device-form').requestSubmit(bv('save-network-device'));
    await wait();
    assert(requests.some(x => x.action === 'setNetworkDevice' && x.data.id === 'tailnet1' &&
        x.data.label === 'Renamed iPad' && x.data.networkBypass === undefined) &&
        reply.dashboard.assignments.find(row => row.id === 'tailnet1').mode === 'full_multi',
        'Renaming a Tailscale peer must preserve its routing without submitting a bypass field.');
    bv('tailnet-coverage').value = 'device';
    bv('tailnet-coverage').dispatchEvent(new Event('input', {bubbles:true}));
    bv('routing-scope').value = 'local';
    bv('routing-scope').dispatchEvent(new Event('change'));
    bv('coverage').value = 'device';
    bv('coverage').dispatchEvent(new Event('input', {bubbles:true}));
    assert(!bv('device-list').querySelector('[aria-label^="Bypass VPN"], [aria-label^="Use network rule"]'),
        'Only Devices I choose must hide Whole-Network bypass controls.');
    assert(bv('device-list').querySelector('[aria-label="Edit New console"]').closest('tr').textContent.includes('No individual rule'),
        'A device saved for Whole-Network coverage alone must stay unassigned in individual coverage.');
    bv('device-list').querySelector('[aria-label="Edit Renamed LAN device"]').click();
    assert(!bv('assignment').hidden && bv('network-device').hidden && bv('profile').value === 'vpn1',
        'Only Devices I choose must still show the saved individual assignment.');
    bv('close-assignment').click();
    bv('coverage').value = 'network';
    bv('coverage').dispatchEvent(new Event('input', {bubbles:true}));
    bv('device-list').querySelector('[aria-label="Use network rule for Renamed LAN device"]').click();
    await wait();
    assert(networkAssign.networkBypass === false && networkAssign.mode === 'full' &&
        bv('device-list').querySelector('[aria-label="Bypass VPN for Renamed LAN device"]'),
        'Removing a Whole-Network bypass must preserve the individual rule.');
    assert(!dismiss.hidden && dismiss.getAttribute('aria-label') === 'Dismiss message',
        'Success messages must keep a labeled dismiss control.');
    bv('network-kill').click();
    bv('network-mode').value = 'multi';
    bv('network-mode').dispatchEvent(new Event('input', {bubbles:true}));
    assert(bv('network-kill').disabled && !bv('network-kill').checked &&
        bv('coverage-note').textContent.includes('Choose a base server to enable Kill Switch'),
        'Local Whole-Network Multi-Path without a base server must not offer Kill Switch.');
    bv('network-mode').value = 'full_multi';
    bv('network-mode').dispatchEvent(new Event('input', {bubbles:true}));
    bv('network-profile').value = '';
    assert(bv('network-profile').required && !bv('network-profile').checkValidity() &&
        bv('network-profile-label').textContent === 'Base server' && bv('network-kill').checked && !bv('network-kill').disabled,
        'Combined network mode must require a base server and allow toggling the Kill Switch.');
    bv('network-profile').value = 'proxy1';
    bv('network-profile').dispatchEvent(new Event('input', {bubbles:true}));
    assert(bv('coverage-note').textContent.includes('Default traffic uses Chicago proxy') &&
        bv('coverage-note').textContent.includes('Matching destinations use their Multi-Path servers.'),
        'Combined network mode must describe both the base server and the domain overrides.');
    bv('settings-form').requestSubmit(bv('save-routing'));
    await wait();
    assert(requests.some(x => x.action === 'settings' && x.data.coverage === 'network' &&
        x.data.networkMode === 'full_multi' && x.data.networkProfile === 'proxy1' && x.data.networkKillSwitch === true) &&
        bv('current-routing').textContent.includes('Whole-Network + Multi-Path'),
        'Whole-Network + Multi-Path settings did not apply.');
    bv('network-kill').click();
    assert(!bv('network-kill').checked && bv('coverage-note').textContent.includes('uses direct internet if it goes offline'),
        'The draft must explain direct fallback with Kill Switch off.');
    bv('settings-form').requestSubmit(bv('save-routing'));
    await wait();
    bv('refresh').click();
    await wait();
    assert(!bv('network-kill').checked && !bv('network-kill').disabled &&
        reply.dashboard.settings.networkKillSwitch === false && bv('current-routing').textContent.includes('Kill Switch off'),
        'Combined network coverage must submit and reload the saved Kill Switch off state.');
    bv('network-kill').click();
    bv('settings-form').requestSubmit(bv('save-routing'));
    await wait();
    assert(bv('network-kill').checked && reply.dashboard.settings.networkKillSwitch === true &&
        bv('current-routing').textContent.includes('Kill Switch on'),
        'Combined network coverage must allow turning the Kill Switch back on.');
    reply.dashboard.settings.networkRouting = {lan:{gateway:'tun200', outage:false, statusKnown:true, blockedServices:1}};
    const renderedService = bv('service-list').firstElementChild;
    reply.dashboard.services.push({id:'youtube-demo', name:'YouTube', domains:['youtube.com','googlevideo.com'],
        profile:'vpn1', routing:{lan:{gateway:'wg1'}}},
    {id:'unavailable-demo', name:'Unavailable route', domains:['example.net'], profile:'vpn1',
        routing:{lan:{guard:true, gateway:null}}},
    {id:'c86dbf82-a3ed-431d-a166-7c61f5dfa451', name:'Netflix', stored:true, domains:[], entryCount:283, profile:'', scope:'both'},
    {id:'b8d4493f-1cf5-486d-92c5-c365ea3c7b13', name:'China Rules', managed:true, domains:[], entryCount:0, profile:'', scope:'both'},
    {id:'030a8fd7-4a18-4a2b-9b82-a4e67c397102', name:'China Rules', managed:true, domains:[], entryCount:0, profile:'', scope:'both'});
    reply.dashboard.youtubeRules = {available:true, domains:8, ipv4:17205, ipv6:17052, updated:1794792807};
    reply.dashboard.netflixRules = {available:true, domains:243, ipv4:25, ipv6:15, updated:1794792807};
    bv('refresh').click();
    await wait();
    const effectiveRow = bv('device-list').querySelector('[aria-label="Edit Renamed LAN device"]').closest('tr');
    assert(bv('current-routing').textContent.includes('Chicago proxy · 1 Multi-Path list blocked') &&
        bv('coverage-note').textContent.includes('only its destinations are blocked') &&
        effectiveRow.cells[4].textContent.includes('Configured server · Chicago proxy') &&
        !effectiveRow.cells[4].textContent.includes('On Demand') &&
        !bv('current-routing').textContent.includes('Kill Switch blocking internet'),
        'A healthy base stays visible and the device row must show the effective network policy while an override is blocked.');
    assert(bv('service-list').firstElementChild === renderedService &&
        !bv('service-list').textContent.includes('YouTube'), 'Refresh must defer rendering the hidden Multi-Path panel.');
    document.querySelector('[data-bv-section="smart"]').click();
    assert(bv('smart-status').textContent === 'Routing: Local / Tailscale' &&
        !bv('service-scope') && !bv('use-lan'),
        'Multi-Path must always show its fixed Local / Tailscale routing scope.');
    assert(bv('service-list').rows[0].cells[0].textContent.includes('China Rules'),
        'The built-in China Rules list must stay above saved custom Multi-Path lists.');
    const netflixCustomRow = [...bv('service-list').rows].find(row => row.cells[0].firstChild.textContent === 'Netflix');
    assert([...bv('service-list').rows].slice(0, 2).map(row => row.cells[0].firstChild.textContent).join('|') ===
        'China Rules|Youtube + (TV & Music)' &&
        bv('service-list').rows[1].cells[0].textContent.includes('entries') &&
        netflixCustomRow.cells[0].textContent.includes('283 entries') &&
        bv('service-list').rows[1].querySelector('.bv-china-details').textContent.includes('8 domains') &&
        bv('service-list').rows[1].querySelector('.bv-china-details').textContent.includes('YouTube list') &&
        bv('service-list').rows[1].querySelector('[aria-label="Update Youtube + (TV & Music)"]') &&
        !netflixCustomRow.querySelector('[aria-label="Update Netflix"]') &&
        netflixCustomRow.querySelector('[aria-label="Remove Netflix"]'),
        'China and YouTube stay managed while Netflix becomes a normal editable list.');
    const appearanceBeforeManyServices = bv('appearance').value;
    bv('appearance').value = 'lookout';
    bv('appearance').dispatchEvent(new Event('change'));
    sectionButton('smart').click();
    const serviceCards = [...bv('service-list').rows];
    const serviceScroll = bv('service-list').closest('.bv-scroll');
    const multiPathBackground = getComputedStyle(bv('smart-page')).backgroundColor;
    const managedActions = serviceCards.find(row => row.querySelector('[aria-label^="Update "]'))
        ?.querySelector('td.bv-service-actions');
    assert(serviceCards.length >= 5 && serviceCards.every(row =>
        getComputedStyle(row).display === 'grid' && row.scrollWidth <= row.clientWidth + 1 &&
        getComputedStyle(row).backgroundColor !== multiPathBackground) &&
        serviceScroll.scrollWidth <= serviceScroll.clientWidth + 1 &&
        document.documentElement.scrollWidth <= window.innerWidth + 1,
        'Lookout Multi-Path must fit several built-in and custom rule widgets without sideways scrolling.');
    assert(managedActions && getComputedStyle(managedActions, '::before').content === '"Actions"' &&
        getComputedStyle(managedActions, '::before').flexBasis === '100%' &&
        [...managedActions.querySelectorAll('button')].every(button =>
            button.getBoundingClientRect().top > managedActions.getBoundingClientRect().top + 15),
        'Lookout Multi-Path must put the Actions heading above Test, Edit, and Update.');
    bv('appearance').value = appearanceBeforeManyServices;
    bv('appearance').dispatchEvent(new Event('change'));
    sectionButton('smart').click();
    assert([...bv('service-preset').options].map(option => option.textContent).join('|') ===
        'Custom list|Hulu|WhatsApp', 'Only Hulu and WhatsApp should be editable presets.');
    let chinaRow = [...bv('service-list').rows].find(row => row.cells[0].textContent.includes('China Rules'));
    const getChinaRules = chinaRow.querySelector('[aria-label="Update China Rules"]');
    assert(chinaRow.cells[0].textContent.includes('Update required') && getChinaRules.textContent === 'Get Rules',
        'An uninitialized China list must explain that its rule data must be fetched first.');
    getChinaRules.click();
    await wait();
    chinaRow = [...bv('service-list').rows].find(row => row.cells[0].textContent.includes('China Rules'));
    const chinaSummary = chinaRow.cells[0].querySelector('small.text-muted')?.textContent || '';
    assert(requests.some(request => request.action === 'updateChinaRules' && request.method === 'POST' &&
        JSON.stringify(request.data) === '{}') && chinaRow.querySelector('[aria-label="Update China Rules"]').textContent === 'Update' &&
        /17[.,]7\s*[kK] entries/.test(chinaSummary) && !chinaSummary.includes('domains') &&
        chinaRow.querySelector('.bv-china-details').hidden &&
        bv('message-detail').textContent === 'China Rules applied.',
        'Get Rules must show one combined count and keep the breakdown behind Details.');
    chinaRow.querySelector('[aria-label="Show details about China Rules"]').click();
    assert(!chinaRow.querySelector('.bv-china-details').hidden &&
        chinaRow.querySelector('.bv-china-details').textContent.includes('12,000 domains · 5,000 IPv4 · 700 IPv6') &&
        chinaRow.querySelector('.bv-china-details').textContent.includes('Shadow mode: it evaluates matches but does not change routing') &&
        chinaRow.querySelector('.bv-china-details').textContent.includes('IPv4 and IPv6 network ranges') &&
        chinaRow.querySelector('.bv-china-details').textContent.includes('Last repository update:') &&
        chinaRow.querySelector('.bv-china-details').textContent.includes('Next scheduled pull:') &&
        ![...chinaRow.querySelectorAll('button')].some(button => /Enable Advanced|Disable Advanced/.test(button.textContent)),
        'Details must explain rule coverage and Shadow behavior without the unclear Advanced label.');
    const chinaDestination = chinaRow.cells[1].querySelector('select');
    chinaDestination.value = 'vpn1';
    chinaDestination.dispatchEvent(new Event('change'));
    serviceOverlapError = true;
    chinaRow.cells[1].querySelector('form button').click();
    await wait();
    assert(!bv('message-more').hidden && !bv('message-more').open &&
        bv('message-overlap').textContent.includes('British TV entry .uk overlaps Netflix entry netflix.co.uk'),
        'A rejected Multi-Path save must offer specific conflict details without changing the saved route.');
    bv('message-more').querySelector('summary').click();
    assert(bv('message-more').open, 'The overlap Details control must open.');
    chinaRow.cells[1].querySelector('form button').click();
    await wait();
    assert(requests.some(request => request.action === 'setServiceDestination' && request.data.id === '030a8fd7-4a18-4a2b-9b82-a4e67c397102' &&
        request.data.profile === 'vpn1') && reply.dashboard.services.find(service => service.id === '030a8fd7-4a18-4a2b-9b82-a4e67c397102').profile === 'vpn1',
        'A China list can be assigned after Get Rules completes.');
    [...bv('service-list').rows].find(row => row.cells[0].firstChild.textContent === 'China Rules')
        .querySelector('[aria-label="Edit China Rules"]').click();
    assert(!bv('managed-service-form').hidden && bv('service-form').hidden &&
        bv('managed-service-title').textContent === 'Edit China Rules',
        'The fixed China list must have a dedicated additions and exclusions editor.');
    bv('managed-service-include').value = 'extra.example.cn';
    bv('managed-service-exclude').value = '.uk';
    bv('managed-service-form').querySelector('button[type="submit"]').click();
    await wait();
    assert(requests.some(request => request.action === 'saveManagedService' && request.data.include === 'extra.example.cn' &&
        request.data.exclude === '.uk') && bv('managed-service-form').hidden && !bv('service-form').hidden,
        'Built-in additions and exclusions must save and return to the list editor.');
    const youtubeRow = [...bv('service-list').rows].find(row => row.cells[0].firstChild.textContent === 'YouTube');
    youtubeRow.querySelector('[aria-label="Test server for YouTube"]').click();
    await wait();
    assert(requests.some(x => x.action === 'testExit' && x.data.id === 'vpn1') &&
        youtubeRow.querySelector('.bv-service-ping').textContent.includes('45.2 ms') &&
        !youtubeRow.querySelector('.bv-service-ping').textContent.includes('HTTPS') &&
        !document.getElementById('bv-service-test-dialog'),
        'Multi-Path Ping must show the selected server result inline without a popup.');
    let listDownload;
    let listBlob;
    const nativeListLink = HTMLAnchorElement.prototype.click;
    const nativeListBlob = URL.createObjectURL;
    HTMLAnchorElement.prototype.click = function () { listDownload = this.download; };
    URL.createObjectURL = function (blob) { listBlob = blob; return 'blob:fixture-list'; };
    try {
        youtubeRow.querySelector('[aria-label="Download YouTube list"]').dispatchEvent(
            new MouseEvent('click', {bubbles: true, cancelable: true}));
    } finally {
        HTMLAnchorElement.prototype.click = nativeListLink;
        URL.createObjectURL = nativeListBlob;
    }
    assert(listDownload === 'YouTube.txt' && (await listBlob.text()).includes('youtube.com') &&
        youtubeRow.cells[0].querySelector('.bv-service-link')?.textContent === 'Download' &&
        !youtubeRow.cells[4].textContent.includes('Download'),
        'A saved Multi-Path list must download from the service name cell.');
    const multiPathActions = [...youtubeRow.cells[4].querySelectorAll('button')].map(button => button.textContent).join(',');
    assert(multiPathActions === 'Test,Edit,Remove',
        'Multi-Path row actions must be Test, Edit, Remove; found ' + multiPathActions + '.');
    const downRow = [...bv('service-list').rows].find(row => row.cells[0].textContent.includes('Unavailable route'));
    assert(downRow.cells[2].textContent.includes('Selected server unavailable · Matching traffic blocked') &&
        !youtubeRow.cells[2].textContent.includes('Matching traffic blocked'),
        'A failed override should only change the status for its matching service.');
    exitTestError = 'Selected server unavailable. Matching traffic is blocked';
    downRow.querySelector('[aria-label="Test server for Unavailable route"]').click();
    await wait();
    assert(downRow.querySelector('.bv-service-ping').textContent === 'Fail' &&
        downRow.querySelector('.bv-service-ping').dataset.result === 'fail',
        'A failed Multi-Path ping must appear in the row.');
    exitTestError = null;
    reply.dashboard.settings.networkRouting.lan = {gateway:null, outage:true, statusKnown:true, blockedServices:0};
    bv('refresh').click();
    await wait();
    const youtubeServiceRow = [...bv('service-list').rows].find(row => row.cells[0].firstChild.textContent === 'YouTube');
    assert(bv('current-routing').textContent.includes('Base server unavailable · Default traffic blocked') &&
        youtubeServiceRow.cells[1].textContent.includes('Canada') &&
        youtubeServiceRow.cells[2].textContent.includes('Local / Tailscale · Active') &&
        !youtubeServiceRow.cells[2].textContent.includes('lan'),
        'The server belongs in its own column and routing must use the fixed scope without an interface name.');
    delete reply.dashboard.settings.networkRouting;
    reply.dashboard.services = reply.dashboard.services.filter(service => !['youtube-demo', 'unavailable-demo'].includes(service.id));
    reply.dashboard.services.push({id:'bypass-demo', name:'Direct test', domains:['example.net'], profile:'bypass', scope:'local',
        routing:{lan:{bypass:true}}});
    bv('refresh').click();
    await wait();
    const directServiceRow = () => [...bv('service-list').rows].find(row => row.cells[0].textContent.includes('Direct test'));
    assert(directServiceRow().cells[2].textContent.includes('Direct internet'),
        'An explicit Bypass destination stays direct while the Kill Switch is enabled.');
    reply.dashboard.settings.networkKillSwitch = false;
    reply.dashboard.services.at(-1).routing = {lan:{bypass:true}, opt1:{bypass:false, guard:true}};
    bv('refresh').click();
    await wait();
    const directRow = directServiceRow();
    assert(directRow.cells[2].textContent.includes('Direct internet') &&
        directRow.cells[2].textContent.includes('Direct internet unavailable'),
        'Bypass status must distinguish a direct route from an unavailable direct gateway.');
    reply.dashboard.settings.networkMode = 'blocked';
    delete reply.dashboard.services.at(-1).routing;
    bv('refresh').click();
    await wait();
    assert(directServiceRow().cells[2].textContent.includes('Internet blocked for some devices'),
        'A global Bypass list must distinguish a partial Whole-Network block.');
    reply.dashboard.settings.networkMode = 'full_multi';
    reply.dashboard.settings.networkKillSwitch = true;
    reply.dashboard.services.pop();
    bv('refresh').click();
    await wait();
    document.querySelector('[data-bv-section="network"]').click();
    assert(bv('toggle-routing').textContent === 'Disable VPN' &&
        getComputedStyle(bv('toggle-routing')).backgroundColor === 'rgb(177, 40, 60)',
        'Disable Local routing must be red beside Save.');
    bv('toggle-routing').click();
    await wait();
    assert(requests.some(x => x.action === 'disable') && bv('routing-enabled').hidden &&
        bv('toggle-routing').textContent === 'Enable VPN' && bv('network-kill').checked &&
        reply.dashboard.settings.tailnetEnabled === true,
        'Disabling VPN did not preserve the saved kill switch and clear the green state.');
    document.querySelector('[data-bv-section="vpns"]').click();
    bv('country').value = '';
    bv('country').dispatchEvent(new Event('change'));
    bv('refresh-relays').click();
    await wait();
    assert(bv('relay').options[1].value === 'ca-test-wg-003', 'cached relay lost after refresh error');
    assert(bv('relay-status').textContent.includes('Provider unavailable'), 'stale catalog warning omitted');
    bv('provider').value = 'pia';
    bv('provider').dispatchEvent(new Event('change'));
    assert(!bv('mullvad-provider').hidden && bv('provider-panel').hidden, 'Provider switched before Apply.');
    bv('provider-picker').requestSubmit();
    assert(bv('mullvad-provider').hidden && !bv('provider-login').hidden &&
        bv('provider-title').textContent === 'Private Internet Access', 'Apply did not show the chosen provider login.');
    bv('provider-user').value = 'p12345';
    bv('provider-secret').value = 'fixture-password';
    bv('provider-login').querySelector('button').click();
    await wait();
    assert(reply.dashboard.providerAccounts.pia && !bv('provider-server-form').hidden &&
        bv('provider-secret').value === '' && bv('provider-server').options.length === 2,
        'Provider sign-in must be saved, clear the password and load the catalog.');
    bv('provider-server').value = 'chicago';
    bv('provider-server').dispatchEvent(new Event('change'));
    bv('provider-name').value = 'A Chicago server';
    assert(bv('provider-save').textContent === 'Add server', 'Other providers must offer Add server.');
    bv('provider-save').click();
    await wait();
    assert(requests.some(x => x.action === 'addProviderExit' && x.data.provider === 'pia' && x.data.server === 'chicago'),
        'Add server did not use the selected provider server.');
    bv('provider').value = 'azire';
    bv('provider-picker').requestSubmit();
    await wait();
    assert(!bv('provider-logout').hidden && reply.dashboard.providerAccounts.pia,
        'Selecting another service must preserve earlier logins.');
    bv('provider-logout').click();
    await wait();
    assert(!reply.dashboard.providerAccounts.azire && reply.dashboard.providerAccounts.pia &&
        reply.dashboard.mullvadSignedIn, 'Signing out must affect only the selected account.');
    const groups = [...bv('network-profile').querySelectorAll('optgroup')].map(x => x.label);
    assert(groups.includes('Mullvad') && groups.includes('Private Internet Access') &&
        groups.indexOf('Mullvad') < groups.indexOf('Private Internet Access') &&
        [...bv('network-profile').options].some(x => x.value === 'pia1'), 'Routing choices must group by VPN service.');
    bv('provider').value = 'mysterium';
    bv('provider-picker').requestSubmit();
    assert(!bv('myst-login').hidden && bv('provider-login').hidden, 'Mysterium must use browser approval.');
    assert(!bv('myst-walkthrough').hidden &&
        bv('myst-walkthrough').textContent.includes('Mysterium VPN Linux CLI') &&
        bv('myst-walkthrough').textContent.includes('Allow'), 'Mysterium sign-in steps must explain router approval.');
    assert(bv('myst-begin').textContent.trim() === 'Start router approval',
        'Mysterium router approval must be distinct from website login.');
    bv('myst-begin').click();
    await wait();
    assert(!bv('myst-approve').hidden && bv('myst-approve').href.startsWith('https://app.mysteriumvpn.com/'),
        'Missing Mysterium approval link.');
    assert(bv('myst-approve').textContent.trim() === 'Approve router access',
        'Mysterium approval link must identify the router step.');
    window.dispatchEvent(new Event('focus'));
    await wait();
    assert(requests.some(x => x.action === 'mystPollAuth') && reply.dashboard.providerAccounts.mysterium &&
        !bv('provider-server-form').hidden, 'Mysterium approval must be checked when the user returns to Blank VPN.');
    bv('provider-server').value = 'myst-loc';
    bv('provider-server').dispatchEvent(new Event('change'));
    bv('provider-name').value = 'Mysterium New York';
    bv('provider-save').click();
    assert(bv('message-detail').textContent === 'Testing Mysterium before and after saving…' && bv('provider-save').disabled,
        'Adding a Mysterium node must show that verification is pending.');
    await wait();
    assert(requests.some(x => x.action === 'addMystExit' && x.data.server === 'myst-loc' && x.data.ipType === 'hosting' &&
        x.timeout === 180000) && bv('profile-list').textContent.includes('Mysterium New York') &&
        bv('message-detail').textContent === 'Mysterium verified and saved.' && vpnStatus('mysterium1') === 'Ready' &&
        bv('profile-list').querySelector('[data-test-result="exit:mysterium1"]').textContent.includes('30.4 ms'),
        'A native Mysterium exit must show the measured post-save result.');
    mystCatalogOverride = {ok:true, stale:true, error:'Mysterium returned no available residential locations.', locations:[]};
    bv('myst-type').value = 'residential';
    bv('myst-type').dispatchEvent(new Event('change'));
    await wait();
    assert(bv('provider-server-status').textContent.includes('no available residential locations') &&
        bv('provider-server-status').textContent.includes('Load servers') &&
        bv('provider-save').disabled && !bv('provider-reload').disabled &&
        !bv('provider-server').textContent.includes('New York'), 'An empty catalog must offer retry without displaying another IP type.');
    mystCatalogOverride.locations = [{id:'myst-res', name:'Canada · Toronto Residential'}];
    bv('provider-reload').click();
    await wait();
    assert(bv('provider-server-status').textContent.includes('read-only') &&
        [...bv('provider-server').options].some(x => x.value === 'myst-res' && x.disabled) &&
        bv('provider-save').disabled, 'Saved locations must be read-only after a failed refresh.');
    mystCatalogOverride = {ok:false, error:'Mysterium denied access.'};
    bv('provider-reload').click();
    await wait();
    assert(!bv('provider-server').textContent.includes('Toronto') && bv('provider-save').disabled &&
        bv('message-detail').textContent.includes('denied access'), 'An authorization error must clear the previous choices.');
    bv('message-dismiss').click();
    mystCatalogOverride = null;
    bv('provider-reload').click();
    await wait();
    assert(requests.some(x => x.action === 'mystLocations' && x.data.ipType === 'residential' && x.data.refresh) &&
        !bv('provider-server-status').textContent.includes('read-only') &&
        [...bv('provider-server').options].some(x => x.value === 'myst-res' && !x.disabled),
        'A successful manual refresh must restore selection.');
    assert(requests.some(x => x.action === 'mystLocations' && x.data.ipType === 'residential') &&
        [...bv('provider-server').options].some(x => x.value === 'myst-res') &&
        bv('myst-type').textContent.includes('Hosting servers') &&
        bv('myst-type').textContent.includes('Residential IP servers'),
        'Hosting and Residential must be separate selectable Mysterium catalogs.');
    bv('provider-server').value = 'myst-res';
    bv('provider-server').dispatchEvent(new Event('change'));
    bv('provider-name').value = 'Mysterium Toronto';
    bv('provider-save').click();
    await wait();
    assert(requests.some(x => x.action === 'addMystExit' && x.data.server === 'myst-res' && x.data.ipType === 'residential') &&
        bv('profile-list').textContent.includes('Mysterium Toronto'),
        'An additional Mysterium Residential location must appear among saved VPN servers.');
    const mystPing = () => bv('profile-list').querySelector('[data-test-result="proxy:myst-node-2"]');
    const savedMyst = reply.dashboard.profiles.find(profile => profile.node === 'myst-node-2');
    assert(vpnStatus(savedMyst.id) === 'Ready' && mystPing().textContent.includes('40.5 ms'),
        'A managed residential node must show its own post-save time.');
    sectionButton('proxies').click();
    const catalogRefreshStart = requests.length;
    bv('theme-shortcut').click();
    await wait();
    sectionButton('vpns').click();
    assert(requests.slice(catalogRefreshStart).some(x => x.action === 'proxyCatalog') &&
        mystPing().textContent.includes('40.5 ms'), 'Refreshing Proxy Login must keep managed VPN test results.');
    savedMyst.id = 'assigned-myst';
    savedMyst.reachability = 'proxy probe failed';
    savedMyst.checkedAt = 1;
    bv('refresh').click();
    await wait();
    assert(vpnStatus(savedMyst.id) === 'Error' && !mystPing().textContent.includes('40.5 ms'),
        'A temporary test pass must not mask failure on the assigned route.');
    exitTestError = 'The assigned Mysterium session timed out.';
    bv('profile-list').querySelector('[data-test-key="proxy:myst-node-2"]').click();
    await wait();
    exitTestError = null;
    savedMyst.reachability = 'proxy probe succeeded';
    bv('refresh').click();
    await wait();
    assert(vpnStatus(savedMyst.id) === 'Error' && mystPing().dataset.result === 'fail',
        'An older background success must not clear a failed Mysterium check.');
    savedMyst.checkedAt = Math.floor(Date.now() / 1000) + 10;
    window.blankvpnAvailabilityTick();
    await wait();
    assert(vpnStatus(savedMyst.id) === 'Ready' && !mystPing().dataset.result,
        'A newer background success must clear the failed Mysterium check.');
    savedMyst.disabled = true;
    bv('refresh').click();
    await wait();
    assert(vpnStatus(savedMyst.id) === 'Disabled', 'A successful probe cannot enable a disabled Mysterium node.');
    savedMyst.disabled = false;
    bv('provider').value = 'urnetwork';
    bv('provider-picker').requestSubmit();
    assert(!bv('urnetwork-walkthrough').hidden && bv('provider-login').hidden &&
        !bv('provider-import').hidden && bv('provider-manual').open &&
        bv('urnetwork-walkthrough').textContent.includes('WireGuard'),
        'URnetwork must explain its hosted WireGuard bridge and offer manual import.');
    assert(bv('ur-key').type === 'password' && bv('ur-location').tagName === 'SELECT' &&
        bv('ur-existing').tagName === 'SELECT' && bv('urnetwork-proxy').textContent.includes('Connection mode') &&
        bv('ur-account').classList.contains('bv-ur-flow') &&
        bv('ur-account').textContent.includes('Enter country or city') &&
        bv('ur-name').tagName === 'INPUT' &&
        bv('ur-account').textContent.includes('New connection name') &&
        bv('ur-create-vpn').textContent === 'Add to VPN Servers' &&
        bv('ur-create-proxy').textContent === 'Add to Proxies',
        'URnetwork API key, VPN, and proxy sections must appear in VPN Login.');
    assert(!bv('ur-connection-preview').hidden &&
        bv('ur-connection-preview').textContent.includes('hosted VPN tunnel or proxy'),
        'URnetwork connection guidance must be visible before sign-in.');
    assert(bv('ur-location').value === 'best' &&
        [...bv('ur-mode').options].map(option => option.textContent).join('|') === 'Auto|Web|Streaming' &&
        bv('urnetwork-walkthrough').textContent.includes('post-quantum encryption'),
        'URnetwork must show Best Available, the app modes and hosted-proxy encryption limits.');
    assert(bv('urnetwork-walkthrough').textContent.includes('Host') &&
        bv('urnetwork-walkthrough').textContent.includes('FreeBSD'),
        'URnetwork Host section must explain the OPNsense platform limit.');
    bv('provider').value = 'openvpn';
    bv('provider-picker').requestSubmit();
    assert(!bv('openvpn-setup').hidden && bv('provider-manual').hidden &&
        bv('ovpn-upload-provider').value === 'openvpn' && bv('ovpn-provider').value === 'openvpn' &&
        bv('ovpn-upload-file').accept.includes('.ovpn'), 'OpenVPN must show upload first and the manual form second.');
    bv('openvpn-manual').open = true;
    for (const grid of bv('openvpn-setup').querySelectorAll('.bv-openvpn-fields')) {
        const labels = [...grid.children];
        for (const label of labels) {
            const field = label.querySelector('.form-control');
            const outer = label.getBoundingClientRect();
            const inner = field.getBoundingClientRect();
            assert(inner.left >= outer.left - 1 && inner.right <= outer.right + 1 &&
                outer.left >= 0 && outer.right <= document.documentElement.clientWidth + 1,
                'OpenVPN fields must fit their labels and the visible screen.');
        }
        for (let i = 0; i < labels.length; i++) {
            const a = labels[i].getBoundingClientRect();
            for (let j = i + 1; j < labels.length; j++) {
                const b = labels[j].getBoundingClientRect();
                assert(a.right <= b.left + 1 || b.right <= a.left + 1 ||
                    a.bottom <= b.top + 1 || b.bottom <= a.top + 1,
                    'OpenVPN labels must not overlap.');
            }
        }
    }
    bv('ovpn-provider').value = 'proton';
    bv('ovpn-name').value = 'Proton OpenVPN test';
    bv('ovpn-host').value = 'vpn.example.net';
    bv('ovpn-dns').value = '10.8.0.1';
    bv('ovpn-username').value = 'router-user';
    bv('ovpn-password').value = 'router-secret';
    bv('ovpn-ca').value = 'fixture certificate';
    bv('openvpn-manual-form').requestSubmit();
    await wait();
    assert(requests.some(x => x.action === 'addOpenVpn' && x.data.mode === 'manual' &&
        x.data.provider === 'proton' && x.data.port === '1194' && x.data.proto === 'udp4') &&
        bv('profile-list').textContent.includes('Proton OpenVPN test'),
        'Manual OpenVPN setup must save a native tunnel under the selected VPN service.');
    await wait();
    const fileInput = bv('ovpn-upload-file');
    const files = new DataTransfer();
    files.items.add(new File(['client\nremote vpn.example.net 443\n'], 'router.ovpn', {type:'text/plain'}));
    fileInput.files = files.files;
    bv('ovpn-upload-name').value = 'Uploaded OpenVPN test';
    bv('ovpn-upload-dns').value = '10.8.0.1';
    bv('ovpn-upload-port').value = '8443';
    bv('openvpn-upload').requestSubmit();
    for (let attempt = 0; attempt < 200 &&
        (!requests.some(x => x.action === 'addOpenVpn' && x.data.mode === 'upload') ||
         !bv('profile-list').textContent.includes('Uploaded OpenVPN test')); attempt++) await wait();
    assert(requests.some(x => x.action === 'addOpenVpn' && x.data.mode === 'upload' &&
        x.data.config.includes('remote vpn.example.net 443') && x.data.port === '8443') &&
        bv('profile-list').textContent.includes('Uploaded OpenVPN test'),
        'OpenVPN upload must read the file and submit the port override.');
    bv('provider').value = 'ivpn';
    bv('provider-picker').requestSubmit();
    assert(!bv('ivpn-login').hidden && bv('provider-login').hidden, 'IVPN account login did not open.');
    bv('ivpn-account').value = 'i-ABCD-EFGH-IJKL';
    bv('ivpn-login').querySelector('button').click();
    await wait();
    assert(!bv('ivpn-confirmation-field').hidden && bv('ivpn-confirmation').required, 'IVPN confirmation field missing.');
    assert(bv('ivpn-account').value === '' && !bv('ivpn-account').required, 'IVPN account ID must not remain visible.');
    bv('ivpn-confirmation').value = '123456';
    ambiguousSignIns.add('ivpnLogin');
    bv('ivpn-login').querySelector('button').click();
    await wait();
    assert(reply.dashboard.providerAccounts.ivpn && bv('ivpn-login').hidden && !bv('provider-server-form').hidden,
        'IVPN confirmation must recover when its successful response is lost.');
    bv('provider-server').value = 'ivpn-loc';
    bv('provider-server').dispatchEvent(new Event('change'));
    bv('provider-name').value = 'IVPN Toronto';
    bv('provider-save').click();
    await wait();
    assert(requests.some(x => x.action === 'addIvpnExit' && x.data.server === 'ivpn-loc') &&
        bv('profile-list').textContent.includes('IVPN Toronto'), 'IVPN server did not reach the saved tunnel list.');
    reply.dashboard.profiles.push({id:'native-proton', name:'OpenVPN', kind:'native', provider:'proton'});
    bv('refresh').click();
    await wait();
    bv('provider').value = 'proton';
    bv('provider-picker').requestSubmit();
    assert(localStorage.getItem('blankvpn-last-vpn-provider') === 'proton' &&
        bv('proton-form').hidden && bv('provider-login').hidden && bv('provider-manual').open &&
        !bv('provider-import').hidden && bv('provider-status').textContent.includes('WireGuard router config') &&
        bv('provider-status').textContent.includes('OpenVPN'),
        'Proton must stay selected and guide users to WireGuard upload or OpenVPN attachment.');
    assert(!bv('proton-downloads').hidden &&
        bv('proton-downloads').querySelector('a').href === 'https://account.protonvpn.com/' &&
        bv('proton-downloads').textContent.includes('new config for that server') &&
        getComputedStyle(bv('provider-manual-label')).textDecorationLine.includes('underline') &&
        !document.getElementById('bv-proton-switch') && !document.getElementById('bv-proton-import-gateway') &&
        !document.getElementById('bv-proton-replace-gateway'),
        'Proton location changes must require a new configuration, without endpoint override controls.');
    bv('import-name').value = 'Proton router';
    const pastedProtonConfig = '[Interface]\nPrivateKey = ' + btoa('a'.repeat(32)) +
        '\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n[Peer]\nPublicKey = ' + btoa('b'.repeat(32)) +
        '\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.91:51820\n';
    bv('import-config').value = pastedProtonConfig;
    bv('provider-import').requestSubmit();
    await wait();
    assert(!bv('proton-form').hidden && bv('proton-profile').value === 'proton-wg' &&
        bv('proton-profile').options.length === 2 && !bv('proton-remove').disabled &&
        requests.some(x => x.action === 'importProfile' && x.data.provider === 'proton' &&
            x.data.config === pastedProtonConfig && !x.data.server),
        'Pasted Proton configuration must reach the router unchanged and exclude native exits.');
    reply.dashboard.profiles.find(profile => profile.id === 'proton-wg').protonCanRestore = true;
    reply.dashboard.profiles.find(profile => profile.id === 'proton-wg').providerServer = 'Previously switched gateway';
    bv('refresh').click();
    await wait();
    assert(!bv('proton-restore').hidden, 'Older switched profiles must retain their recovery action.');
    bv('proton-restore').click();
    await wait();
    assert(requests.some(x => x.action === 'switchProtonServer' && x.data.profile === 'proton-wg' &&
        x.data.server === 'original' && !x.data.tier) && bv('proton-restore').hidden,
        'A legacy profile must return to its imported gateway without a server directory.');
    bv('provider-manual').open = true;
    bv('import-name').value = 'Second Proton tunnel';
    const originalProtonFileText = File.prototype.text;
    File.prototype.text = async function () {
        if (this.name === 'incomplete.conf') return '[Interface]\nPrivateKey = *****\n';
        if (this.name === 'proton-japan.conf') return secondProtonConfig;
        return originalProtonFileText.call(this);
    };
    const shortKeyFile = new DataTransfer();
    shortKeyFile.items.add(new File(['[Interface]\nPrivateKey = *****\n'], 'incomplete.conf'));
    bv('import-file').files = shortKeyFile.files;
    bv('import-file').dispatchEvent(new Event('change'));
    await wait();
    assert(bv('import-file-status').textContent.includes('5-character PrivateKey'),
        'An incomplete selected file must show the key length before upload.');
    const secondProtonConfig = pastedProtonConfig.replace('192.0.2.91', '192.0.2.92');
    const protonFile = new DataTransfer();
    protonFile.items.add(new File([secondProtonConfig], 'proton-japan.conf'));
    bv('import-file').files = protonFile.files;
    bv('import-file').dispatchEvent(new Event('change'));
    await wait();
    assert(bv('import-file-status').textContent.includes('length looks complete'),
        'File selection must report key length without showing its value.');
    bv('import-config').value = 'PrivateKey = *****';
    bv('proton-import-ipv4').checked = true;
    bv('provider-import').requestSubmit();
    await wait();
    File.prototype.text = originalProtonFileText;
    assert(bv('proton-profile').options.length === 3 && bv('proton-profile').value === 'proton-wg2' &&
        requests.some(x => x.action === 'importProfile' && x.data.name === 'Second Proton tunnel' &&
            x.data.config === secondProtonConfig && x.data.ipv4Only === '1' && !x.data.server) &&
        [...bv('network-profile').options].filter(option => ['proton-wg','proton-wg2'].includes(option.value)).length === 2,
        'A selected Proton file must override stale textarea contents and create its own tunnel.');
    bv('proton-credentials').open = true;
    bv('proton-replace-config').value = 'wrong-target draft';
    bv('proton-profile').value = 'proton-wg';
    bv('proton-profile').dispatchEvent(new Event('change'));
    assert(!bv('proton-credentials').open && bv('proton-replace-config').value === '' &&
        bv('proton-replace-target').textContent.includes('Proton router'),
        'Changing the selected tunnel must clear credential drafts.');
    bv('proton-credentials').open = true;
    bv('proton-replace-config').value = 'invalid';
    bv('proton-replace').requestSubmit();
    await wait();
    assert(bv('proton-replace-error').textContent.includes('valid Proton configuration') && bv('proton-credentials').open,
        'Invalid replacement credentials must show a field error.');
    const replacementConfig = pastedProtonConfig.replace('192.0.2.91', '192.0.2.93');
    const replacementFile = new DataTransfer();
    replacementFile.items.add(new File([replacementConfig], 'proton-replacement.conf'));
    bv('proton-replace-file').files = replacementFile.files;
    const originalReplacementText = File.prototype.text;
    File.prototype.text = async function () {
        if (this.name === 'proton-replacement.conf') return replacementConfig;
        return originalReplacementText.call(this);
    };
    bv('proton-replace-file').dispatchEvent(new Event('change'));
    await wait();
    assert(bv('proton-replace-file-status').textContent.includes('length looks complete'),
        'Replacement file selection must report key length without showing its value.');
    bv('proton-replace-config').value = 'PrivateKey = *****';
    bv('proton-replace-ipv4').checked = true;
    bv('proton-replace').requestSubmit();
    await wait();
    File.prototype.text = originalReplacementText;
    assert(requests.some(x => x.action === 'replaceProtonProfile' && x.data.profile === 'proton-wg' &&
        x.data.config === replacementConfig && x.data.ipv4Only === '1' && !x.data.server) &&
        bv('proton-replace-config').value === '' && bv('proton-profile').value === 'proton-wg' &&
        bv('proton-profile').options.length === 3 && !bv('proton-credentials').open,
        'Replacing a Proton config must preserve the tunnel name and use the new file’s server.');
    window.confirm = () => false;
    bv('proton-remove').click();
    await wait();
    assert(!requests.some(x => x.action === 'removeProfile' && x.data.id === 'proton-wg'),
        'Canceling a Proton router config removal must keep the tunnel.');
    window.confirm = () => true;
    bv('proton-remove').click();
    await wait();
    assert(requests.some(x => x.action === 'removeProfile' && x.data.id === 'proton-wg') &&
        bv('proton-profile').value === 'proton-wg2',
        'Removing a selected Proton router config must keep the other tunnel available.');
    reply.dashboard.profiles = reply.dashboard.profiles.filter(profile => profile.provider !== 'proton');
    const nordNode = 'b'.repeat(64);
    reply.dashboard.profiles.push({id:'proxy-' + nordNode, node:nordNode, kind:'proxy', provider:'nord',
        providerLocation:'jp100.nordvpn.com', providerServer:'Japan', name:'Nord Japan'});
    bv('refresh').click();
    await wait();
    assert(bv('profile-list').textContent.includes('Nord Japan') &&
        [...bv('network-profile').querySelectorAll('optgroup')].some(group =>
            group.label === 'NordVPN' && group.querySelector('option').value === 'proxy-' + nordNode),
        'A userspace Nord tunnel must appear in both VPN Login and the NordVPN routing group.');
    document.querySelector('[data-bv-section="network"]').click();
    bv('routing-scope').value = 'tailscale';
    bv('routing-scope').dispatchEvent(new Event('change'));
    bv('add-tailnet-peer').click();
    assert([...bv('profile').options].some(option => option.value === 'mysterium1') &&
        [...bv('profile').options].some(option => option.value === 'ivpn1') &&
        [...bv('profile').options].some(option => option.value === 'proxy-' + nordNode),
        'Provider tunnels must be available to a Tailscale device.');
    bv('close-assignment').click();
    assert(document.documentElement.scrollWidth <= window.innerWidth, 'document has horizontal overflow');
    document.querySelector('[data-bv-section="network"]').click();
    bv('routing-scope').value = 'local';
    bv('routing-scope').dispatchEvent(new Event('change'));
    const expected = window.innerWidth < 768 ? 'block' : 'table';
    assert(getComputedStyle(bv('device-list').closest('table')).display === expected, 'incorrect device layout for viewport');
    const system = document.querySelector('[data-bv-section="system"]');
    assert(system.textContent === 'System Settings' && !requests.some(x => x.controller === 'update' &&
        !x.action.startsWith('tor')),
        'System Settings must be visible and update status must wait until the page is opened.');
    system.click();
    assert(!bv('system-page').hidden && bv('network-page').hidden && bv('appearance').labels[0].textContent.includes('Theme') &&
        bv('system-updates').hidden && bv('system-backups').hidden && system.getAttribute('aria-pressed') === 'true',
        'The System tab must preserve theme controls and hide unprivileged update and backup controls.');
    bv('appearance').value = 'night';
    bv('appearance').dispatchEvent(new Event('change'));
    assert(localStorage.getItem('blankvpn-theme-v2') === 'night' &&
        getComputedStyle(document.getElementById('blankvpn')).colorScheme === 'dark',
        'Changing Theme in System Settings must apply and persist.');
    bv('appearance').value = 'day';
    bv('appearance').dispatchEvent(new Event('change'));
    reply.dashboard.canManageUpdates = true;
    reply.dashboard.canWriteUpdates = true;
    reply.dashboard.canManageBackups = true;
    reply.dashboard.canManagePrivateBackups = true;
    bv('refresh').click();
    await wait();
    assert(!bv('system-updates').hidden && !bv('system-backups').hidden,
        'System update and backup privileges must expose their separate sections.');
    system.click();
    await wait();
    assert(requests.some(x => x.controller === 'update' && x.action === 'status' && x.method === 'GET') &&
        !requests.some(x => x.controller === 'update' && x.method === 'POST' &&
            !x.action.startsWith('tor')) &&
        bv('update-check').textContent === 'Check for update' && !bv('update-check').hidden &&
        !bv('update-check').disabled && bv('update-apply').textContent === 'Update' &&
        !bv('update-apply').hidden && bv('update-apply').disabled &&
        bv('update-status').textContent.includes('Installed 0.1.39') &&
        bv('update-status').textContent.includes('Blank VPN & Proxy is up to date.') &&
        !bv('update-status').textContent.includes('amp Proxy'),
        'The update page must report its installed release, display the product ampersand correctly, and offer update without a separate enable step.');
    const nativeTimeout = window.setTimeout;
    window.setTimeout = (callback, milliseconds, ...args) => nativeTimeout(callback,
        milliseconds === 4000 ? 50 : milliseconds, ...args);
    try {
        bv('update-check').click();
        assert(bv('update-check').disabled && bv('update-apply').disabled &&
            bv('update-status').textContent.includes('Checking for an update'), 'Check must show when it is in progress.');
        await wait();
        assert(requests.some(x => x.controller === 'update' && x.action === 'check' && x.method === 'POST') &&
            bv('update-status').textContent.includes('Available 0.1.40') && !bv('update-apply').disabled,
            'Checking for an update must reveal the available version and enable the Update button.');
        bv('update-apply').click();
        await wait();
        assert(requests.some(x => x.controller === 'update' && x.action === 'apply' && x.method === 'POST' &&
                x.data.version === '0.1.40') && bv('update-apply').disabled && bv('update-check').disabled &&
            bv('update-status').textContent.includes('Installing package'), 'Apply must request only the displayed version.');
        await new Promise(resolve => nativeTimeout(resolve, 150));
        assert(updatePolls === 2 && bv('update-status').textContent.includes('Installed 0.1.40') &&
            bv('update-status').textContent.includes('Blank VPN & Proxy 0.1.40 installed.') &&
            bv('message-detail').textContent === 'Blank VPN & Proxy 0.1.40 installed. Reload the WebGUI to use the updated dashboard.' &&
            !bv('message-detail').textContent.includes('&amp;') && !bv('update-check').disabled &&
            bv('update-apply').disabled,
            'Update completion must refresh the installed version and restore check availability.');
    } finally {
        window.setTimeout = nativeTimeout;
    }
    let backupDownload = '';
    let downloadedBlob;
    const nativeCreateObjectURL = URL.createObjectURL;
    const nativeClick = HTMLAnchorElement.prototype.click;
    try {
        URL.createObjectURL = function (blob) {
            downloadedBlob = blob;
            return nativeCreateObjectURL.call(this, blob);
        };
        HTMLAnchorElement.prototype.click = function () { backupDownload = this.download; };
        bv('backup-download').click();
        await wait();
    } finally {
        URL.createObjectURL = nativeCreateObjectURL;
        HTMLAnchorElement.prototype.click = nativeClick;
    }
    assert(requests.some(x => x.controller === 'backup' && x.action === 'export' && x.method === 'POST') &&
        backupDownload === 'blank-vpn-routing-settings.json' && downloadedBlob?.type === 'application/json',
        'Authorized backup export must download a JSON file.');
    const backupFile = bv('backup-file');
    const backupText = JSON.stringify(routingBackup);
    const selectBackup = (name) => {
        const clipboard = new DataTransfer();
        clipboard.items.add(new File([backupText], name, {type:'application/json'}));
        backupFile.files = clipboard.files;
        backupFile.dispatchEvent(new Event('change'));
    };
    reply.dashboard.settings.enabled = true;
    reply.dashboard.settings.tailnetEnabled = true;
    bv('refresh').click();
    await wait();
    selectBackup('routing-backup.json');
    assert(bv('backup-check').disabled && bv('backup-restore').disabled &&
        bv('backup-preview').textContent.includes('Turn off Local routing') &&
        !bv('backup-stop-tailnet').hidden,
        'The restore workflow must require disabled routing.');
    bv('backup-stop-tailnet').click();
    await wait();
    assert(requests.some(x => x.action === 'tailnetRouting' && x.data.enabled === false) &&
        reply.dashboard.settings.tailnetEnabled === false && bv('backup-stop-tailnet').hidden &&
        bv('backup-check').disabled,
        'The restore-only Tailscale control turns off tailnet routing while Local routing stays enabled.');
    reply.dashboard.settings.enabled = false;
    bv('refresh').click();
    await wait();
    assert(!bv('backup-check').disabled && bv('backup-restore').disabled,
        'A new backup must be previewed before restoration.');
    const readBackup = File.prototype.text;
    File.prototype.text = async () => backupText;
    try {
        bv('backup-check').click();
        await wait();
        assert(requests.some(x => x.controller === 'backup' && x.action === 'preview' && x.method === 'POST' &&
            x.data.backup === backupText) && !bv('backup-restore').disabled &&
            bv('backup-preview').textContent.includes('replacing 2 rules and 1 lists'),
            'A preview must show the replacement counts and enable the confirmed restore.');
        selectBackup('new-backup.json');
        assert(bv('backup-restore').disabled, 'Selecting another file must invalidate the preview.');
        bv('backup-check').click();
        await wait();
        bv('backup-restore').click();
        await wait();
    } finally {
        File.prototype.text = readBackup;
    }
    assert(requests.some(x => x.controller === 'backup' && x.action === 'restore' && x.method === 'POST' &&
            x.data.backup === backupText && x.data.confirmation === 'fixture-confirmation') &&
        backupFile.files.length === 0 && bv('backup-restore').disabled && reply.dashboard.settings.enabled === false,
        'Restore must send the reviewed backup and confirmation, clear the file and leave routing off.');
    // Exercise list selection independently of the routing scenarios above.
    const savedDashboard = structuredClone(reply.dashboard);
    const savedCatalog = structuredClone(reply.proxyCatalog);
    const selectionInput = (kind, id) => document.querySelector('[data-server-selection="' + kind + '"][value="' + id + '"]');
    const bulkRequests = (action) => requests.filter(request => request.action === action);
    const refreshLists = async (catalog = false) => {
        bv('refresh').click();
        await wait();
        if (catalog) {
            buttonByText('subscription-list', 'Refresh').click();
            await wait();
        }
    };
    const nordBulkId = 'nord-bulk-node';
    reply.dashboard.profiles = [
        {id:'bulk-vpn-a', name:'Alpha VPN', relay:'alpha-wg-001', port:53, interface:'wg1'},
        {id:'bulk-vpn-b', name:'Beta VPN', relay:'beta-wg-001', port:51820, interface:'wg2'},
        {id:'bulk-vpn-held', name:'Protected VPN', relay:'held-wg-001', port:51820, interface:'wg3'},
        {id:'proxy-' + nordBulkId, name:'Nord bulk VPN', kind:'proxy', provider:'nord', node:nordBulkId, port:443},
        {id:'proxy-held', name:'Protected proxy', kind:'proxy', node:'bulk-proxy-held', interface:'tun200'}
    ];
    reply.dashboard.assignments = [{id:'held-assignment', mode:'full', profile:'bulk-vpn-held'},
        {id:'held-proxy-assignment', mode:'full', profile:'proxy-held'}];
    reply.dashboard.services = [];
    Object.assign(reply.dashboard.settings, {networkProfile:'', tailnetNetworkProfile:'', coverage:'device',
        tailnetCoverage:'device', enabled:false, tailnetEnabled:false});
    reply.proxyCatalog.nodes = [
        {id:'bulk-proxy-held', name:'Protected proxy', serverName:'Held original', host:'192.0.2.7', port:443, protocol:'trojan', core:'mihomo'},
        ...Array.from({length:56}, (_, index) => ({id:'bulk-proxy-' + index, name:'Proxy ' + String(index).padStart(2, '0'),
            serverName:'Imported ' + index, host:'192.0.2.6', port:443, protocol:'trojan', core:'mihomo'})),
        {id:nordBulkId, name:'Nord bulk VPN', provider:'nord', host:'jp100.nordvpn.com', port:443, protocol:'wireguard', core:'sing-box'}
    ];
    await refreshLists(true);
    document.querySelector('[data-bv-section="vpns"]').click();
    assert(bv('vpn-remove-selected').disabled && !bv('vpn-select-all').checked &&
        selectionInput('vpn', 'bulk-vpn-held').disabled && !selectionInput('vpn', 'bulk-vpn-a').disabled &&
        selectionInput('vpn', 'bulk-vpn-a').closest('td').cellIndex === 0,
        'VPN selection must start empty in the far-left column and protect assigned profiles.');
    selectionInput('vpn', 'bulk-vpn-a').click();
    assert(bv('vpn-select-all').indeterminate && !bv('vpn-remove-selected').disabled &&
        bulkRequests('removeProfiles').length === 0, 'Selecting VPNs must not remove anything and must set the partial header state.');
    await refreshLists();
    assert(selectionInput('vpn', 'bulk-vpn-a').checked && bv('vpn-select-all').indeterminate,
        'VPN selection must survive a dashboard refresh by profile identity.');
    reply.dashboard.settings.tailnetNetworkProfile = 'bulk-vpn-a';
    await refreshLists();
    assert(selectionInput('vpn', 'bulk-vpn-a').disabled && !selectionInput('vpn', 'bulk-vpn-a').checked &&
        bv('vpn-remove-selected').disabled, 'A newly assigned Tailscale base must be protected and removed from the pending selection.');
    reply.dashboard.settings.tailnetNetworkProfile = '';
    await refreshLists();
    selectionInput('vpn', 'bulk-vpn-a').click();
    selectionInput('vpn', 'bulk-vpn-b').click();
    assert(bv('vpn-selected-count').textContent.includes('2'), 'The VPN selected count must track individual checks.');
    let bulkConfirmation = '';
    window.confirm = (message) => { bulkConfirmation = message; return false; };
    bv('vpn-remove-selected').click();
    await wait();
    assert(bulkConfirmation.includes('2') && bulkRequests('removeProfiles').length === 0 &&
        selectionInput('vpn', 'bulk-vpn-a').checked, 'Cancelling VPN bulk removal must keep both records and selection.');
    window.confirm = () => true;
    bulkRemoveError = 'The selected VPN is now assigned. Remove it from routing policies first.';
    bv('vpn-remove-selected').click();
    await wait();
    assert(reply.dashboard.profiles.some(profile => profile.id === 'bulk-vpn-a') &&
        selectionInput('vpn', 'bulk-vpn-a').checked && !bv('vpn-remove-selected').disabled &&
        bv('message-detail').textContent.includes('now assigned'),
        'A failed VPN bulk removal must retain its selection and report the backend error.');
    bulkRemoveError = null;
    bv('vpn-remove-selected').click();
    await wait();
    const vpnBatch = bulkRequests('removeProfiles').at(-1);
    const vpnSelected = JSON.parse(vpnBatch.data.selection);
    assert(vpnBatch.method === 'POST' && vpnSelected.profiles.sort().join(',') === 'bulk-vpn-a,bulk-vpn-b' &&
        vpnSelected.nodes.length === 0 && !selectionInput('vpn', 'bulk-vpn-a') && !selectionInput('vpn', 'bulk-vpn-b') &&
        selectionInput('vpn', 'bulk-vpn-held').disabled && bv('vpn-remove-selected').disabled,
        'One VPN batch request must remove only the checked profiles and clear its selection after success.');
    bv('vpn-select-all').click();
    assert(bv('vpn-select-all').checked && !bv('vpn-select-all').indeterminate &&
        selectionInput('vpn', 'proxy-' + nordBulkId).checked && !selectionInput('vpn', 'bulk-vpn-held').checked,
        'Select all VPNs must include managed Nord profiles and exclude assigned profiles.');
    bv('vpn-remove-selected').click();
    await wait();
    const nordBatch = JSON.parse(bulkRequests('removeProfiles').at(-1).data.selection);
    assert(nordBatch.profiles.length === 0 && nordBatch.nodes.join(',') === nordBulkId &&
        bv('vpn-select-all').disabled && bv('vpn-remove-selected').disabled,
        'Managed Nord bulk removal must send its node identity and leave assigned VPNs intact.');
    reply.dashboard.assignments = reply.dashboard.assignments.filter(assignment => assignment.id !== 'held-assignment');
    await refreshLists();
    bv('vpn-select-all').click();
    bv('vpn-remove-selected').click();
    await wait();
    assert(bv('profile-list').textContent.includes('No VPN servers') && bv('vpn-select-all').disabled &&
        !bv('vpn-select-all').checked && !bv('vpn-select-all').indeterminate && bv('vpn-remove-selected').disabled &&
        bv('profile-list').rows[0].cells[0].colSpan === 7,
        'Removing every eligible VPN must produce a correctly spanned empty list and reset all selection controls.');
    document.querySelector('[data-bv-section="proxies"]').click();
    assert(bv('proxy-count').textContent.includes('1–50 of 57') && selectionInput('proxy', 'bulk-proxy-held').disabled,
        'Proxy pagination must exclude managed VPN nodes and protect the active proxy.');
    selectionInput('proxy', 'bulk-proxy-0').click();
    assert(bv('proxy-select-all').indeterminate && bulkRequests('removeProxyNodes').length === 0,
        'Proxy selection must set the partial header without removing a server.');
    bv('proxy-next').click();
    selectionInput('proxy', 'bulk-proxy-55').click();
    assert(bv('proxy-selected-count').textContent.includes('2'), 'Proxy selected count must span both pages.');
    bv('proxy-prev').click();
    assert(selectionInput('proxy', 'bulk-proxy-0').checked, 'Changing proxy pages must preserve selected node identities.');
    await refreshLists(true);
    assert(selectionInput('proxy', 'bulk-proxy-0').checked && bv('proxy-selected-count').textContent.includes('2'),
        'Proxy selections must survive a catalog reload.');
    bv('proxy-select-all').click();
    assert(bv('proxy-select-all').checked && !bv('proxy-select-all').indeterminate &&
        bv('proxy-selected-count').textContent.includes('56') && !selectionInput('proxy', 'bulk-proxy-held').checked,
        'Proxy select all must select every removable server across pages and exclude protected servers.');
    bv('proxy-next').click();
    assert(selectionInput('proxy', 'bulk-proxy-55').checked, 'Select all must include proxy nodes outside the current page.');
    window.confirm = (message) => { bulkConfirmation = message; return false; };
    bv('proxy-remove-selected').click();
    await wait();
    assert(bulkConfirmation.includes('56') && bulkRequests('removeProxyNodes').length === 0 &&
        selectionInput('proxy', 'bulk-proxy-55').checked,
        'Cancelling proxy bulk removal must leave the full catalog and selection intact.');
    window.confirm = () => true;
    bulkRemoveError = 'A selected proxy is in use. Refresh its routing policies.';
    bv('proxy-remove-selected').click();
    await wait();
    assert(reply.proxyCatalog.nodes.length === 57 && selectionInput('proxy', 'bulk-proxy-55').checked &&
        !bv('proxy-remove-selected').disabled && bv('message-detail').textContent.includes('in use'),
        'A failed proxy batch must preserve selection and show the returned error.');
    bulkRemoveError = null;
    bv('proxy-remove-selected').click();
    await wait();
    const proxyBatch = bulkRequests('removeProxyNodes').at(-1);
    const proxySelected = JSON.parse(proxyBatch.data.selection);
    assert(proxyBatch.method === 'POST' && proxySelected.length === 56 && new Set(proxySelected).size === 56 &&
        proxySelected.includes('bulk-proxy-55') && !proxySelected.includes('bulk-proxy-held') &&
        reply.proxyCatalog.nodes.length === 1 && bv('proxy-pages').hidden && bv('proxy-select-all').disabled &&
        bv('proxy-remove-selected').disabled && selectionInput('proxy', 'bulk-proxy-held').disabled,
        'A single proxy batch must remove selections from every page, preserve assigned servers, and reset pagination.');
    reply.dashboard.profiles = [];
    reply.dashboard.assignments = [];
    await refreshLists();
    bv('proxy-select-all').click();
    bv('proxy-remove-selected').click();
    await wait();
    assert(reply.proxyCatalog.nodes.length === 0 && bv('proxy-list').textContent.includes('Import a server') &&
        bv('proxy-list').rows[0].cells[0].colSpan === 8 && bv('proxy-select-all').disabled &&
        !bv('proxy-select-all').checked && !bv('proxy-select-all').indeterminate && bv('proxy-remove-selected').disabled,
        'Removing all proxy servers must leave a correctly spanned empty list with disabled selection controls.');
    reply.dashboard = savedDashboard;
    reply.proxyCatalog = savedCatalog;
    await refreshLists(true);
    Object.assign(reply.dashboard.settings, {coverage:'device', enabled:true, tailnetCoverage:'device',
        tailnetEnabled:true, tailscaleSetup:{ready:true, disableSnat:true, reason:''}});
    const localSaved = reply.dashboard.assignments.find(row => row.id === 'device1');
    const peerSaved = reply.dashboard.assignments.find(row => row.id === 'tailnet1');
    const boundSaved = reply.dashboard.assignments.find(row => row.id === 'mac-device');
    Object.assign(localSaved, {mode:'full', profile:'vpn1', killSwitch:true, failure:'block', paused:false});
    Object.assign(peerSaved, {mode:'full_multi', profile:'vpn1', killSwitch:true, failure:'block', paused:false});
    Object.assign(boundSaved, {mode:'full', profile:'vpn1', backup:'backup-vpn', failure:'backup',
        killSwitch:false, onDemand:false, bindMac:true, paused:false});
    reply.dashboard.profiles.push({id:'inline-vpn', name:'Inline alternate', provider:'mullvad', interface:'wg9',
        dns:['10.64.0.1']}, {id:'backup-vpn', name:'Backup alternate', provider:'mullvad', interface:'wg10',
        dns:['10.64.0.1']});
    reply.dashboard.devices.push({ipv4:'10.0.0.81', mac:'02:00:00:00:00:81', interface:'lan',
        name:'Inline new device', stable:true, online:true});
    reply.dashboard.tailnetDevices.push({kind:'tailnet', name:'Inline new peer', ipv4:'100.101.102.105',
        ipv6:['fd7a:115c:a1e0::105'], online:true});
    bv('refresh').click();
    await wait();
    document.querySelector('[data-bv-section="network"]').click();
    const rowFor = (body, key) => [...body.rows].find(row => row.dataset.deviceKey === key);
    let inlineLocal = rowFor(bv('device-list'), 'lan/02:00:00:00:00:20');
    let inlineServer = inlineLocal.querySelector('.bv-device-server');
    assert(document.documentElement.scrollWidth <= window.innerWidth &&
        inlineServer.getBoundingClientRect().right <= window.innerWidth,
        'The inline device selector and actions must fit the mobile page.');
    const inlineRequestCount = requests.filter(request => request.action === 'assign').length;
    assert(inlineServer.value === 'vpn1' && inlineLocal.cells[7].querySelector('[aria-label^="Save routing"]').disabled,
        'The local inline selector must show the saved server without offering a no-op Save.');
    inlineServer.value = 'inline-vpn';
    inlineServer.dispatchEvent(new Event('change'));
    assert(!inlineLocal.cells[7].querySelector('[aria-label^="Save routing"]').disabled &&
        inlineLocal.cells[7].querySelector('[aria-label^="Save routing"]').classList.contains('btn-primary') &&
        requests.filter(request => request.action === 'assign').length === inlineRequestCount,
        'Selecting a local server must stay a draft until Save.');
    inlineLocal.cells[7].querySelector('[aria-label^="Edit "]').click();
    assert(!bv('assignment').hidden && bv('profile').value === 'inline-vpn',
        'Edit must carry an unsaved inline server choice into the advanced rule form.');
    bv('close-assignment').click();
    inlineLocal.cells[7].querySelector('[aria-label^="Cancel routing change"]').click();
    assert(inlineServer.value === 'vpn1' && localSaved.profile === 'vpn1' &&
        requests.filter(request => request.action === 'assign').length === inlineRequestCount,
        'Cancel must restore the local server without changing the saved rule.');
    inlineServer.value = 'inline-vpn';
    inlineServer.dispatchEvent(new Event('change'));
    bv('refresh').click();
    await wait();
    inlineLocal = rowFor(bv('device-list'), 'lan/02:00:00:00:00:20');
    assert(inlineLocal.querySelector('.bv-device-server').value === 'inline-vpn',
        'A dashboard refresh must keep an unsaved local server draft.');
    inlineAssignError = true;
    inlineLocal.cells[7].querySelector('[aria-label^="Save routing"]').click();
    await wait();
    assert(localSaved.profile === 'vpn1' && inlineLocal.querySelector('.bv-device-server').value === 'inline-vpn' &&
        !inlineLocal.cells[7].querySelector('[aria-label^="Save routing"]').disabled &&
        bv('message-detail').textContent.includes('could not be applied'),
        'A rejected inline Save must retain the draft and the original device rule for retry.');
    inlineLocal.cells[7].querySelector('[aria-label^="Save routing"]').click();
    await wait();
    assert(localSaved.profile === 'inline-vpn' && requests.some(request => request.action === 'assign' &&
        request.data.id === 'device1' && request.data.profile === 'inline-vpn' && request.data.mode === 'full' &&
        request.data.killSwitch === true && request.data.switchNow === true) &&
        rowFor(bv('device-list'), 'lan/02:00:00:00:00:20').querySelector('.bv-device-server').value === 'inline-vpn' &&
        bv('assignment').hidden,
        'Save must apply an existing local server without opening Edit or changing its routing protections.');
    inlineLocal = rowFor(bv('device-list'), 'lan/02:00:00:00:00:20');
    const localKill = inlineLocal.cells[6].querySelector('input[type="checkbox"]');
    assert(localKill.checked && !localKill.disabled && inlineLocal.cells[7].querySelector('[aria-label^="Save routing"]').disabled,
        'An editable local Kill Switch must show the saved state.');
    localKill.click();
    assert(!inlineLocal.cells[7].querySelector('[aria-label^="Save routing"]').disabled,
        'Changing only a local Kill Switch must enable Save.');
    inlineLocal.cells[7].querySelector('[aria-label^="Save routing"]').click();
    await wait();
    assert(localSaved.killSwitch === false && requests.some(request => request.action === 'assign' &&
        request.data.id === 'device1' && request.data.profile === 'inline-vpn' && request.data.killSwitch === false),
        'Saving a local Kill Switch change must retain the selected server.');
    inlineLocal = rowFor(bv('device-list'), 'lan/02:00:00:00:00:20');
    const localTorrent = inlineLocal.cells[5].querySelector('input[type="checkbox"]');
    assert(!localTorrent.disabled && !localTorrent.checked,
        'Torrent Mode must be available for a device with All traffic assigned to one server.');
    localTorrent.click();
    assert(inlineLocal.cells[6].querySelector('input').checked &&
        inlineLocal.cells[6].querySelector('input').disabled,
        'Torrent Mode must force the Kill Switch on before Save.');
    inlineLocal.cells[7].querySelector('[aria-label^="Save routing"]').click();
    await wait();
    assert(localSaved.torrentMode === true && localSaved.killSwitch === true &&
        requests.some(request => request.action === 'assign' && request.data.id === 'device1' &&
            request.data.torrentMode === true && request.data.killSwitch === true && request.data.failure === 'block'),
        'Saving Torrent Mode must enforce a fail-closed route.');
    const boundRow = rowFor(bv('device-list'), 'lan/02:00:00:00:00:31');
    const boundSelect = boundRow.querySelector('.bv-device-server');
    boundSelect.value = 'inline-vpn';
    boundSelect.dispatchEvent(new Event('change'));
    boundRow.cells[7].querySelector('[aria-label^="Save routing"]').click();
    await wait();
    assert(boundSaved.profile === 'inline-vpn' && requests.some(request => request.action === 'assign' &&
        request.data.id === 'mac-device' && request.data.profile === 'inline-vpn' &&
        request.data.backup === 'backup-vpn' && request.data.failure === 'backup' &&
        request.data.killSwitch === false && request.data.onDemand === false && request.data.bindMac === true),
        'Inline Save must preserve a LAN device’s backup, On Demand choice, and MAC binding.');
    const newLocal = rowFor(bv('device-list'), 'lan/02:00:00:00:00:81');
    const newServer = newLocal.querySelector('.bv-device-server');
    newServer.value = 'inline-vpn';
    newServer.dispatchEvent(new Event('change'));
    newLocal.cells[7].querySelector('[aria-label^="Save routing"]').click();
    await wait();
    assert(requests.some(request => request.action === 'assign' && request.data.ip === '10.0.0.81' &&
        request.data.profile === 'inline-vpn' && request.data.mode === 'full' && !request.data.id) &&
        reply.dashboard.assignments.some(row => row.ip === '10.0.0.81' && row.profile === 'inline-vpn'),
        'A discovered local device must gain an applied Full rule from the row selector.');
    bv('routing-scope').value = 'tailscale';
    bv('routing-scope').dispatchEvent(new Event('change'));
    let inlinePeer = rowFor(bv('tailnet-device-list'), 'tailnet/100.101.102.104');
    const peerServer = inlinePeer.querySelector('.bv-device-server');
    assert(['Online', 'Offline'].includes(inlinePeer.cells[2].textContent) &&
        inlinePeer.cells[6].querySelector('input[type="checkbox"]').checked &&
        !inlinePeer.cells[6].querySelector('input[type="checkbox"]').disabled,
        'Tailscale peers must show availability and permit changing the combined Kill Switch: ' +
            inlinePeer.cells[2].textContent + '/' + inlinePeer.cells[6].querySelector('input[type="checkbox"]').checked +
            '/' + inlinePeer.cells[6].querySelector('input[type="checkbox"]').disabled);
    assert(peerServer.value === 'vpn1' && !peerServer.disabled &&
        [...inlinePeer.cells[7].querySelectorAll('button')].map(control => control.textContent).includes('Cancel') &&
        [...inlinePeer.cells[7].querySelectorAll('.bv-device-test-slot > button')]
            .map(control => control.textContent).join(',') === 'Test' &&
        !inlinePeer.cells[7].querySelector('.bv-device-test-slot').textContent.includes('—') &&
        [...inlinePeer.cells[7].querySelectorAll('.bv-device-edit-actions > button')].slice(-3)
            .map(control => control.textContent).join(',') === 'Save,Edit,Cancel',
        'A saved Tailscale peer must expose its current base server inline with Test on the left.');
    peerServer.value = 'inline-vpn';
    peerServer.dispatchEvent(new Event('change'));
    inlinePeer.cells[7].querySelector('[aria-label^="Save routing"]').click();
    await wait();
    inlinePeer = rowFor(bv('tailnet-device-list'), 'tailnet/100.101.102.104');
    assert(peerSaved.profile === 'inline-vpn' && requests.some(request => request.action === 'assign' &&
        request.data.id === 'tailnet1' && request.data.profile === 'inline-vpn' &&
        request.data.mode === 'full_multi' && request.data.killSwitch === true && request.data.switchNow === true) &&
        inlinePeer.querySelector('.bv-device-server').value === 'inline-vpn',
        'Tailscale Save must switch the base server while retaining Base VPN + Multi-Path and its Kill Switch.');
    inlinePeer.cells[6].querySelector('input[type="checkbox"]').click();
    inlinePeer.cells[7].querySelector('[aria-label^="Save routing"]').click();
    await wait();
    inlinePeer = rowFor(bv('tailnet-device-list'), 'tailnet/100.101.102.104');
    assert(peerSaved.killSwitch === false && peerSaved.failure === 'wan' &&
        !inlinePeer.cells[6].querySelector('input[type="checkbox"]').checked &&
        requests.some(request => request.action === 'assign' && request.data.id === 'tailnet1' &&
            request.data.mode === 'full_multi' && request.data.killSwitch === false && request.data.failure === 'wan'),
        'An inline Tailscale combined rule saves Kill Switch off and keeps the base server.');
    inlinePeer.cells[6].querySelector('input[type="checkbox"]').click();
    inlinePeer.cells[7].querySelector('[aria-label^="Save routing"]').click();
    await wait();
    const newPeer = rowFor(bv('tailnet-device-list'), 'tailnet/100.101.102.105');
    const newPeerServer = newPeer.querySelector('.bv-device-server');
    newPeerServer.value = 'inline-vpn';
    newPeerServer.dispatchEvent(new Event('change'));
    newPeer.cells[7].querySelector('[aria-label^="Save routing"]').click();
    await wait();
    assert(requests.some(request => request.action === 'assign' && request.data.kind === 'tailnet' &&
        request.data.ip === '100.101.102.105' && request.data.interface === 'tailscale0' &&
        request.data.profile === 'inline-vpn' && !request.data.id) &&
        reply.dashboard.assignments.some(row => row.ip === '100.101.102.105' && row.profile === 'inline-vpn'),
        'A discovered Tailscale peer must gain a Full rule from the inline server selector.');
    const localNoRoute = rowFor(bv('device-list'), 'lan/02:00:00:00:00:20');
    const localNoRouteSelect = localNoRoute.querySelector('.bv-device-server');
    localNoRouteSelect.value = '__blankvpn_no_route__';
    localNoRouteSelect.dispatchEvent(new Event('change'));
    localNoRoute.cells[7].querySelector('[aria-label^="Save routing"]').click();
    await wait();
    assert(localSaved.mode === 'disabled' && localSaved.profile === '' && localSaved.killSwitch === false &&
        requests.some(request => request.action === 'assign' && request.data.id === 'device1' &&
            request.data.mode === 'disabled' && request.data.profile === '' && request.data.killSwitch === false) &&
        rowFor(bv('device-list'), 'lan/02:00:00:00:00:20').querySelector('.bv-device-server').value === '__blankvpn_no_route__',
        'A Local device must save No VPN or Proxy and use the local ISP without a Kill Switch.');
    const peerNoRoute = rowFor(bv('tailnet-device-list'), 'tailnet/100.101.102.104');
    const peerNoRouteSelect = peerNoRoute.querySelector('.bv-device-server');
    peerNoRouteSelect.value = '__blankvpn_no_route__';
    peerNoRouteSelect.dispatchEvent(new Event('change'));
    peerNoRoute.cells[7].querySelector('[aria-label^="Save routing"]').click();
    await wait();
    assert(peerSaved.mode === 'multi' && peerSaved.profile === '' && peerSaved.killSwitch === false &&
        requests.some(request => request.action === 'assign' && request.data.id === 'tailnet1' &&
            request.data.mode === 'multi' && request.data.profile === '' && request.data.killSwitch === false) &&
        rowFor(bv('tailnet-device-list'), 'tailnet/100.101.102.104').querySelector('.bv-device-server').value === '__blankvpn_no_route__' &&
        [...rowFor(bv('tailnet-device-list'), 'tailnet/100.101.102.104').querySelector('.bv-device-server').options]
            .filter(option => option.textContent === 'Local ISP (No VPN or Proxy)').length === 1,
        'A Tailscale Multi-Path device must keep its rules and show Local ISP only once.');
    const peerNoBaseKill = rowFor(bv('tailnet-device-list'), 'tailnet/100.101.102.104')
        .cells[6].querySelector('input[type="checkbox"]');
    assert(peerNoBaseKill.disabled && !peerNoBaseKill.checked,
        'A Tailscale Multi-Path device without a base server must disable Kill Switch inline.');
    assert(rowFor(bv('tailnet-device-list'), 'tailnet/100.101.102.104').cells[5]
        .querySelector('input[type="checkbox"]').disabled,
        'Multi-Path must gray out Torrent Mode on Tailscale as well as Local Network.');
    peerSaved.killSwitch = true;
    bv('refresh').click();
    await wait();
    const legacyMulti = rowFor(bv('tailnet-device-list'), 'tailnet/100.101.102.104');
    const legacyKill = legacyMulti.cells[6].querySelector('input[type="checkbox"]');
    assert(legacyKill.disabled && legacyKill.checked && legacyMulti.cells[4].textContent.includes('Kill Switch on'),
        'A saved no-base Multi-Path Kill Switch must remain visibly protected until edited.');
    peerSaved.killSwitch = false;
    bv('refresh').click();
    await wait();
    const nasPrimary = '02:00:00:00:00:90';
    const nasSecondary = '02:00:00:00:00:91';
    reply.dashboard.devices.push(
        {ipv4:'10.0.0.90', ipv4Addresses:['10.0.0.90'], mac:nasPrimary, interface:'lan', name:'NAS',
            stable:false, online:true, addressConflict:true, sources:['ARP'], canUseInterface:true},
        {ipv4:'10.0.0.90', ipv4Addresses:['10.0.0.90'], mac:nasSecondary, interface:'lan', name:'NAS port 2',
            stable:false, online:true, addressConflict:true, sources:['Kea DHCPv4'], canUseInterface:true});
    bv('routing-scope').value = 'local';
    bv('routing-scope').dispatchEvent(new Event('change'));
    bv('refresh').click();
    await wait();
    const unpairedNas = [...bv('device-list').rows].find(row => row.textContent.includes('NAS'));
    unpairedNas.querySelector('[aria-label="Edit NAS"]').click();
    const editFields = [...bv('assign-form').querySelector('.bv-fields').children]
        .filter(field => field.tagName === 'LABEL' && !field.hidden)
        .map(field => field.firstChild.textContent.trim());
    assert(bv('save-device').disabled && bv('alternate-mac').placeholder === 'Optional' &&
        [...bv('alternate-mac-choices').options].some(option => option.value === nasSecondary) &&
        bv('assignment-interface-field').hidden && !bv('use-second-mac') &&
        editFields.slice(0, 6).join('|') ===
            'Device label|IP address|MAC address 1|MAC address 2|IPv6 address|Routing mode' &&
        !bv('assign-form').textContent.includes('For normal R86S WAN traffic'),
        'The NAS editor must show the requested fields in order and require an explicit second MAC.');
    bv('alternate-mac').value = nasSecondary;
    bv('alternate-mac').dispatchEvent(new Event('input'));
    assert(!bv('save-device').disabled && bv('save-device').textContent === 'Reserve IP and save rule' &&
        bv('alternate-mac').value === nasSecondary && bv('device-bind-mac').checked,
        'Pairing the NAS ports must enable reserving its active DHCP lease and saving a route.');
    bv('close-assignment').click();
    const nasRouteName = reply.dashboard.profiles.find(profile => profile.id === 'vpn1').name;
    reply.dashboard.assignments.push({id:'nas-pair', kind:'lan', interface:'lan', mac:nasPrimary,
        alternateMac:nasSecondary, ip:'10.0.0.90', label:'NAS', mode:'full', profile:'vpn1',
        effectiveIp:'10.0.0.90', reservationIp:'10.0.0.90', appliedRoute:nasRouteName,
        failure:'block', killSwitch:true, bindMac:true, onDemand:true});
    bv('routing-scope').value = 'local';
    bv('routing-scope').dispatchEvent(new Event('change'));
    bv('refresh').click();
    await wait();
    let nasRows = [...bv('device-list').rows].filter(row => row.textContent.includes('NAS'));
    assert(nasRows.length === 1 && nasRows[0].textContent.includes(nasPrimary) &&
        nasRows[0].textContent.includes(nasSecondary),
        'Two saved NAS MAC addresses at one IP must display as one routable device.');
    assert(nasRows[0].cells[4].textContent.includes('Tunnel active') &&
        !nasRows[0].cells[4].textContent.includes('IP conflict') &&
        !nasRows[0].cells[4].textContent.includes('Follows MAC address') &&
        !nasRows[0].cells[4].textContent.includes('On Demand') &&
        !nasRows[0].cells[4].textContent.includes('Kill Switch on'),
        'An approved two-MAC NAS needs a concise routing status without a DHCP prompt: ' + nasRows[0].cells[4].textContent);
    const offlineNasPort = reply.dashboard.devices.pop();
    bv('refresh').click();
    await wait();
    const onePortNas = [...bv('device-list').rows].find(row => row.textContent.includes('NAS'));
    assert(onePortNas.cells[4].textContent.includes('Tunnel active') &&
        !onePortNas.cells[4].textContent.includes('IP conflict'),
        'An approved NAS remains concise when only one port has an ARP or DHCP record.');
    reply.dashboard.devices.push(offlineNasPort);
    bv('refresh').click();
    await wait();
    reply.dashboard.devices.push({ipv4:'10.0.0.90', ipv4Addresses:['10.0.0.90'],
        mac:'02:00:00:00:00:92', interface:'lan', name:'Other device', stable:false,
        online:true, addressConflict:true, sources:['ARP'], canUseInterface:true});
    bv('refresh').click();
    await wait();
    assert([...bv('device-list').rows].find(row => row.textContent.includes('NAS'))
        .textContent.includes('IP conflict'),
        'A third device claiming the NAS address must still display the DHCP conflict.');
    reply.dashboard.devices.pop();
    bv('refresh').click();
    await wait();
    nasRows = [...bv('device-list').rows].filter(row => row.textContent.includes('NAS'));
    const primaryPort = reply.dashboard.devices.find(device => device.mac === nasPrimary);
    const secondaryPort = reply.dashboard.devices.find(device => device.mac === nasSecondary);
    primaryPort.online = false;
    secondaryPort.online = true;
    window.blankvpnAvailabilityTick();
    await wait();
    assert(nasRows[0].cells[2].textContent === 'Online' && !nasRows[0].querySelector('.bv-offline'),
        'A two-MAC device stays online when its secondary port is online.');
    primaryPort.online = true;
    secondaryPort.online = false;
    window.blankvpnAvailabilityTick();
    await wait();
    assert(nasRows[0].cells[2].textContent === 'Online' && !nasRows[0].querySelector('.bv-offline'),
        'A two-MAC device stays online when its primary port is online.');
    primaryPort.online = false;
    window.blankvpnAvailabilityTick();
    await wait();
    assert(nasRows[0].cells[2].textContent === 'Offline' && nasRows[0].querySelector('.bv-offline'),
        'A two-MAC device is offline only when both ports are offline.');
    primaryPort.online = true;
    secondaryPort.online = true;
    window.blankvpnAvailabilityTick();
    await wait();
    const nasServer = nasRows[0].querySelector('.bv-device-server');
    nasServer.value = 'inline-vpn';
    nasServer.dispatchEvent(new Event('change'));
    nasRows[0].querySelector('[aria-label="Save routing for NAS"]').click();
    await wait();
    assert(requests.some(request => request.action === 'assign' && request.data.id === 'nas-pair' &&
        request.data.alternateMac === nasSecondary && request.data.bindMac === true),
        'Changing a NAS server inline must preserve the second MAC and DHCP binding.');
    const blockRow = rowFor(bv('device-list'), 'lan/02:00:00:00:00:20');
    const blockChoice = blockRow.querySelector('.bv-device-server');
    blockChoice.value = '__blankvpn_block__';
    blockChoice.dispatchEvent(new Event('change'));
    blockRow.querySelector('[aria-label^="Save routing"]').click();
    await wait();
    assert(localSaved.mode === 'blocked' && localSaved.profile === '' &&
        rowFor(bv('device-list'), 'lan/02:00:00:00:00:20').querySelector('.bv-device-server').value === '__blankvpn_block__',
        'Block must be available and persist from the device row selector.');
    bv('device-list').closest('table').querySelector('[data-bv-device-sort="address"]').click();
    const orderedRows = [...bv('device-list').rows];
    const lastOnline = orderedRows.findLastIndex(row => !row.textContent.includes('Offline'));
    assert(orderedRows.slice(lastOnline + 1).every(row => row.textContent.includes('Offline')),
        'Offline devices must remain below online devices after changing the sort direction.');
    const nasPin = rowFor(bv('device-list'), 'lan/' + nasPrimary).querySelector('[aria-label="Pin NAS"]');
    nasPin.click();
    assert(rowFor(bv('device-list'), 'lan/' + nasPrimary).querySelector('[aria-label="Unpin NAS"]') &&
        [...bv('device-list').rows].find(row => !row.textContent.includes('Offline'))?.dataset.deviceKey === 'lan/' + nasPrimary,
        'Pin must move the selected online device to the top and show an Unpin action.');
    system.click();
    reply.dashboard.canManageUpdates = false;
    bv('refresh').click();
    await wait();
    assert(bv('system-updates').hidden && !bv('system-backups').hidden,
        'Backup visibility must be independent from package update privileges.');
    assert(!bv('private-backups').hidden && bv('private-download').textContent.includes('encrypted private data'),
        'Root must be able to back up saved logins and proxy servers with a password.');
    reply.dashboard.canManageBackups = false;
    reply.dashboard.canManagePrivateBackups = false;
    reply.dashboard.canManage = false;
    bv('refresh').click();
    await wait();
    assert(!bv('system-page').hidden && bv('system-updates').hidden && bv('system-backups').hidden,
        'Read-only users must retain System Settings appearance access.');
    document.querySelector('[data-bv-section="network"]').click();
    assert(getComputedStyle(bv('service-form')).display === 'none', 'service management visible to read-only user');
    assert(getComputedStyle(bv('add-device')).display === 'none', 'management controls were visible to read-only user');
    assert(!bv('device-list').querySelector('button') && !bv('tailnet-device-list').querySelector('button'),
        'Read-only device controls must exclude rule editing.');
    assert(bv('vpn-select-all').disabled && bv('proxy-select-all').disabled &&
        bv('vpn-remove-selected').disabled && bv('proxy-remove-selected').disabled &&
        [...document.querySelectorAll('[data-server-selection]')].every(input => input.disabled),
        'Read-only access must disable every server selection and bulk removal control.');
    reply.dashboard.settings.enabled = true;
    reply.dashboard.settings.coverage = 'device';
    reply.dashboard.settings.defaultMode = 'multi';
    reply.dashboard.devices.push({ipv4:'10.0.0.44', mac:'02:00:00:00:00:44', interface:'lan',
        name:'Deeper Air', online:true, stable:true});
    reply.dashboard.assignments.push({id:'named-device', ip:'10.0.0.44', mac:'02:00:00:00:00:44',
        interface:'lan', label:'Deeper Air', mode:'default', profile:'', kind:'lan'});
    bv('refresh').click();
    await wait();
    const namedDevice = [...bv('device-list').rows].find(row => row.textContent.includes('Deeper Air'));
    assert(namedDevice?.textContent.includes('Default Connection') &&
        namedDevice?.textContent.includes('Multi-Path') &&
        namedDevice?.querySelector('select')?.selectedOptions[0]?.textContent === 'Default Multi-Path',
        'A named device without an individual route must display the inherited Multi-Path default.');
    document.body.setAttribute('data-fixture-result', 'PASS');
  } catch (error) {
    document.body.setAttribute('data-fixture-result', 'FAIL ' + error.message);
  }
});

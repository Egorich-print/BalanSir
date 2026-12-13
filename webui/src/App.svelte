<script>
  import { onMount, onDestroy } from 'svelte';
  import { api, subsystemEventUrl, setToken, getToken, platformLabel } from './lib/api.js';
  import { systemStatus } from './lib/status.js';
  import { toasts } from './lib/stores.js';
  import StatusBadge from './components/StatusBadge.svelte';
  import Toast from './components/ui/Toast.svelte';
  import Spinner from './components/ui/Spinner.svelte';
  import './lib/theme.css';

  import Dashboard from './views/Dashboard.svelte';
  import Network from './views/Network.svelte';
  import Qos from './views/Qos.svelte';
  import B4 from './views/B4.svelte';
  import Dpi from './views/Dpi.svelte';
  import Xray from './views/Xray.svelte';
  import VpnPool from './views/VpnPool.svelte';
  import Tailscale from './views/Tailscale.svelte';
  import Policy from './views/Policy.svelte';
  import Events from './views/Events.svelte';
  import Diagnostics from './views/Diagnostics.svelte';
  import Wifi from './views/Wifi.svelte';
  import Mptcp from './views/Mptcp.svelte';
  import Dns from './views/Dns.svelte';
  import System from './views/System.svelte';
  import Ota from './views/Ota.svelte';

  export let view = 'dashboard';

  let health = null;
  let snapshot = null;
  let platform = null;
  let healthError = null;
  let sseState = 'connecting';
  let es = null;
  let reconnectDelay = 1000;
  let lastEventAt = null;
  let refreshTimer = null;
  let booting = true;
  let platformError = null;
  let tokenInput = getToken();
  $: unauthorized = (healthError || '').includes('401');

  function saveToken() {
    setToken(tokenInput);
    refreshAll();
    toasts.ok('Token saved');
  }

  const views = [
    { id: 'dashboard', label: 'Dashboard', component: Dashboard },
    { id: 'dns', label: 'DNS', component: Dns },
    { id: 'network', label: 'Network', component: Network },
    { id: 'policy', label: 'Policy', component: Policy },
    { id: 'qos', label: 'QoS', component: Qos },
    { id: 'b4', label: 'B4', component: B4 },
    { id: 'dpi', label: 'DPI', component: Dpi },
    { id: 'wifi', label: 'Wi-Fi', component: Wifi },
    { id: 'mptcp', label: 'MPTCP', component: Mptcp },
    { id: 'xray', label: 'Xray', component: Xray },
    { id: 'vpn', label: 'VPN Pool', component: VpnPool },
    { id: 'tailscale', label: 'Tailscale', component: Tailscale },
    { id: 'ota', label: 'OTA', component: Ota },
    { id: 'system', label: 'System', component: System },
    { id: 'events', label: 'Events', component: Events },
    { id: 'diagnostics', label: 'Diagnostics', component: Diagnostics },
  ];

  $: overall = systemStatus(snapshot, health);
  $: activeView = views.find((v) => v.id === view);
  $: platLabel = platform ? platformLabel(platform.kind) + (platform.name ? ` · ${platform.name}` : '') : null;

  async function refreshAll() {
    let hadError = false;
    try {
      health = await api.health();
      healthError = null;
    } catch (e) {
      healthError = e.message + (e.requestId ? ` (req ${e.requestId.slice(0,8)})` : '');
      hadError = true;
      if (!e.message.includes('401')) toasts.error(`API: ${e.message.slice(0,120)}`);
    }
    try {
      snapshot = await api.subsystems();
    } catch (e) {
      healthError = healthError || `subsystems: ${e.message}${e.requestId ? ` (req ${e.requestId.slice(0,8)})` : ''}`;
      hadError = true;
    }
    // platform is cheap and stable — fetch once, refresh on error only
    if (!platform && !platformError) {
      try {
        platform = await api.platform();
      } catch (e) {
        // fallback to legacy? ignore — not fatal
        platformError = e.message;
      }
    }
    if (!hadError) booting = false;
    else if (health && snapshot) booting = false;
  }

  function connectSSE() {
    try { if (es) es.close(); } catch {}
    es = new EventSource(subsystemEventUrl());
    es.onopen = () => {
      sseState = 'connected';
      reconnectDelay = 1000;
    };
    const onEvent = () => {
      lastEventAt = new Date();
      refreshAll();
    };
    const namedEvents = [
      'qos_applied', 'qos_removed', 'qos_drift', 'qos_error',
      'interface_mac_changed', 'interface_mac_restored', 'interface_error',
      'tailscale_status_changed', 'tailscale_reconnected', 'tailscale_error',
      'b4_state_changed', 'b4_adapted', 'b4_recovered', 'b4_drift', 'b4_error',
      'xray_started', 'xray_stopped', 'xray_switched', 'xray_health_changed', 'xray_error',
      'vpn_pool_updated', 'vpn_active_changed', 'vpn_pool_error',
      'resync_required',
    ];
    for (const name of namedEvents) es.addEventListener(name, onEvent);
    es.onmessage = onEvent;
    es.onerror = () => {
      sseState = 'disconnected';
      try { es.close(); } catch {}
      setTimeout(connectSSE, reconnectDelay);
      reconnectDelay = Math.min(reconnectDelay * 2, 15000);
    };
  }

  onMount(() => {
    refreshAll().finally(() => { booting = false; });
    connectSSE();
    refreshTimer = setInterval(() => {
      if (Date.now() - (lastEventAt ? lastEventAt.getTime() : 0) > 15000) {
        refreshAll();
      }
    }, 10000);
  });

  onDestroy(() => {
    if (es) try { es.close(); } catch {}
    if (refreshTimer) clearInterval(refreshTimer);
  });

  function onKeydown(e) {
    if (e.key === 'Escape' && document.activeElement?.tagName === 'INPUT') document.activeElement.blur();
  }
</script>

<svelte:window on:keydown={onKeydown} />

<main>
  <header class="topbar" role="banner">
    <div class="brand">
      <span class="logo" aria-hidden="true">🛡️</span>
      <div>
        <h1>BalanSir</h1>
        <p class="subtitle">
          Network policy &amp; control platform
          {#if health}<span class="ver">v{health.version}</span>{/if}
          {#if platform}<span class="plat" title="{platform.kind} — {platform.name}">{platformLabel(platform.kind)}</span>{/if}
        </p>
      </div>
    </div>
    <div class="topbar-right">
      {#if booting}<Spinner size={16} label="" />{/if}
      <span class="sse {sseState}" title="Server-Sent Events">{#if sseState === 'connected'}●{:else}○{/if} SSE {sseState}</span>
      <StatusBadge status={overall.status} title={overall.title} />
    </div>
  </header>

  {#if healthError}
    <div class="banner banner-error" role="alert">
      <span>⚠ API unreachable — {healthError}</span>
      <button class="retry" on:click={refreshAll}>Retry</button>
    </div>
  {/if}

  {#if unauthorized}
    <div class="banner banner-error token-banner" role="alert">
      <label>API token
        <input type="password" bind:value={tokenInput} placeholder="bearer token" aria-label="API token" />
      </label>
      <button class="retry" on:click={saveToken}>Save</button>
      <span class="hint">Stored in your browser only; sent as Bearer for API requests.</span>
    </div>
  {/if}

  <nav class="tabs" role="tablist" aria-label="Sections">
    {#each views as v}
      <button
        role="tab"
        aria-selected={view === v.id}
        class:active={view === v.id}
        on:click={() => (view = v.id)}
      >
        {v.label}
      </button>
    {/each}
  </nav>

  <section class="content" aria-live="polite">
    {#if booting && !snapshot}
      <div class="booting card">
        <Spinner label="Loading gateway state…" />
        <p class="muted" style="margin-top:8px">Connecting to daemon and reading platform descriptor…</p>
      </div>
    {:else if !activeView}
      <div class="card">Unknown view: {view}</div>
    {:else}
      <svelte:component this={activeView.component}
        {health}
        {snapshot}
        {overall}
        {healthError}
        {sseState}
        {platform}
      />
    {/if}
  </section>

  <footer class="foot muted">
    {#if platform}
      <span>Platform: <strong>{platform.name}</strong> ({platform.kind})</span>
      <span>· OTA slots: {platform.ota_slots ? 'yes' : 'no (single-root)'}</span>
      <span>· Boot: {platform.storage?.boot_mount} → Persistent: {platform.storage?.persistent_mount}</span>
    {:else}
      <span>BalanSir — hardware-agnostic build. API base: same-origin.</span>
    {/if}
  </footer>
</main>

<Toast />

<style>
  :global(body) {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--font);
  }
  main { max-width: 1280px; margin: 0 auto; padding: 16px 20px 60px; }
  .topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border);
    gap: 12px;
    flex-wrap: wrap;
  }
  .brand { display: flex; gap: 12px; align-items: center; }
  .logo { font-size: 28px; }
  h1 { margin: 0; font-size: 1.4rem; color: var(--accent); }
  .subtitle { margin: 0; color: var(--text-muted); font-size: 0.85rem; display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
  .ver { color: #4a5a75; }
  .plat { background: var(--info-bg); color: var(--info); border: 1px solid var(--border); padding: 1px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; }
  .topbar-right { display: flex; align-items: center; gap: 14px; }
  .sse { font-size: 0.75rem; color: var(--text-muted); }
  .sse.connected { color: var(--ok); }
  .sse.disconnected { color: var(--bad); }
  .banner {
    margin: 12px 0; padding: 10px 14px; border-radius: var(--radius-sm); font-size: 0.9rem; display:flex; gap:12px; align-items:center; flex-wrap:wrap;
  }
  .banner-error { background: #3a1513; color: #ff9c9c; border:1px solid #4a1210; }
  .retry { background: var(--bg-card); color: var(--text); border:1px solid var(--border); border-radius: var(--radius-sm); padding:6px 12px; cursor:pointer; }
  .retry:hover { border-color: var(--border-strong); }
  .token-banner { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .token-banner label { display: flex; gap: 8px; align-items: center; font-size: 0.85rem; }
  .token-banner input { background: var(--bg); color: var(--text); border: 1px solid #4a1210; border-radius: 6px; padding: 6px 10px; }
  .token-banner .hint { color: var(--text-muted); font-size: 0.75rem; }
  .tabs {
    display: flex; gap: 4px; margin: 14px 0; flex-wrap: wrap; overflow-x:auto; scrollbar-width: thin; padding-bottom:4px;
  }
  .tabs button {
    background: transparent; color: #9fb0cc; border: 1px solid var(--border);
    padding: 7px 14px; border-radius: var(--radius-sm); cursor: pointer; font-size: 0.86rem; white-space:nowrap;
  }
  .tabs button:hover { border-color: #3a4a6a; }
  .tabs button.active {
    background: var(--accent-weak); color: var(--ok); border-color: #1e5c3d;
  }
  .tabs button:focus-visible { box-shadow: var(--focus); }
  .content { margin-top: 8px; }
  .booting { display:flex; flex-direction:column; align-items:flex-start; gap:4px; }
  .foot { margin-top: 28px; padding-top:12px; border-top:1px solid var(--border); font-size:0.75rem; display:flex; gap:10px; flex-wrap:wrap; }
  .foot strong { color: var(--text); }
</style>

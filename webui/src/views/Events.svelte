<script>
  import { onMount, onDestroy } from 'svelte';
  import { api, subsystemEventUrl } from '../lib/api.js';
  import Card from '../components/ui/Card.svelte';
  import Skeleton from '../components/ui/Skeleton.svelte';
  import EmptyState from '../components/ui/EmptyState.svelte';

  export let sseState;

  let events = [];
  let subsystemEvents = [];
  let limit = 200;
  let historyLoading = true;

  async function loadHistory() {
    try {
      const list = await api.events();
      const arr = Array.isArray(list) ? list : (list && list.events) || [];
      events = Array.isArray(arr) ? arr.slice(-limit).reverse() : [];
    } catch (e) {
      events = [{ timestamp: Date.now() / 1000, event_type: 'error', details: `Cannot load history: ${e.message}` }];
    } finally {
      historyLoading = false;
    }
  }

  let es = null;
  let reconnectDelay = 1000;

  function handleSSEMessage(event) {
    let payload = {};
    try { payload = JSON.parse(event.data); } catch (e) { /* keep raw */ }
    // The backend sends named events (`event: qos_applied` etc.) which do NOT
    // fire onmessage; listen for them explicitly. Data-only events fall back
    // to the generic message type.
    const type = event.type || 'message';
    let detail = payload;
    if (type === 'message' && event.data === 'ping') {
      return; // keep-alive pings are not events
    }
    subsystemEvents = [
      {
        timestamp: Date.now() / 1000,
        event_type: type,
        details: typeof detail === 'string' ? detail : JSON.stringify(detail),
      },
      ...subsystemEvents,
    ].slice(0, 100);
  }

  function connect() {
    es = new EventSource(subsystemEventUrl());
    es.onopen = () => (reconnectDelay = 1000);
    es.onmessage = handleSSEMessage;
    // Named events do not trigger onmessage; register a listener for them.
    es.addEventListener('qos_applied', handleSSEMessage);
    es.addEventListener('qos_removed', handleSSEMessage);
    es.addEventListener('qos_drift', handleSSEMessage);
    es.addEventListener('qos_error', handleSSEMessage);
    es.addEventListener('interface_mac_changed', handleSSEMessage);
    es.addEventListener('interface_mac_restovar(--bad)', handleSSEMessage);
    es.addEventListener('interface_error', handleSSEMessage);
    es.addEventListener('tailscale_status_changed', handleSSEMessage);
    es.addEventListener('tailscale_reconnected', handleSSEMessage);
    es.addEventListener('tailscale_error', handleSSEMessage);
    es.addEventListener('b4_state_changed', handleSSEMessage);
    es.addEventListener('b4_adapted', handleSSEMessage);
    es.addEventListener('b4_recovevar(--bad)', handleSSEMessage);
    es.addEventListener('b4_drift', handleSSEMessage);
    es.addEventListener('b4_error', handleSSEMessage);
    es.addEventListener('xray_started', handleSSEMessage);
    es.addEventListener('xray_stopped', handleSSEMessage);
    es.addEventListener('xray_switched', handleSSEMessage);
    es.addEventListener('xray_health_changed', handleSSEMessage);
    es.addEventListener('xray_error', handleSSEMessage);
    es.addEventListener('vpn_pool_updated', handleSSEMessage);
    es.addEventListener('vpn_active_changed', handleSSEMessage);
    es.addEventListener('vpn_pool_error', handleSSEMessage);
    es.addEventListener('resync_requivar(--bad)', handleSSEMessage);
    es.onerror = () => {
      es.close();
      setTimeout(connect, reconnectDelay);
      reconnectDelay = Math.min(reconnectDelay * 2, 15000);
    };
  }

  onMount(() => {
    loadHistory();
    connect();
    const t = setInterval(loadHistory, 30000);
    return () => { clearInterval(t); };
  });

  onDestroy(() => { if (es) es.close(); });

  function time(ts) {
    return new Date(ts * 1000).toLocaleTimeString();
  }
</script>

<h2>Events &amp; Diagnostics</h2>

<p class="sse-line">Live SSE stream: <span class:connected={sseState === 'connected'}>{sseState}</span>
  — subsystem events appear instantly; the log below is the persisted event history.
</p>

{#if subsystemEvents.length}
  <Card title="Live subsystem events">
    <div class="list">
      {#each subsystemEvents as e}
        <div class="event">
          <span class="type">{e.event_type}</span>
          <span class="details">{e.details}</span>
          <span class="time">{time(e.timestamp)}</span>
        </div>
      {/each}
    </div>
  </Card>
{/if}

<Card title="Event history" loading={historyLoading}>
  {#if events.length}
    <div class="list">
      {#each events as e}
        <div class="event">
          <span class="type">{e.event_type}</span>
          <span class="details">{e.details}</span>
          <span class="time">{time(e.timestamp)}</span>
        </div>
      {/each}
    </div>
  {:else}
    <EmptyState icon="📜" title="No events recorded yet" hint="The subsystem will log events here as they happen." />
  {/if}
</Card>

<style>
  h2 { color: var(--accent); font-size: 1.05rem; }
  .sse-line { color: var(--text-muted); font-size: 0.85rem; }
  .sse-line span.connected { color: var(--ok); }
  .list { max-height: 420px; overflow-y: auto; }
  .event { padding: 7px 8px; border-bottom: 1px solid var(--border); font-size: 0.85rem; display: flex; gap: 10px; align-items: baseline; }
  .type { font-weight: 700; color: var(--accent); min-width: 130px; }
  .details { color: var(--text); flex: 1; word-break: break-all; font-family: monospace; font-size: 0.78rem; }
  .time { color: var(--text-faint); font-size: 0.75rem; white-space: nowrap; }
</style>

<script>
  import { onMount } from 'svelte';
  import { api, fmtBytes } from '../lib/api.js';
  import Card from '../components/ui/Card.svelte';
  import Skeleton from '../components/ui/Skeleton.svelte';
  import EmptyState from '../components/ui/EmptyState.svelte';
  import { toasts } from '../lib/stores.js';

  let data = null;
  let error = '';
  let loading = true;
  let filterDomain = '';
  let filterOutcome = '';
  let page = 1;
  const perPage = 100;

  async function load() {
    loading = true;
    try {
      error = '';
      let params = `?page=${page}&per_page=${perPage}`;
      if (filterDomain) params += '&domain=' + encodeURIComponent(filterDomain);
      if (filterOutcome) params += '&outcome=' + encodeURIComponent(filterOutcome);
      data = await api.dnsDashboard(params);
    } catch (e) {
      error = e.message || 'failed to load DNS data';
      if (!error.includes('401')) toasts.error(error);
    } finally {
      loading = false;
    }
  }

  function fmtCount(n) {
    if (n == null) return '—';
    if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
    if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
    return String(n);
  }

  async function reloadBlocklist() {
    try {
      const r = await fetch('/api/v1/dns/blocklist/reload', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(typeof localStorage !== 'undefined' && localStorage.getItem('balansir_token') ? { 'Authorization': `Bearer ${localStorage.getItem('balansir_token')}` } : {}),
        },
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      toasts.ok('Blocklist reloaded');
    } catch (e) {
      toasts.error(`Blocklist reload failed: ${e.message}`);
    }
  }

  onMount(() => load());
</script>

<h1>DNS / Connections</h1>

<Card title="Overview" subtitle="Live resolver stats" loading={loading} error={error}>
  {#if data}
    <div class="cards">
      <div class="stat"><b>{fmtCount(data.stats.totalQueries)}</b><span>queries</span></div>
      <div class="stat"><b>{fmtCount(data.stats.totalBlocked)}</b><span>blocked</span></div>
      <div class="stat"><b>{data.stats.blockPercent.toFixed(1)}%</b><span>block rate</span></div>
      <div class="stat"><b>{data.stats.queriesPerSec.toFixed(1)}</b><span>q/s</span></div>
    </div>
    <div class="filters">
      <input
        type="text"
        placeholder="filter domain…"
        bind:value={filterDomain}
        on:input={load}
        aria-label="Filter by domain"
      />
      <select bind:value={filterOutcome} on:change={load} aria-label="Filter by outcome">
        <option value="">all outcomes</option>
        <option value="blocked">blocked</option>
        <option value="upstream">upstream</option>
        <option value="cached">cached</option>
        <option value="failed">failed</option>
      </select>
      <button class="link" on:click={reloadBlocklist} title="Force re-read of the blocklist file">reload blocklist</button>
    </div>
  {/if}
</Card>

{#if data}
  <Card title="Top Domains" subtitle="Most-queried hostnames">
    {#if data.topDomains && data.topDomains.length}
      <div class="table-wrap">
        <table>
          <thead><tr><th>Domain</th><th>Count</th></tr></thead>
          <tbody>
            {#each data.topDomains as [d, c]}
              <tr><td class="mono">{d}</td><td class="num">{fmtCount(c)}</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}
      <EmptyState icon="📈" title="No top domains yet" hint="Wait for the resolver to handle some traffic." />
    {/if}
  </Card>

  <Card title="Top Blocked" subtitle="Hardest-hit by the blocklist">
    {#if data.topBlocked && data.topBlocked.length}
      <div class="table-wrap">
        <table>
          <thead><tr><th>Domain</th><th>Count</th></tr></thead>
          <tbody>
            {#each data.topBlocked as [d, c]}
              <tr><td class="mono">{d}</td><td class="num">{fmtCount(c)}</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}
      <EmptyState icon="🛡️" title="No blocked queries yet" hint="Once a blocked domain is queried, it will show up here." />
    {/if}
  </Card>

  <Card title="Recent Queries" subtitle="{data.entries.length} entries on this page">
    {#if data.entries.length}
      <div class="table-wrap">
        <table>
          <thead><tr><th>Time</th><th>Client</th><th>Domain</th><th>Type</th><th>Outcome</th></tr></thead>
          <tbody>
            {#each data.entries as e}
              <tr>
                <td class="mono">{new Date(e.tsMs).toLocaleTimeString()}</td>
                <td class="mono">{e.client}</td>
                <td class="mono">{e.domain}</td>
                <td>{e.qtype}</td>
                <td>
                  <span class="outcome outcome-{e.outcome}">{e.outcome}</span>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}
      <EmptyState icon="🔍" title="No queries logged yet" hint="The resolver hasn't seen any traffic since startup." />
    {/if}
  </Card>
{/if}

<style>
  .cards { display: flex; gap: 12px; flex-wrap: wrap; }
  .stat {
    background: var(--bg);
    padding: 10px 16px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    text-align: center;
    display: flex; flex-direction: column;
    min-width: 96px;
  }
  .stat b { font-size: 1.3em; color: var(--accent); font-variant-numeric: tabular-nums; }
  .stat span { color: var(--text-muted); font-size: 0.78rem; }
  .filters { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-top: 12px; }
  .filters input,
  .filters select {
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    padding: 6px 10px;
    border-radius: var(--radius-sm);
    font-size: 0.86rem;
  }
  .filters input:focus-visible,
  .filters select:focus-visible { box-shadow: var(--focus); }
  .link {
    background: none;
    border: 1px solid var(--border);
    color: var(--accent);
    padding: 6px 10px;
    border-radius: var(--radius-sm);
    cursor: pointer;
    font-size: 0.82rem;
  }
  .link:hover { border-color: var(--border-strong); }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
  th, td { padding: 6px 10px; text-align: left; border-bottom: 1px solid var(--border); }
  th { color: var(--text-muted); font-size: 0.72rem; text-transform: uppercase; }
  td.num { text-align: right; font-variant-numeric: tabular-nums; }
  .outcome {
    display: inline-block;
    padding: 1px 6px;
    border-radius: 6px;
    font-size: 0.72rem;
    font-weight: 600;
  }
  .outcome-blocked { background: var(--bad-bg); color: var(--bad); }
  .outcome-upstream, .outcome-cached { background: var(--ok-bg); color: var(--ok); }
  .outcome-failed { background: var(--warn-bg); color: var(--warn); }
</style>

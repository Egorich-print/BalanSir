<script>
  import { api } from '../lib/api.js';

  let data = null;
  let loading = true;
  let error = '';
  let filterDomain = '';
  let filterOutcome = '';
  let refreshTimer;

  const OUTCOME_COLORS = {
    blocked: '#ef4444',
    cached: '#22c55e',
    upstream: '#3b82f6',
    failed: '#f97316',
  };

  async function load() {
    try {
      error = '';
      let url = '/dns/dashboard?limit=200';
      if (filterDomain) url += '&domain=' + encodeURIComponent(filterDomain);
      if (filterOutcome) url += '&outcome=' + encodeURIComponent(filterOutcome);
      data = await api(url);
    } catch (e) {
      error = e.message || 'Failed to load DNS data';
    } finally {
      loading = false;
    }
  }

  function startAutoRefresh() {
    refreshTimer = setInterval(load, 10000);
  }

  function stopAutoRefresh() {
    clearInterval(refreshTimer);
  }

  function fmtTime(tsMs) {
    return new Date(tsMs).toLocaleTimeString();
  }

  $: if (filterDomain !== undefined || filterOutcome !== undefined) load();

  load().then(startAutoRefresh);
</script>

{#if loading}
  <p class="loading">Loading DNS data…</p>
{:else if error}
  <p class="error">{error}</p>
{:else if data}
  <svelte:head><title>DNS / Connections — BalanSir</title></svelte:head>

  <h1>DNS & Connections</h1>

  <!-- Summary cards -->
  <div class="stats-grid">
    <div class="card">
      <strong>{data.stats.totalQueries.toLocaleString()}</strong>
      <span>total queries</span>
    </div>
    <div class="card">
      <strong>{data.stats.totalBlocked.toLocaleString()}</strong>
      <span>blocked</span>
    </div>
    <div class="card">
      <strong>{data.stats.blockPercent}%</strong>
      <span>block rate</span>
    </div>
    <div class="card">
      <strong>{data.stats.queriesPerSec.toFixed(1)}</strong>
      <span>queries/sec</span>
    </div>
  </div>

  <!-- Filters -->
  <div class="filters">
    <input type="text" bind:value={filterDomain} placeholder="Filter by domain…" />
    <select bind:value={filterOutcome}>
      <option value="">All outcomes</option>
      <option value="blocked">Blocked</option>
      <option value="cached">Cached</option>
      <option value="upstream">Upstream</option>
      <option value="failed">Failed</option>
    </select>
    <button on:click={load}>Refresh</button>
  </div>

  <div class="tables">
    <!-- Top domains -->
    <div class="section">
      <h2>Top Queried Domains</h2>
      {#if data.topDomains.length}
        <table>
          <thead><tr><th>Domain</th><th>Count</th></tr></thead>
          <tbody>
            {#each data.topDomains as [domain, count]}
              <tr><td>{domain}</td><td>{count}</td></tr>
            {/each}
          </tbody>
        </table>
      {:else}<p class="muted">No data yet.</p>{/if}
    </div>

    <!-- Top blocked -->
    <div class="section">
      <h2>Top Blocked Domains</h2>
      {#if data.topBlocked.length}
        <table>
          <thead><tr><th>Domain</th><th>Count</th></tr></thead>
          <tbody>
            {#each data.topBlocked as [domain, count]}
              <tr><td class="blocked">{domain}</td><td>{count}</td></tr>
            {/each}
          </tbody>
        </table>
      {:else}<p class="muted">Nothing blocked yet.</p>{/if}
    </div>
  </div>

  <!-- Query log -->
  <h2>Recent Queries ({data.entries.length})</h2>
  {#if data.entries.length}
    <div class="wrap">
      <table>
        <thead>
          <tr>
            <th>Time</th><th>Client</th><th>Domain</th>
            <th>Type</th><th>Outcome</th><th>Latency</th>
          </tr>
        </thead>
        <tbody>
          {#each data.entries as e}
            <tr>
              <td>{fmtTime(e.tsMs)}</td>
              <td>{e.client}</td>
              <td class="domain">{e.domain}</td>
              <td>{e.qtype}</td>
              <td>
                <span class="outcome" style="color: {OUTCOME_COLORS[e.outcome] || '#999'}">
                  {e.outcome}
                </span>
              </td>
              <td>{e.latencyUs > 0 ? `${(e.latencyUs / 1000).toFixed(1)} ms` : '—'}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else}
    <p class="muted">No queries logged yet. Make sure the DNS forwarder is running and clients are pointing at it.</p>
  {/if}

  <style>
    .stats-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px; }
    .card { background: var(--bg2, #f8f9fa); padding: 16px; border-radius: 8px; text-align: center; display: flex; flex-direction: column; gap: 4px; }
    .card strong { font-size: 1.5em; }
    .card span { color: #888; font-size: 0.85em; }
    .filters { display: flex; gap: 8px; margin: 16px 0; align-items: center; }
    .filters input, .filters select, .filters button { padding: 6px 10px; border-radius: 6px; border: 1px solid #ddd; }
    .filters input { flex-grow: 1; max-width: 300px; }
    .tables { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin: 16px 0; }
    .section h2 { font-size: 1em; margin-top: 0; }
    table { width: 100%; border-collapse: collapse; }
    th, td { padding: 6px 10px; text-align: left; border-bottom: 1px solid var(--border, #eee); }
    th { color: #666; font-size: 0.85em; }
    .domain { word-break: break-all; }
    .blocked { color: #ef4444; }
    .outcome { font-weight: 600; font-size: 0.85em; text-transform: uppercase; }
    .muted { color: #999; }
    .loading, .error { padding: 20px; text-align: center; }
    .error { color: red; }
    @media (max-width: 768px) {
      .stats-grid { grid-template-columns: repeat(2, 1fr); }
      .tables { grid-template-columns: 1fr; }
    }
  </style>
{/if}

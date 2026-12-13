<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';

  let data = null;
  let error = '';
  let loading = true;
  let filterDomain = '';
  let filterOutcome = '';

  async function load() {
    try {
      error = '';
      let params = '?limit=100';
      if (filterDomain) params += '&domain=' + encodeURIComponent(filterDomain);
      if (filterOutcome) params += '&outcome=' + encodeURIComponent(filterOutcome);
      data = await api.dnsDashboard(params);
    } catch (e) {
      error = e.message || 'failed to load DNS data';
    } finally {
      loading = false;
    }
  }

  onMount(() => load());
</script>

<h1>DNS / Connections</h1>

{#if loading}
  <p>Loading…</p>
{:else if error}
  <p class="err">{error}</p>
{:else if data}
  <div class="cards">
    <div><b>{data.stats.totalQueries}</b><span>queries</span></div>
    <div><b>{data.stats.totalBlocked}</b><span>blocked</span></div>
    <div><b>{data.stats.blockPercent}%</b><span>rate</span></div>
    <div><b>{data.stats.queriesPerSec.toFixed(1)}</b><span>q/s</span></div>
  </div>

  <div class="filters">
    <input placeholder="filter domain…" bind:value={filterDomain} on:input={load} />
    <select bind:value={filterOutcome} on:change={load}>
      <option value="">all outcomes</option>
      <option value="blocked">blocked</option>
      <option value="upstream">upstream</option>
      <option value="cached">cached</option>
    </select>
  </div>

  {#if data.topDomains && data.topDomains.length}
    <h2>Top Domains</h2>
    <table>
      {#each data.topDomains as [d, c]}
        <tr><td>{d}</td><td>{c}</td></tr>
      {/each}
    </table>
  {/if}

  {#if data.topBlocked && data.topBlocked.length}
    <h2>Top Blocked</h2>
    <table>
      {#each data.topBlocked as [d, c]}
        <tr><td>{d}</td><td>{c}</td></tr>
      {/each}
    </table>
  {/if}

  <h2>Recent Queries ({data.entries.length})</h2>
  {#if data.entries.length}
    <table>
      <thead><tr><th>Time</th><th>Client</th><th>Domain</th><th>Type</th><th>Outcome</th></tr></thead>
      <tbody>
        {#each data.entries as e}
          <tr>
            <td>{new Date(e.tsMs).toLocaleTimeString()}</td>
            <td>{e.client}</td>
            <td>{e.domain}</td>
            <td>{e.qtype}</td>
            <td>{e.outcome}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <p>No queries logged yet.</p>
  {/if}
{:else}
  <p>No data available.</p>
{/if}

<style>
  .cards { display: flex; gap: 12px; margin: 12px 0; flex-wrap: wrap; }
  .cards > div { background: var(--bg2, #f5f5f5); padding: 10px 16px; border-radius: 8px; text-align: center; display: flex; flex-direction: column; }
  .cards b { font-size: 1.3em; }
  .cards span { color: #888; font-size: 0.8em; }
  .filters { display: flex; gap: 8px; margin: 12px 0; }
  .filters input, .filters select { padding: 6px; border-radius: 4px; border: 1px solid #ddd; }
  table { width: 100%; border-collapse: collapse; margin: 8px 0; }
  th, td { padding: 4px 8px; text-align: left; border-bottom: 1px solid #eee; font-size: 0.9em; }
  th { color: #666; }
  .err { color: red; padding: 12px; }
</style>

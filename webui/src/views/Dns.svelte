<script>
  import { onMount } from 'svelte';
  import { api } from '../lib/api.js';

  let data = null;
  let error = '';
  let loading = true;

  onMount(async () => {
    try {
      let url = '?limit=100';
      if (filterDomain) url += '&domain=' + encodeURIComponent(filterDomain);
      if (filterOutcome) url += '&outcome=' + encodeURIComponent(filterOutcome);
      data = await api.dnsDashboard(url);
    } catch (e) {
      error = e.message || 'failed to load';
    } finally {
      loading = false;
    }
  });

  function fmtTime(ts) {
    return new Date(ts).toLocaleTimeString();
  }
</script>

<h1>DNS / Connections</h1>

{#if loading}
  <p>Loading…</p>
{:else if error}
  <p class="err">{error}</p>
{:else if data}
  <div class="cards">
    <div><b>{data.stats.totalQueries}</b> queries</div>
    <div><b>{data.stats.totalBlocked}</b> blocked</div>
    <div><b>{data.stats.blockPercent}%</b> rate</div>
  </div>

  <h2>Recent</h2>
  {#if data.entries && data.entries.length}
    <table>
      <tr><th>Time</th><th>Client</th><th>Domain</th><th>Outcome</th></tr>
      {#each data.entries as e}
        <tr>
          <td>{fmtTime(e.tsMs)}</td>
          <td>{e.client}</td>
          <td>{e.domain}</td>
          <td>{e.outcome}</td>
        </tr>
      {/each}
    </table>
  {:else}
    <p>No queries yet.</p>
  {/if}

  <h2>Top Blocked</h2>
  {#if data.topBlocked && data.topBlocked.length}
    <ul>
      {#each data.topBlocked as [d, c]}
        <li>{d} ({c})</li>
      {/each}
    </ul>
  {:else}
    <p>Nothing blocked.</p>
  {/if}
{:else}
  <p>No data.</p>
{/if}

<style>
  .cards { display: flex; gap: 16px; margin: 16px 0; }
  .cards > div { background: #f5f5f5; padding: 12px 20px; border-radius: 8px; text-align: center; }
  table { width: 100%; border-collapse: collapse; }
  th, td { padding: 4px 8px; text-align: left; border-bottom: 1px solid #eee; }
  th { color: #666; font-size: 0.85em; }
  .err { color: red; }
</style>

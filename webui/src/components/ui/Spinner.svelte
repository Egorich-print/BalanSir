<script>
  export let label = 'Loading…';
  export let size = 20;
</script>

<div class="spin-wrap" aria-live="polite" aria-busy="true">
  <span class="spinner" style="width:{size}px;height:{size}px"></span>
  {#if label}<span class="label">{label}</span>{/if}
</div>

<style>
  .spin-wrap { display:inline-flex; align-items:center; gap:8px; color: var(--text-muted); font-size:0.86rem; }
  .spinner { border:2px solid var(--border); border-top-color: var(--accent); border-radius:50%; display:inline-block; animation: spin 0.85s linear infinite; }
  .label { color: var(--text-muted); }
  @keyframes spin { to { transform: rotate(360deg); } }
</style>

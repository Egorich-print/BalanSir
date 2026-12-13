<script>
  export let title = '';
  export let subtitle = '';
  export let loading = false;
  export let error = '';
</script>

<div class="ui-card">
  {#if title}
    <div class="ui-card-head">
      <div>
        <h3>{title}</h3>
        {#if subtitle}<p class="sub">{subtitle}</p>{/if}
      </div>
      <slot name="actions" />
    </div>
  {/if}
  {#if loading}
    <div class="skeleton-wrap">
      <div class="skeleton line" style="width: 70%"></div>
      <div class="skeleton line" style="width: 92%"></div>
      <div class="skeleton line" style="width: 80%"></div>
    </div>
  {:else if error}
    <div class="ui-error">
      <span>⚠ {error}</span>
      <slot name="error-actions" />
    </div>
  {:else}
    <slot />
  {/if}
</div>

<style>
  .ui-card { background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius); padding: 16px; }
  .ui-card-head { display:flex; align-items:center; justify-content:space-between; gap:12px; margin-bottom:12px; }
  .ui-card-head h3 { margin:0; color: var(--accent); font-size:0.95rem; }
  .sub { margin:2px 0 0; color: var(--text-muted); font-size:0.8rem; }
  .ui-error { background: var(--bad-bg); color: #ff9c9c; border-radius: var(--radius-sm); padding:10px 12px; font-size:0.86rem; display:flex; justify-content:space-between; align-items:center; }
  .skeleton-wrap { display:flex; flex-direction:column; gap:8px; padding:8px 0; }
  .skeleton { height:12px; border-radius:6px; background: linear-gradient(90deg, #0f1a33 25%, #1a2a52 37%, #0f1a33 63%); background-size: 400% 100%; animation: shimmer 1.2s ease-in-out infinite; }
  .skeleton.line { height:10px; }
  @keyframes shimmer { 0% { background-position: 100% 0 } 100% { background-position: 0 0 } }
</style>

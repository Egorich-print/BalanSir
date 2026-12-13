<script>
  export let icon = '—';
  export let title = 'Nothing here yet';
  export let hint = '';
</script>

<div class="empty">
  <div class="icon">{icon}</div>
  <div class="title">{title}</div>
  {#if hint}<div class="hint">{hint}</div>{/if}
  <div class="actions"><slot /></div>
</div>

<style>
  .empty { text-align:center; padding:28px 16px; color: var(--text-muted); border:1px dashed var(--border); border-radius: var(--radius); background: rgba(255,255,255,.02); }
  .icon { font-size:1.6rem; margin-bottom:6px; }
  .title { color: var(--text); font-weight:600; margin-bottom:4px; }
  .hint { font-size:0.82rem; color: var(--text-faint); margin-bottom:10px; }
  .actions { margin-top:8px; }
</style>

<script>
  import { toasts } from '../../lib/stores.js';
</script>

<div class="toast-stack" aria-live="polite">
  {#each $toasts as t (t.id)}
    <div class="toast {t.kind}">
      <span class="msg">{t.message}</span>
      <button class="dismiss" on:click={() => toasts.dismiss(t.id)} aria-label="Dismiss">×</button>
    </div>
  {/each}
</div>

<style>
  .toast-stack { position: fixed; right:16px; bottom:16px; display:flex; flex-direction:column; gap:8px; z-index: 1000; max-width: 420px; }
  .toast { display:flex; align-items:center; justify-content:space-between; gap:12px; padding:10px 12px; border-radius: var(--radius-sm); border:1px solid var(--border); background: #16213e; box-shadow: var(--shadow); font-size:0.86rem; }
  .toast.ok { border-color: #1e5c3d; background: #123b2a; color: #b6f0c9; }
  .toast.warn { border-color: #5a4510; background: #2a2210; color: #f5c26b; }
  .toast.error { border-color: #4a1210; background: #2a1513; color: #ff9c9c; }
  .toast.info { border-color: var(--border); color: var(--text); }
  .dismiss { background:none; border:none; color:inherit; cursor:pointer; font-size:1.2rem; line-height:1; }
</style>

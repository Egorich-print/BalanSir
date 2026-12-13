<script>
  export let variant = 'default'; // default | primary | ghost | danger
  export let size = 'md'; // sm | md
  export let disabled = false;
  export let loading = false;
  export let type = 'button';
</script>

<button {type} class="btn {variant} {size}" disabled={disabled || loading} on:click>
  {#if loading}<span class="spin">⟳</span>{/if}
  <slot />
</button>

<style>
  .btn { border:1px solid var(--border); background: transparent; color: var(--text-muted); padding:7px 14px; border-radius: var(--radius-sm); cursor:pointer; font-size:0.86rem; display:inline-flex; align-items:center; gap:6px; }
  .btn:hover { border-color: var(--border-strong); color: var(--text); }
  .btn:disabled { opacity:.55; cursor:not-allowed; }
  .btn.primary { background: var(--accent-weak); color: var(--ok); border-color: #1e5c3d; }
  .btn.primary:hover { background: #123b2a; }
  .btn.ghost { border-color: transparent; }
  .btn.danger { background: var(--bad-bg); color: #ff9c9c; border-color: #4a1210; }
  .btn.sm { padding:4px 10px; font-size:0.78rem; }
  .spin { display:inline-block; animation: spin 0.9s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }
</style>

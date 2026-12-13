<script>
  export let lines = 3;
  export let widths = null; // e.g. [70,92,80]
</script>

<div class="sk">
  {#each Array(lines) as _, i}
    <div class="line" style="width:{(widths && widths[i]) || 80 + (i%2?6:-6)}%"></div>
  {/each}
</div>

<style>
  .sk { display:flex; flex-direction:column; gap:8px; }
  .line { height:10px; border-radius:6px; background: linear-gradient(90deg, #0f1a33 25%, #1a2a52 37%, #0f1a33 63%); background-size:400% 100%; animation: shimmer 1.2s ease-in-out infinite; }
  @keyframes shimmer { 0% { background-position: 100% 0 } 100% { background-position: 0 0 } }
</style>

<script>
  import { api, fmtBytes, platformLabel } from '../lib/api.js';
  import Card from '../components/ui/Card.svelte';
  import Button from '../components/ui/Button.svelte';
  import Skeleton from '../components/ui/Skeleton.svelte';
  import EmptyState from '../components/ui/EmptyState.svelte';
  import { toasts } from '../lib/stores.js';

  export let snapshot;
  export let healthError;
  export let platform = null;

  let action = {};
  let macInput = {};

  async function restoreMac(iface) {
    action[iface.name] = 'working';
    try {
      await api.restoreMac(iface.name);
      action[iface.name] = 'ok';
      toasts.ok(`MAC restored on ${iface.name}`);
    } catch (e) {
      action[iface.name] = e.message;
      toasts.error(e.message);
    }
    setTimeout(() => (action[iface.name] = ''), 3000);
  }

  async function applyCloneMac(iface) {
    const mac = (macInput[iface.name] || '').trim().toLowerCase();
    if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) {
      action[iface.name] = 'invalid MAC (expected aa:bb:cc:dd:ee:ff)';
      toasts.warn('Invalid MAC format');
      return;
    }
    action[iface.name] = 'working';
    try {
      await api.setMac(iface.name, mac);
      action[iface.name] = 'ok';
      macInput[iface.name] = '';
      toasts.ok(`MAC cloned on ${iface.name} → ${mac}`);
    } catch (e) {
      action[iface.name] = e.message;
      toasts.error(e.message);
    }
    setTimeout(() => (action[iface.name] = ''), 4000);
  }

  $: interfaces = snapshot ? snapshot.interfaces : null;
  $: wan = snapshot ? snapshot.wan_identity : null;
</script>

{#if platform}
  <Card title="Platform" subtitle="{platformLabel(platform.kind)} · {platform.name}">
    <div class="plat-grid">
      <div><span class="k">Kind</span><code>{platform.kind}</code></div>
      <div><span class="k">OTA slots</span><code>{platform.ota_slots ? 'A/B' : 'single-root'}</code></div>
      <div><span class="k">Boot mount</span><code>{platform.storage?.boot_mount}</code></div>
      <div><span class="k">Persistent</span><code>{platform.storage?.persistent_mount}</code></div>
      <div><span class="k">Default LAN</span><code>{platform.default_lan_subnet}</code></div>
    </div>
  </Card>
{/if}

{#if healthError}
  <p class="err">Cannot reach the daemon: {healthError}</p>
{/if}

<Card title="WAN Identity" subtitle="How the device presents itself to the ISP">
  {#if wan}
    <div class="wan-head">
      <strong>{wan.interface}</strong>
      <span class="wan-link {wan.link_up ? 'up' : 'down'}">{wan.link_up ? 'LINK UP' : 'LINK DOWN'}</span>
      {#if wan.cloning_active}<span class="tag clone-tag">MAC CLONING ACTIVE</span>{/if}
    </div>
    <div class="wan-grid">
      <div class="wan-item">
        <span class="wan-label">Hardware MAC</span>
        <code>{wan.hardware_mac || '—'}</code>
        <span class="wan-hint">factory address, never overwritten</span>
      </div>
      <div class="wan-item">
        <span class="wan-label">Current MAC</span>
        <code>{wan.current_mac || '—'}</code>
        <span class="wan-hint">{wan.cloning_active ? 'cloned — presents as the previous CPE' : 'matches hardware'}</span>
      </div>
      <div class="wan-item">
        <span class="wan-label">Configured MAC</span>
        <code>{wan.configured_mac || '—'}</code>
        <span class="wan-hint">operator-requested clone target</span>
      </div>
      <div class="wan-item">
        <span class="wan-label">MTU</span>
        <code>{wan.mtu}</code>
      </div>
      <div class="wan-item">
        <span class="wan-label">DHCP</span>
        <code>{wan.dhcp.observed ? 'observed' : 'not observed'}</code>
        <span class="wan-hint">
          {#if wan.dhcp.ip}IP {wan.dhcp.ip}{/if}
          {#if wan.dhcp.gateway} · gateway {wan.dhcp.gateway}{/if}
          {#if !wan.dhcp.ip && !wan.dhcp.gateway}no lease observed yet{/if}
        </span>
      </div>
    </div>
  {:else}
    <EmptyState icon="🔌" title="No WAN detected" hint="No default route and no WAN pinned. Configure [network] matchers or check cables." />
  {/if}
</Card>

<Card title="Network Interfaces" subtitle="{interfaces ? `${interfaces.length} interface(s)` : 'Loading…'}">
  {#if !interfaces}
    <Skeleton lines={6} />
  {:else if interfaces.length === 0}
    <EmptyState icon="—" title="No interfaces reported" />
  {:else}
    <div class="wrap">
      <table>
        <thead>
          <tr>
            <th>Interface</th>
            <th>State</th>
            <th>Device</th>
            <th>MAC</th>
            <th>MTU</th>
            <th>Link / Max</th>
            <th>Addresses</th>
            <th>RX</th>
            <th>TX</th>
            <th>Errors</th>
            <th>Dropped</th>
          </tr>
        </thead>
        <tbody>
          {#each interfaces as iface}
            <tr>
              <td>
                <strong>{iface.name}</strong>
                {#if iface.qdisc}<span class="tag">{iface.qdisc}</span>{/if}
                {#if iface.role && iface.role !== 'unknown'}<span class="tag role">{iface.role}</span>{/if}
              </td>
              <td>
                <span class:up={iface.link_up} class:down={!iface.link_up}>
                  {iface.link_up ? 'UP' : 'DOWN'}
                </span>
                {#if iface.oper_state}<span class="sub">{iface.oper_state}</span>{/if}
              </td>
              <td>
                {#if iface.device_model}
                  <span class="dev">{iface.device_model}</span>
                  <span class="sub">{iface.if_type || iface.kind || ''}</span>
                {:else}
                  <span class="sub">{iface.if_type || iface.kind || '—'}</span>
                {/if}
                {#if iface.driver}
                  <span class="sub" title="kernel driver">drv {iface.driver}</span>
                {/if}
                {#if iface.usb}
                  <span class="tag usb" title="USB-attached adapter">USB</span>
                {/if}
                {#if iface.vendor_id}
                  <span class="sub">vid {iface.vendor_id}{iface.product_id ? ':' + iface.product_id : ''}</span>
                {/if}
              </td>
              <td>
                {iface.mac || '—'}
                {#if iface.hardware_mac && iface.hardware_mac !== iface.mac}
                  <span class="sub" title="factory MAC">hw {iface.hardware_mac}</span>
                {/if}
                {#if iface.previous_mac}
                  <span class="sub" title="MAC before last clone">prev {iface.previous_mac}</span>
                {/if}
                {#if iface.mac}
                  {#if action[iface.name] === 'working'}<span class="sub">working…</span>
                  {:else if action[iface.name] === 'ok'}<span class="ok">ok</span>
                  {:else if action[iface.name]}<span class="err">{action[iface.name]}</span>
                  {:else}
                    <div class="mac-ctl">
                      <input
                        type="text"
                        placeholder="aa:bb:cc:dd:ee:ff"
                        value={macInput[iface.name] || ''}
                        on:input={(e) => (macInput[iface.name] = e.target.value)}
                        aria-label="MAC for {iface.name}"
                      />
                      <Button size="sm" on:click={() => applyCloneMac(iface)}>clone</Button>
                      <Button size="sm" variant="ghost" on:click={() => restoreMac(iface)}>restore</Button>
                    </div>
                  {/if}
                {/if}
              </td>
              <td>{iface.mtu}</td>
              <td>
                {#if iface.speed_mbps}
                  <span class="speed">{iface.speed_mbps} Mb/s</span>
                  {#if iface.duplex}<span class="sub">{iface.duplex}</span>{/if}
                {:else}
                  —
                {/if}
                {#if iface.max_throughput_mbps}
                  <span class="sub" title="measured max throughput">max {iface.max_throughput_mbps} Mb/s</span>
                {/if}
              </td>
              <td class="addr-cell">
                {#each iface.ipv4 as ip}<span class="addr">{ip}</span>{/each}
                {#each iface.ipv6 as ip}<span class="addr ipv6">{ip}</span>{/each}
              </td>
              <td>{fmtBytes(iface.rx_bytes)}<span class="sub">({iface.rx_packets} pkt)</span></td>
              <td>{fmtBytes(iface.tx_bytes)}<span class="sub">({iface.tx_packets} pkt)</span></td>
              <td>{iface.rx_errors + iface.tx_errors}</td>
              <td>{iface.rx_dropped + iface.tx_dropped}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</Card>

<style>
  .plat-grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(180px,1fr)); gap:10px; }
  .plat-grid .k { color: var(--text-faint); font-size:0.72rem; text-transform:uppercase; display:block; }
  .plat-grid code { color: var(--text); font-size:0.82rem; }
  .wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.86rem; min-width: 900px; }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); white-space: nowrap; }
  th { color: var(--text-muted); font-size: 0.75rem; text-transform: uppercase; }
  tr:last-child td { border-bottom: 0; }
  .up { color: var(--ok); font-weight: 700; }
  .down { color: var(--bad); font-weight: 700; }
  .sub { color: var(--text-faint); font-size: 0.78rem; margin-left: 6px; }
  .tag { background: var(--info-bg); color: var(--info); border-radius: 4px; padding: 1px 6px; font-size: 0.72rem; margin-left: 6px; }
  .tag.role { color: var(--ok); }
  .tag.usb { color: #ffd166; }
  .dev { color: var(--text); }
  .speed { color: var(--info); }
  .addr { display: inline-block; margin: 2px 6px 0 0; background: var(--bg); border-radius: 4px; padding: 1px 6px; font-size: 0.78rem; }
  .addr.ipv6 { color: #c77dff; }
  .err { color: var(--bad); font-size: 0.85rem; }
  .ok { color: var(--ok); font-size: 0.8rem; margin-left: 6px; }
  .mac-ctl { display: flex; align-items: center; gap: 6px; margin-top: 4px; }
  .mac-ctl input {
    background: var(--bg); color: var(--text); border: 1px solid var(--border);
    border-radius: 4px; padding: 3px 6px; font-size: 0.75rem; width: 150px;
  }
  h2 { color: var(--accent); font-size: 1.05rem; margin: 0 0 10px; }
  .wan-head { display: flex; align-items: center; gap: 12px; margin-bottom: 12px; font-size: 1.02rem; color: var(--text); }
  .wan-link { font-size: 0.72rem; font-weight: 700; padding: 2px 8px; border-radius: 8px; }
  .wan-link.up { background: var(--ok-bg); color: #5fdba7; }
  .wan-link.down { background: var(--bad-bg); color: var(--bad); }
  .clone-tag { background: var(--warn-bg); color: var(--warn); font-weight: 700; }
  .wan-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; }
  .wan-item { display: flex; flex-direction: column; gap: 3px; }
  .wan-label { color: var(--text-muted); font-size: 0.72rem; text-transform: uppercase; }
  .wan-item code { color: var(--text); font-size: 0.88rem; }
  .wan-hint { color: var(--text-faint); font-size: 0.75rem; }
</style>

// Centralized Svelte stores — eliminates prop drilling and makes the UI
// hardware-agnostic (platform switches without reloading the whole App).
import { writable, derived } from 'svelte/store';

export const health = writable(null);
export const snapshot = writable(null);
export const platform = writable(null); // { kind, name, ota_slots, ... }
export const healthError = writable(null);
export const sseState = writable('connecting');
export const lastEventAt = writable(null);

// Toast store — ephemeral notifications (API errors, success, info)
function createToastStore() {
  const { subscribe, update } = writable([]);
  let id = 0;
  function push(message, kind = 'info', ttl = 4000) {
    const entry = { id: ++id, message, kind, ttl };
    update((a) => [...a, entry]);
    if (ttl > 0) setTimeout(() => dismiss(entry.id), ttl);
    return entry.id;
  }
  function dismiss(entryId) {
    update((a) => a.filter((e) => e.id !== entryId));
  }
  return { subscribe, push, dismiss, info: (m) => push(m, 'info'), ok: (m) => push(m, 'ok'), warn: (m) => push(m, 'warn'), error: (m) => push(m, 'error', 6000) };
}
export const toasts = createToastStore();

// Loading map — per-view / per-action loading flags
function createLoadingStore() {
  const { subscribe, update } = writable({});
  return {
    subscribe,
    set: (key, v) => update((m) => ({ ...m, [key]: v })),
    is: (key, $m) => !!$m[key],
  };
}
export const loading = createLoadingStore();

// Derived: is the whole app still bootstrapping?
export const bootstrapping = derived([health, snapshot], ([$h, $s]) => !$h && !$s);

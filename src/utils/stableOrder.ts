/** Upper bound on remembered keys (apps seen in this session); pruned only beyond it. */
const MAX_REMEMBERED_KEYS = 256;

export interface StableOrderResult<T> {
  /** Items to render. */
  ordered: T[];
  /** Key order to pass back in as `previousOrder` next time. */
  order: string[];
}

/**
 * Keeps list positions stable across live updates.
 *
 * The backend re-sorts app groups by instantaneous throughput on every 1 s snapshot, which
 * makes cards swap places between aiming and clicking (and drops keyboard focus). Here,
 * items keep the relative order recorded in `previousOrder`; unseen items are appended in
 * their incoming order (so the very first render keeps the backend's "most active first"
 * ranking). Keys of items that temporarily disappear are remembered, so an app that comes
 * back returns to its old slot. Items matching `pinFirst` (e.g. a burst-upload alert) are
 * shown first without changing the remembered order, so they fall back into place once the
 * condition clears.
 */
export function stableOrder<T>(
  items: readonly T[],
  previousOrder: readonly string[],
  getKey: (item: T) => string,
  pinFirst?: (item: T) => boolean
): StableOrderResult<T> {
  const rank = new Map<string, number>();
  previousOrder.forEach((key, idx) => {
    if (!rank.has(key)) rank.set(key, idx);
  });

  const known: { item: T; rank: number }[] = [];
  const fresh: T[] = [];
  for (const item of items) {
    const r = rank.get(getKey(item));
    if (r === undefined) {
      fresh.push(item);
    } else {
      known.push({ item, rank: r });
    }
  }
  known.sort((a, b) => a.rank - b.rank);

  const merged = [...known.map((k) => k.item), ...fresh];
  let order = [...previousOrder, ...fresh.map(getKey)];
  if (order.length > MAX_REMEMBERED_KEYS) {
    const present = new Set(merged.map(getKey));
    order = order.filter((key) => present.has(key));
  }

  const ordered = pinFirst
    ? [...merged.filter(pinFirst), ...merged.filter((item) => !pinFirst(item))]
    : merged;
  return { ordered, order };
}

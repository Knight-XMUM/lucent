import { useEffect, useMemo, useRef } from "react";
import { stableOrder } from "../utils/stableOrder";

/**
 * Orders remembered for the whole session, keyed by `memoryKey`. They outlive the component,
 * so leaving a list (e.g. drilling into an app's detail view) and coming back keeps its order.
 */
const sessionOrders = new Map<string, string[]>();

/**
 * React wrapper around {@link stableOrder}. `getKey` / `pinFirst` should be stable
 * (module-level) functions so the memo only recomputes when `items` changes. Pass a
 * `memoryKey` to keep the order across unmounts for the rest of the session.
 */
export function useStableOrder<T>(
  items: readonly T[],
  getKey: (item: T) => string,
  pinFirst?: (item: T) => boolean,
  memoryKey?: string
): T[] {
  const orderRef = useRef<string[]>(
    memoryKey ? (sessionOrders.get(memoryKey) ?? []) : []
  );
  const result = useMemo(
    () => stableOrder(items, orderRef.current, getKey, pinFirst),
    [items, getKey, pinFirst]
  );
  useEffect(() => {
    orderRef.current = result.order;
    if (memoryKey) sessionOrders.set(memoryKey, result.order);
  }, [result, memoryKey]);
  return result.ordered;
}

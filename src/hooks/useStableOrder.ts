import { useEffect, useMemo, useRef } from "react";
import { stableOrder } from "../utils/stableOrder";

/**
 * React wrapper around {@link stableOrder}. `getKey` / `pinFirst` should be stable
 * (module-level) functions so the memo only recomputes when `items` changes.
 */
export function useStableOrder<T>(
  items: readonly T[],
  getKey: (item: T) => string,
  pinFirst?: (item: T) => boolean
): T[] {
  const orderRef = useRef<string[]>([]);
  const result = useMemo(
    () => stableOrder(items, orderRef.current, getKey, pinFirst),
    [items, getKey, pinFirst]
  );
  useEffect(() => {
    orderRef.current = result.order;
  }, [result]);
  return result.ordered;
}

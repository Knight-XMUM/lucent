import test from "node:test";
import assert from "node:assert/strict";
import { stableOrder } from "../.test-dist/utils/stableOrder.js";

const key = (item) => item.id;
const alert = (item) => item.alert === true;
const ids = (items) => items.map((i) => i.id);

test("first render keeps the incoming (backend activity) order", () => {
  const { ordered, order } = stableOrder(
    [{ id: "b" }, { id: "a" }, { id: "c" }],
    [],
    key
  );
  assert.deepEqual(ids(ordered), ["b", "a", "c"]);
  assert.deepEqual(order, ["b", "a", "c"]);
});

test("throughput re-sorting no longer moves existing cards; new ones append", () => {
  const first = stableOrder([{ id: "a" }, { id: "b" }, { id: "c" }], [], key);
  // Backend now ranks c > a > b and a new app d appears in the middle.
  const next = stableOrder(
    [{ id: "c" }, { id: "d" }, { id: "a" }, { id: "b" }],
    first.order,
    key
  );
  assert.deepEqual(ids(next.ordered), ["a", "b", "c", "d"]);
  assert.deepEqual(next.order, ["a", "b", "c", "d"]);
});

test("an app that disappears and returns gets its old slot back", () => {
  const start = stableOrder([{ id: "a" }, { id: "b" }, { id: "c" }], [], key);
  const without = stableOrder([{ id: "c" }, { id: "a" }], start.order, key);
  assert.deepEqual(ids(without.ordered), ["a", "c"]);
  const back = stableOrder(
    [{ id: "b" }, { id: "c" }, { id: "a" }],
    without.order,
    key
  );
  assert.deepEqual(ids(back.ordered), ["a", "b", "c"]);
});

test("burst alerts are pinned first without rewriting the remembered order", () => {
  const start = stableOrder([{ id: "a" }, { id: "b" }, { id: "c" }], [], key, alert);
  const alerting = stableOrder(
    [{ id: "a" }, { id: "b" }, { id: "c", alert: true }],
    start.order,
    key,
    alert
  );
  assert.deepEqual(ids(alerting.ordered), ["c", "a", "b"]);
  assert.deepEqual(alerting.order, ["a", "b", "c"]);

  const cleared = stableOrder(
    [{ id: "c" }, { id: "b" }, { id: "a" }],
    alerting.order,
    key,
    alert
  );
  assert.deepEqual(ids(cleared.ordered), ["a", "b", "c"]);
});

test("remembered keys are pruned to present items once the cap is exceeded", () => {
  const many = Array.from({ length: 300 }, (_, i) => `gone-${i}`);
  const { order, ordered } = stableOrder([{ id: "x" }, { id: "gone-5" }], many, key);
  assert.deepEqual(ids(ordered), ["gone-5", "x"]);
  assert.deepEqual(order, ["gone-5", "x"]);
});

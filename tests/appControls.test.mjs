import test from "node:test";
import assert from "node:assert/strict";
import {
  appActionKeys,
  controlActionKey,
  hasLucentControl,
  isAppActionBusy,
  resolveRestoreActions,
  selectFreezePid,
  selectStoppedPids,
} from "../.test-dist/utils/appControls.js";

function proc(overrides) {
  return {
    pid: 1,
    ppid: 1,
    appGroupId: "app:electron",
    name: "Electron",
    cmdSummary: "",
    activeConnCount: 0,
    routedConnCount: 0,
    directConnCount: 0,
    stopped: false,
    stoppedByLucent: false,
    txBytesPerSec: 0,
    rxBytesPerSec: 0,
    totalTxBytes: 0,
    totalRxBytes: 0,
    cpuUsagePct: 0,
    memoryMb: 0,
    ...overrides,
  };
}

function app(overrides) {
  return {
    id: "app:electron",
    name: "Electron App",
    pids: [100, 200, 300],
    primaryVia: "direct",
    primaryTarget: "api.example.com",
    extraTargetCount: 0,
    activeConnCount: 1,
    routedReqCount: 0,
    txBytesPerSec: 0,
    rxBytesPerSec: 0,
    totalTxBytes: 0,
    totalRxBytes: 0,
    cpuUsagePct: 0,
    memoryMb: 0,
    anyStopped: false,
    isDockerStack: false,
    chainSummary: [],
    hasChainedBlock: false,
    pipelineBlocks: [],
    burstTxBytes10s: 0,
    burstAlert: false,
    autoResumeRemainingSecs: null,
    ...overrides,
  };
}

function hop(overrides) {
  return {
    id: "hop",
    kind: "hostProcess",
    label: "",
    detail: "",
    pid: null,
    containerId: null,
    containerNetwork: null,
    listenPort: null,
    routerTarget: null,
    txBytesPerSec: 0,
    rxBytesPerSec: 0,
    blockedOrPaused: false,
    networkDisconnected: false,
    probeEnvHint: null,
    ...overrides,
  };
}

function block(overrides) {
  return {
    id: "block-1",
    appGroupId: "app:electron",
    summaryChain: [],
    hasDockerHop: false,
    hopCount: 2,
    finalTarget: "api.example.com",
    activeConnCount: 1,
    blocked: false,
    hops: [],
    ...overrides,
  };
}

test("selectFreezePid targets the top uploader, not the lowest PID", () => {
  const processes = [
    proc({ pid: 100, txBytesPerSec: 10 }),
    proc({ pid: 200, txBytesPerSec: 9_000_000, activeConnCount: 3 }),
    proc({ pid: 300, txBytesPerSec: 50 }),
    proc({ pid: 999, appGroupId: "app:other", txBytesPerSec: 99_000_000 }),
  ];
  assert.equal(selectFreezePid(app({}), processes), 200);
});

test("selectFreezePid skips paused processes and breaks ties deterministically", () => {
  const processes = [
    proc({ pid: 100, txBytesPerSec: 500, stopped: true }),
    proc({ pid: 300, txBytesPerSec: 0, activeConnCount: 2 }),
    proc({ pid: 200, txBytesPerSec: 0, activeConnCount: 2 }),
  ];
  // 100 is already paused; 200 and 300 tie on rate + connections -> lower PID.
  assert.equal(selectFreezePid(app({}), processes), 200);

  const allPaused = [proc({ pid: 100, stopped: true })];
  assert.equal(selectFreezePid(app({}), allPaused), null);

  // No process details for the group at all: keep the legacy first-PID fallback.
  assert.equal(selectFreezePid(app({}), []), 100);
  assert.equal(selectFreezePid(app({ pids: [] }), []), null);
});

test("resolveRestoreActions resumes every Lucent-frozen process, never a running or Ctrl+Z one", () => {
  const processes = [
    proc({ pid: 100 }),
    proc({ pid: 200, stopped: true, stoppedByLucent: true }),
    proc({ pid: 300, stopped: true, stoppedByLucent: true }),
    // Suspended by the user in a terminal: stopped at the OS level, not by Lucent.
    proc({ pid: 400, stopped: true, stoppedByLucent: false }),
  ];
  const actions = resolveRestoreActions(app({ anyStopped: true }), processes);
  assert.deepEqual(
    actions.map((a) => [a.kind, a.targetId, a.enable]),
    [
      ["processStop", "200", false],
      ["processStop", "300", false],
    ]
  );
});

test("resolveRestoreActions restores a blocked pipeline whole and resumes frozen PIDs outside it", () => {
  const blocked = app({
    pipelineBlocks: [block({ id: "pipe-a", blocked: true })],
  });
  assert.deepEqual(
    resolveRestoreActions(blocked, [proc({ pid: 200, stopped: true, stoppedByLucent: true })]),
    [
      {
        kind: "processStop",
        targetId: "200",
        appGroupId: "app:electron",
        enable: false,
      },
      {
        kind: "blockWholePipeline",
        targetId: "pipe-a",
        appGroupId: "app:electron",
        enable: false,
      },
    ]
  );

  // An auto-frozen host process that is the pipeline's own start hop is resumed first; the
  // pipeline restore that follows then only has the router block left to undo.
  const autoFrozenRouted = app({
    pipelineBlocks: [
      block({
        id: "pipe-routed",
        blocked: true,
        hops: [
          hop({ kind: "hostProcess", pid: 100, blockedOrPaused: true }),
          hop({ kind: "localRouter", routerTarget: "openai" }),
        ],
      }),
    ],
  });
  assert.deepEqual(
    resolveRestoreActions(autoFrozenRouted, [
      proc({ pid: 100, stopped: true, stoppedByLucent: true }),
    ]).map((a) => [a.kind, a.targetId]),
    [
      ["processStop", "100"],
      ["blockWholePipeline", "pipe-routed"],
    ]
  );

  // Paused containers outside the restored primary pipeline are unpaused separately; the ones
  // inside it are left to the pipeline restore.
  const twoPipelines = app({
    pipelineBlocks: [
      block({
        id: "pipe-main",
        blocked: true,
        hops: [hop({ kind: "dockerContainer", containerId: "c-main", blockedOrPaused: true })],
      }),
      block({
        id: "pipe-side",
        hops: [hop({ kind: "dockerContainer", containerId: "c-side", blockedOrPaused: true })],
      }),
    ],
  });
  assert.deepEqual(
    resolveRestoreActions(twoPipelines, []).map((a) => [a.kind, a.targetId]),
    [
      ["dockerPause", "c-side"],
      ["blockWholePipeline", "pipe-main"],
    ]
  );

  const pausedContainer = app({
    pipelineBlocks: [
      block({
        hops: [
          hop({
            kind: "dockerContainer",
            containerId: "abc123",
            blockedOrPaused: true,
          }),
        ],
      }),
    ],
  });
  const [action] = resolveRestoreActions(pausedContainer, []);
  assert.equal(action.kind, "dockerPause");
  assert.equal(action.targetId, "abc123");
  assert.equal(action.enable, false);
});

test("selectStoppedPids includes Lucent-frozen relay hops from the app's pipelines", () => {
  const withRelay = app({
    pipelineBlocks: [block({ hops: [hop({ kind: "localRelay", pid: 4242 })] })],
  });
  const processes = [
    proc({ pid: 300, stopped: true, stoppedByLucent: true }),
    // Relay process of another group, frozen by Lucent; relay hops never report blockedOrPaused.
    proc({ pid: 4242, appGroupId: "app:relay", stopped: true, stoppedByLucent: true }),
    proc({ pid: 500, stopped: true, stoppedByLucent: false }),
  ];
  assert.deepEqual(selectStoppedPids(withRelay, processes), [300, 4242]);
  assert.deepEqual(resolveRestoreActions(app({}), [proc({ pid: 100 })]), []);
});

test("resolveRestoreActions falls back to resuming the auto-freeze target without a pipeline", () => {
  // Countdown still showing, but the snapshot has no pipeline and no Lucent-frozen process
  // (e.g. the frozen PID already exited): "Resume Now" must still do something.
  const directApp = app({ autoResumeRemainingSecs: 18 });
  const actions = resolveRestoreActions(directApp, [proc({ pid: 100 })]);
  assert.deepEqual(actions, [
    {
      kind: "resumeAutoFrozen",
      targetId: "app:electron",
      appGroupId: "app:electron",
      enable: false,
    },
  ]);
  assert.equal(isAppActionBusy(directApp, controlActionKey(actions[0])), true);

  // A Lucent-frozen process is resumed directly instead (its processStop clears the countdown).
  assert.deepEqual(
    resolveRestoreActions(directApp, [proc({ pid: 100, stopped: true, stoppedByLucent: true })]).map(
      (a) => a.kind
    ),
    ["processStop"]
  );
});

test("hasLucentControl ignores processes that were only stopped outside Lucent", () => {
  // Ctrl+Z'd process whose host hop reads as paused: nothing for "Resume" to undo.
  const userStopped = app({
    anyStopped: true,
    pipelineBlocks: [
      block({ blocked: true, hops: [hop({ kind: "hostProcess", pid: 100, blockedOrPaused: true })] }),
    ],
  });
  const procs = [proc({ pid: 100, stopped: true, stoppedByLucent: false })];
  assert.equal(hasLucentControl(userStopped, procs), false);

  assert.equal(
    hasLucentControl(userStopped, [proc({ pid: 100, stopped: true, stoppedByLucent: true })]),
    true
  );
  const routerBlocked = app({
    pipelineBlocks: [
      block({ hops: [hop({ kind: "localRouter", routerTarget: "openai", blockedOrPaused: true })] }),
    ],
  });
  assert.equal(hasLucentControl(routerBlocked, []), true);
  const netDisconnected = app({
    pipelineBlocks: [
      block({ hops: [hop({ kind: "dockerContainer", containerId: "c1", networkDisconnected: true })] }),
    ],
  });
  assert.equal(hasLucentControl(netDisconnected, []), true);
  assert.equal(hasLucentControl(app({}), []), false);
});

test("isAppActionBusy matches any action key belonging to the card", () => {
  const card = app({
    pipelineBlocks: [
      block({
        id: "pipe-a",
        hops: [hop({ kind: "dockerContainer", containerId: "c1" })],
      }),
    ],
  });
  const keys = appActionKeys(card);
  assert.ok(keys.has("processStop:300"));
  assert.ok(keys.has("blockWholePipeline:pipe-a"));
  assert.ok(keys.has("dockerPause:c1"));
  assert.equal(isAppActionBusy(card, "processStop:200"), true);
  assert.equal(isAppActionBusy(card, "processStop:999"), false);
  assert.equal(isAppActionBusy(card, null), false);
  assert.equal(
    controlActionKey({ kind: "processStop", targetId: "200", enable: true }),
    "processStop:200"
  );
});

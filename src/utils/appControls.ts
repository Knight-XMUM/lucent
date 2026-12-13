import type {
  AppGroupNode,
  ChainHopAction,
  ProcessNode,
} from "../types/monitor";

/** Busy-key format shared with `App.handleControlHop` (`${kind}:${targetId}`). */
export function controlActionKey(action: ChainHopAction): string {
  return `${action.kind}:${action.targetId}`;
}

function compareUploadPriority(a: ProcessNode, b: ProcessNode): number {
  return (
    a.txBytesPerSec - b.txBytesPerSec ||
    a.activeConnCount - b.activeConnCount ||
    a.totalTxBytes - b.totalTxBytes ||
    // Deterministic final tie-break (lower PID wins).
    b.pid - a.pid
  );
}

/**
 * PID an app-level "Freeze" should pause: the running process with the highest upload
 * rate (then most active connections, then most bytes sent) — the same uploader the
 * backend's burst auto-freeze (`select_auto_freeze_pid`) targets. `app.pids[0]` is merely
 * the *lowest* PID of the group (often an idle main/helper process), so pausing it could
 * leave the actual uploader running.
 */
export function selectFreezePid(
  app: AppGroupNode,
  processes: readonly ProcessNode[]
): number | null {
  let best: ProcessNode | null = null;
  let anyGroupProcess = false;
  for (const p of processes) {
    if (p.appGroupId !== app.id) continue;
    anyGroupProcess = true;
    if (p.stopped) continue;
    if (best === null || compareUploadPriority(p, best) > 0) {
      best = p;
    }
  }
  if (best) return best.pid;
  // No process details for this group at all (e.g. stale or partial snapshot): keep the
  // previous behaviour. If every known process is already paused there is nothing to freeze.
  return anyGroupProcess ? null : (app.pids[0] ?? null);
}

/**
 * PIDs that *Lucent* froze for this app (manual pause or burst auto-freeze): the app's own
 * processes plus process hops of its pipelines. Processes stopped outside Lucent (Ctrl+Z in a
 * terminal, a debugger) are excluded so an app-level "Resume" never wakes them up.
 */
export function selectStoppedPids(
  app: AppGroupNode,
  processes: readonly ProcessNode[]
): number[] {
  const frozenByLucent = new Set<number>();
  for (const p of processes) {
    if (p.stoppedByLucent) frozenByLucent.add(p.pid);
  }
  const pids = new Set<number>();
  for (const p of processes) {
    if (p.appGroupId === app.id && p.stoppedByLucent) pids.add(p.pid);
  }
  for (const block of app.pipelineBlocks) {
    for (const hop of block.hops) {
      // Relay hops never report `blockedOrPaused`, so match on the process list instead.
      if (hop.pid !== null && frozenByLucent.has(hop.pid)) pids.add(hop.pid);
    }
  }
  return Array.from(pids).sort((a, b) => a - b);
}

/**
 * Whether Lucent currently holds a control on this app that "Resume" can undo: a process it
 * froze, a paused or disconnected container, or a blocked router/endpoint target. Processes
 * that are only stopped outside Lucent (Ctrl+Z, a debugger) do not count, so a burst alert
 * keeps offering "Freeze" instead of a "Resume" that has nothing to resume.
 */
export function hasLucentControl(
  app: AppGroupNode,
  processes: readonly ProcessNode[]
): boolean {
  if (selectStoppedPids(app, processes).length > 0) return true;
  return app.pipelineBlocks.some((block) =>
    block.hops.some(
      (hop) =>
        hop.networkDisconnected ||
        (hop.blockedOrPaused &&
          hop.kind !== "hostProcess" &&
          hop.kind !== "localRelay")
    )
  );
}

/**
 * Actions that undo whatever Lucent currently blocks/pauses for the app, in this order:
 * 1. every process Lucent froze (first, so the pipeline restore below finds no process left
 *    to resume — sending both would fail the second with `PROC_NOT_STOPPED`),
 * 2. paused / network-disconnected containers outside the primary pipeline,
 * 3. the primary pipeline as a whole when it is blocked: the backend undoes every control
 *    Lucent holds on it (router block, containers, frozen hop processes) plus the app's burst
 *    auto-freeze. It is also the fallback when nothing else is known, which resumes a fresh
 *    auto-freeze the snapshot does not show yet and clears a stale countdown.
 * Processes stopped outside Lucent (Ctrl+Z, debuggers) are never resumed from here.
 */
export function resolveRestoreActions(
  app: AppGroupNode,
  processes: readonly ProcessNode[]
): ChainHopAction[] {
  const actions: ChainHopAction[] = [];
  const primaryBlock = app.pipelineBlocks[0] ?? null;
  const restorePrimary = primaryBlock?.blocked === true;

  for (const pid of selectStoppedPids(app, processes)) {
    actions.push({
      kind: "processStop",
      targetId: String(pid),
      appGroupId: app.id,
      enable: false,
    });
  }

  const primaryContainers = new Set<string>();
  if (restorePrimary && primaryBlock) {
    for (const hop of primaryBlock.hops) {
      if (hop.containerId) primaryContainers.add(hop.containerId);
    }
  }
  const queued = new Set<string>();
  const queue = (action: ChainHopAction) => {
    const key = controlActionKey(action);
    if (queued.has(key)) return;
    queued.add(key);
    actions.push(action);
  };
  for (const hop of app.pipelineBlocks.flatMap((b) => b.hops)) {
    const containerId = hop.containerId;
    if (hop.kind !== "dockerContainer" || !containerId) continue;
    if (primaryContainers.has(containerId)) continue;
    if (hop.blockedOrPaused) {
      queue({
        kind: "dockerPause",
        targetId: containerId,
        appGroupId: app.id,
        enable: false,
      });
    }
    if (hop.networkDisconnected) {
      queue({
        kind: "dockerNetDisconnect",
        targetId: containerId,
        appGroupId: app.id,
        enable: false,
      });
    }
  }

  if (primaryBlock && (restorePrimary || actions.length === 0)) {
    actions.push({
      kind: "blockWholePipeline",
      targetId: primaryBlock.id,
      appGroupId: app.id,
      enable: false,
    });
  } else if (actions.length === 0 && app.autoResumeRemainingSecs != null) {
    // No pipeline and no frozen process in this snapshot (e.g. it was taken just before the
    // freeze landed, or the frozen PID already exited): let the backend resume the group's
    // registered auto-freeze target and clear the countdown, instead of doing nothing.
    actions.push({
      kind: "resumeAutoFrozen",
      targetId: app.id,
      appGroupId: app.id,
      enable: false,
    });
  }
  return actions;
}

/** Every busy key an action on this app card could currently be running under. */
export function appActionKeys(app: AppGroupNode): Set<string> {
  const keys = new Set<string>([`resumeAutoFrozen:${app.id}`]);
  for (const pid of app.pids) keys.add(`processStop:${pid}`);
  for (const block of app.pipelineBlocks) {
    keys.add(`blockWholePipeline:${block.id}`);
    for (const hop of block.hops) {
      if (hop.pid !== null) keys.add(`processStop:${hop.pid}`);
      if (hop.containerId) {
        keys.add(`dockerPause:${hop.containerId}`);
        keys.add(`dockerNetDisconnect:${hop.containerId}`);
      }
    }
  }
  return keys;
}

export function isAppActionBusy(
  app: AppGroupNode,
  busyActionKey: string | null
): boolean {
  return busyActionKey !== null && appActionKeys(app).has(busyActionKey);
}

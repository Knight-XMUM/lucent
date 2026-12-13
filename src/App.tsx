import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import {
  clearTrafficRecords,
  controlChainHop,
  deleteProvider,
  dismissAuditFinding,
  getLatestAuditReport,
  getMonitorSnapshot,
  probeDockerConnections,
  runInitialAudit,
  setBurstFuseConfig,
  setDefaultProvider,
  setProcessStopped,
  subscribeMonitorSnapshots,
  upsertProvider,
  type StreamStatus,
} from "./api/client";
import { AppDetailView } from "./components/AppDetailView";
import { AppOverviewGrid } from "./components/AppOverviewGrid";
import { AuditBanner } from "./components/AuditBanner";
import { AuditDrawer } from "./components/AuditDrawer";
import { ConfirmActionDialog } from "./components/ConfirmActionDialog";
import { ErrorNotificationList } from "./components/ErrorNotificationList";
import { ProvidersView } from "./components/ProvidersView";
import { SelfMetricsBadge } from "./components/SelfMetricsBadge";
import type { AuditReport } from "./types/audit";
import type {
  ChainHopAction,
  MonitorSnapshot,
  UpsertProviderInput,
} from "./types/monitor";
import {
  normalizeError,
  TRANSIENT_CONNECTION_ERROR_CODES,
  type NormalizedError,
} from "./utils/errors";
import { detectInitialLocale, saveLocale, type Locale } from "./utils/i18n";

type ActiveScreen =
  | { kind: "overview" }
  | { kind: "detail"; appGroupId: string }
  | { kind: "providers" };

const THRESHOLD_PRESETS_MB = [5, 10, 25, 50];
const AUTO_RESUME_PRESETS_SECS = [15, 30, 60, 120, 0];
const MAX_VISIBLE_ERRORS = 5;

const EMPTY_SNAPSHOT: MonitorSnapshot = {
  listenAddr: "127.0.0.1:3425",
  updatedAtMs: 0,
  totalTxBytesPerSec: 0,
  totalRxBytesPerSec: 0,
  inFlightCount: 0,
  dockerAvailable: false,
  activeContainerCount: 0,
  blockedTargets: [],
  burstThresholdMb: 10,
  autoFreezeOnBurst: false,
  autoResumeSecs: 30,
  capabilities: {
    processFreezeSupported: true,
    perPidNetRatesSupported: true,
    platform: "unknown",
  },
  appGroups: [],
  interfaceStats: [],
  processes: [],
  endpoints: [],
  connections: [],
  recentTraffic: [],
  providers: [],
};

function formatRate(bps: number): string {
  if (bps <= 0) return "0 B/s";
  if (bps < 1024) return `${Math.round(bps)} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
}

function formatTimestampTenth(ms: number): string {
  if (!ms) return "--:--:--.-";
  const d = new Date(ms);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  const tenth = Math.floor(d.getMilliseconds() / 100);
  return `${hh}:${mm}:${ss}.${tenth}`;
}

export const App: React.FC = () => {
  const [snapshot, setSnapshot] = useState<MonitorSnapshot>(EMPTY_SNAPSHOT);
  const [streamStatus, setStreamStatus] = useState<StreamStatus>("connecting");
  const [paused, setPaused] = useState<boolean>(false);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [errors, setErrors] = useState<NormalizedError[]>([]);
  const [locale, setLocale] = useState<Locale>(() => detectInitialLocale());

  const toggleLocale = () => {
    setLocale((prev) => {
      const next: Locale = prev === "zh" ? "en" : "zh";
      saveLocale(next);
      return next;
    });
  };
  const isEn = locale === "en";

  const [screen, setScreen] = useState<ActiveScreen>({ kind: "overview" });
  const [busyPid, setBusyPid] = useState<number | null>(null);
  const [busyActionKey, setBusyActionKey] = useState<string | null>(null);
  const [updatingFuse, setUpdatingFuse] = useState<boolean>(false);
  const [probingDocker, setProbingDocker] = useState<boolean>(false);
  const [confirmEnableAutoFreeze, setConfirmEnableAutoFreeze] =
    useState<boolean>(false);
  const [auditReport, setAuditReport] = useState<AuditReport | null>(null);
  const [auditScanning, setAuditScanning] = useState<boolean>(false);
  const [auditDrawerOpen, setAuditDrawerOpen] = useState<boolean>(false);
  const [dismissingFindingId, setDismissingFindingId] = useState<string | null>(
    null
  );

  const pausedRef = useRef<boolean>(false);
  const latestBufferedRef = useRef<MonitorSnapshot | null>(null);

  const pushError = useCallback((err: unknown, fallbackMessage?: string) => {
    const normalized = normalizeError(err, fallbackMessage);
    setErrors((prev) => {
      const existingIdx = prev.findIndex(
        (item) =>
          item.code === normalized.code &&
          item.message === normalized.message &&
          item.detail === normalized.detail
      );
      if (existingIdx !== -1) {
        const updated: NormalizedError = {
          ...prev[existingIdx],
          timestampMs: normalized.timestampMs,
        };
        const rest = prev.filter((_, idx) => idx !== existingIdx);
        return [updated, ...rest].slice(0, MAX_VISIBLE_ERRORS);
      }
      return [normalized, ...prev].slice(0, MAX_VISIBLE_ERRORS);
    });
  }, []);

  const dismissError = useCallback((id: string) => {
    setErrors((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const dismissAllErrors = useCallback(() => {
    setErrors([]);
  }, []);

  const applySnapshot = useCallback((next: MonitorSnapshot) => {
    setSnapshot(next);
    // Clear only transient connection/auth errors once live snapshots arrive;
    // keep user-action errors visible until manually dismissed.
    setErrors((prev) =>
      prev.some((item) => TRANSIENT_CONNECTION_ERROR_CODES.has(item.code))
        ? prev.filter(
            (item) => !TRANSIENT_CONNECTION_ERROR_CODES.has(item.code)
          )
        : prev
    );
    if (typeof document !== "undefined" && next.listenAddr) {
      document.title = `Lucent · ${next.listenAddr}`;
    }
  }, []);

  useEffect(() => {
    pausedRef.current = paused;
    if (!paused && latestBufferedRef.current) {
      applySnapshot(latestBufferedRef.current);
      latestBufferedRef.current = null;
    }
  }, [paused, applySnapshot]);

  useEffect(() => {
    const unsubscribe = subscribeMonitorSnapshots(
      (next) => {
        if (pausedRef.current) {
          latestBufferedRef.current = next;
          return;
        }
        applySnapshot(next);
      },
      (status) => {
        setStreamStatus(status);
      },
      (err) => {
        pushError(err, "实时监控流连接异常");
      }
    );
    return unsubscribe;
  }, [applySnapshot, pushError]);

  useEffect(() => {
    let cancelled = false;

    void (async () => {
      try {
        const latest = await getLatestAuditReport();
        if (cancelled) return;
        if (latest) {
          setAuditReport(latest);
          return;
        }
        setAuditScanning(true);
        try {
          const fresh = await runInitialAudit(30);
          if (!cancelled) {
            setAuditReport(fresh);
          }
        } finally {
          if (!cancelled) {
            setAuditScanning(false);
          }
        }
      } catch {
        // Gracefully ignore when audit command/endpoint isn't registered yet in standalone dev
        if (!cancelled) {
          setAuditScanning(false);
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, []);

  const selectedApp = useMemo(() => {
    if (screen.kind !== "detail") return null;
    return snapshot.appGroups.find((g) => g.id === screen.appGroupId) ?? null;
  }, [screen, snapshot.appGroups]);

  const topInterfaces = useMemo(
    () => snapshot.interfaceStats.slice(0, 2),
    [snapshot.interfaceStats]
  );

  const processFreezeSupported =
    snapshot.capabilities?.processFreezeSupported ?? true;

  const handleManualRefresh = async () => {
    setRefreshing(true);
    try {
      const next = await getMonitorSnapshot();
      latestBufferedRef.current = null;
      applySnapshot(next);
    } catch (err) {
      pushError(err, "刷新实时快照失败");
    } finally {
      setRefreshing(false);
    }
  };

  const handleToggleProcessStop = async (pid: number, stopped: boolean) => {
    setBusyPid(pid);
    try {
      const next = await setProcessStopped(pid, stopped);
      applySnapshot(next);
    } catch (err) {
      pushError(err, `进程 PID ${pid} 状态切换失败`);
    } finally {
      setBusyPid(null);
    }
  };

  const handleControlHop = async (action: ChainHopAction) => {
    const key = `${action.kind}:${action.targetId}`;
    setBusyActionKey(key);
    try {
      const next = await controlChainHop(action);
      applySnapshot(next);
    } catch (err) {
      pushError(err, "链路控制操作执行失败");
    } finally {
      setBusyActionKey(null);
    }
  };

  const handleCycleBurstThreshold = async () => {
    const idx = THRESHOLD_PRESETS_MB.indexOf(snapshot.burstThresholdMb);
    const nextThreshold =
      THRESHOLD_PRESETS_MB[(idx + 1) % THRESHOLD_PRESETS_MB.length];
    setUpdatingFuse(true);
    try {
      const next = await setBurstFuseConfig(
        nextThreshold,
        snapshot.autoFreezeOnBurst,
        snapshot.autoResumeSecs
      );
      applySnapshot(next);
    } catch (err) {
      pushError(err, "更新突发上传阈值失败");
    } finally {
      setUpdatingFuse(false);
    }
  };

  const handleCycleAutoResumeSecs = async () => {
    const idx = AUTO_RESUME_PRESETS_SECS.indexOf(snapshot.autoResumeSecs);
    const nextSecs =
      AUTO_RESUME_PRESETS_SECS[(idx + 1) % AUTO_RESUME_PRESETS_SECS.length];
    setUpdatingFuse(true);
    try {
      const next = await setBurstFuseConfig(
        snapshot.burstThresholdMb,
        snapshot.autoFreezeOnBurst,
        nextSecs
      );
      applySnapshot(next);
    } catch (err) {
      pushError(err, "更新自动恢复时长失败");
    } finally {
      setUpdatingFuse(false);
    }
  };

  const executeSetAutoFreeze = async (enable: boolean) => {
    setUpdatingFuse(true);
    try {
      const next = await setBurstFuseConfig(
        snapshot.burstThresholdMb,
        enable,
        snapshot.autoResumeSecs
      );
      applySnapshot(next);
    } catch (err) {
      pushError(err, "切换自动冻结开关失败");
    } finally {
      setUpdatingFuse(false);
    }
  };

  const handleToggleAutoFreeze = () => {
    if (snapshot.autoFreezeOnBurst) {
      // Turning OFF is a safe restore/undo action: immediate 1-click
      void executeSetAutoFreeze(false);
    } else {
      // Turning ON requires explicit confirmation
      setConfirmEnableAutoFreeze(true);
    }
  };

  const handleProbeDocker = async (containerIds?: string[]) => {
    setProbingDocker(true);
    try {
      const next = await probeDockerConnections(containerIds);
      applySnapshot(next);
    } catch (err) {
      pushError(err, "探测容器连接失败");
    } finally {
      setProbingDocker(false);
    }
  };

  const handleUpsertProvider = async (input: UpsertProviderInput) => {
    const next = await upsertProvider(input);
    applySnapshot(next);
  };

  const handleDeleteProvider = async (slug: string) => {
    try {
      const next = await deleteProvider(slug);
      applySnapshot(next);
    } catch (err) {
      pushError(err, "删除 Provider 失败");
    }
  };

  const handleSetDefaultProvider = async (slug: string) => {
    try {
      const next = await setDefaultProvider(slug);
      applySnapshot(next);
    } catch (err) {
      pushError(err, "切换默认 Provider 失败");
    }
  };

  const handleClearTraffic = async () => {
    try {
      const next = await clearTrafficRecords();
      applySnapshot(next);
    } catch (err) {
      pushError(err, "清空流量记录失败");
    }
  };

  const handleRescanAudit = useCallback(async () => {
    setAuditScanning(true);
    try {
      const fresh = await runInitialAudit(30);
      setAuditReport(fresh);
    } catch (err) {
      pushError(
        err,
        isEn ? "Failed to run local security audit" : "执行本机安全审计失败"
      );
    } finally {
      setAuditScanning(false);
    }
  }, [isEn, pushError]);

  const rescanAuditRef = useRef(handleRescanAudit);
  useEffect(() => {
    rescanAuditRef.current = handleRescanAudit;
  }, [handleRescanAudit]);

  useEffect(() => {
    if (
      typeof window === "undefined" ||
      !("__TAURI_INTERNALS__" in window || "__TAURI__" in window)
    ) {
      return;
    }

    let disposed = false;
    let unlisten: UnlistenFn | null = null;

    void (async () => {
      try {
        const stop = await listen("tray://run-audit", () => {
          if (disposed) return;
          setAuditDrawerOpen(true);
          void rescanAuditRef.current();
        });
        if (disposed) {
          stop();
          return;
        }
        unlisten = stop;
      } catch {
        // Graceful no-op outside Tauri desktop runtime
      }
    })();

    return () => {
      disposed = true;
      if (unlisten) {
        unlisten();
        unlisten = null;
      }
    };
  }, []);

  const handleDismissAuditFinding = async (findingId: string) => {
    setDismissingFindingId(findingId);
    try {
      const updated = await dismissAuditFinding(findingId);
      if (updated) {
        setAuditReport(updated);
      }
    } catch (err) {
      pushError(
        err,
        isEn ? "Failed to dismiss audit finding" : "忽略审计发现项失败"
      );
    } finally {
      setDismissingFindingId(null);
    }
  };

  const activeAuditCount = useMemo(
    () => auditReport?.findings.filter((f) => !f.dismissed).length ?? 0,
    [auditReport]
  );

  const isLive = streamStatus === "live" && !paused;

  return (
    <div className="flex min-h-screen flex-col bg-[#F8FAFC] text-[#0F172A]">
      {/* Compact Top Bar */}
      <header className="sticky top-0 z-30 flex min-h-[44px] flex-wrap items-center justify-between gap-2.5 border-b border-[#E2E8F0] bg-white px-4 py-1.5">
        <div className="flex flex-wrap items-center gap-2">
          {/* LIVE / PAUSED Toggle */}
          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            title={paused ? "点击恢复实时流" : "点击暂停界面刷新"}
            className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[10.5px] font-bold tracking-wide transition-colors ${
              paused
                ? "bg-amber-100 text-amber-800 hover:bg-amber-200"
                : isLive
                  ? "bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                  : "bg-slate-100 text-slate-600"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                paused
                  ? "bg-amber-500"
                  : isLive
                    ? "animate-pulse bg-emerald-600"
                    : "bg-slate-400"
              }`}
            />
            {paused
              ? "PAUSED"
              : streamStatus === "live"
                ? "LIVE"
                : streamStatus === "reconnecting"
                  ? "RECONNECTING"
                  : "CONNECTING"}
          </button>

          <button
            type="button"
            onClick={() => setScreen({ kind: "overview" })}
            className="text-[14px] font-bold tracking-tight text-[#0F172A] hover:text-slate-700"
          >
            Lucent
          </button>

          <span className="font-mono-tabular rounded bg-[#F1F5F9] px-2 py-0.5 text-[11px] font-semibold text-[#334155]">
            Router {snapshot.listenAddr}
          </span>

          {snapshot.dockerAvailable && snapshot.activeContainerCount > 0 && (
            <span className="font-mono-tabular rounded bg-sky-50 px-2 py-0.5 text-[11px] font-semibold text-sky-700">
              Docker: {snapshot.activeContainerCount} active
            </span>
          )}

          <span className="font-mono-tabular hidden text-[11px] text-[#64748B] xl:inline">
            {formatTimestampTenth(snapshot.updatedAtMs)}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Hardware NIC Live Rate Pills */}
          {topInterfaces.length > 0 ? (
            <div className="hidden flex-wrap items-center gap-1.5 lg:flex">
              {topInterfaces.map((nic) => {
                const nicActive =
                  nic.txBytesPerSec > 0 || nic.rxBytesPerSec > 0;
                return (
                  <div
                    key={nic.name}
                    className="font-mono-tabular flex items-center gap-1.5 rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2 py-0.5 text-[10.5px]"
                  >
                    <span
                      className={`font-semibold ${
                        nic.isTunProxy ? "text-violet-700" : "text-[#334155]"
                      }`}
                    >
                      {nic.name}
                    </span>
                    <span
                      className={
                        nicActive
                          ? "font-semibold text-emerald-700"
                          : "text-[#94A3B8]"
                      }
                    >
                      ↑{formatRate(nic.txBytesPerSec)}
                    </span>
                    <span
                      className={
                        nicActive
                          ? "font-semibold text-blue-700"
                          : "text-[#94A3B8]"
                      }
                    >
                      ↓{formatRate(nic.rxBytesPerSec)}
                    </span>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="font-mono-tabular hidden items-center gap-2 rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2.5 py-0.5 text-[11px] text-[#64748B] lg:flex">
              <span>↑ {formatRate(snapshot.totalTxBytesPerSec)}</span>
              <span>↓ {formatRate(snapshot.totalRxBytesPerSec)}</span>
            </div>
          )}

          {/* Burst-Fuse Control Pill + Auto-Resume TTL Selector */}
          <div className="inline-flex items-center overflow-hidden rounded-md border border-[#E2E8F0] bg-[#F8FAFC] text-[11px]">
            <button
              type="button"
              disabled={updatingFuse}
              onClick={() => void handleCycleBurstThreshold()}
              title={
                isEn
                  ? "Click to cycle 10s burst upload alert threshold (5 / 10 / 25 / 50 MB)"
                  : "点击切换 10 秒突发上传预警阈值 (5 / 10 / 25 / 50 MB)"
              }
              className="font-mono-tabular px-2 py-0.5 font-medium text-[#334155] hover:bg-white hover:text-[#0F172A] disabled:opacity-50"
            >
              {isEn ? "Burst Alert:" : "上传预警:"} {snapshot.burstThresholdMb}MB/10s
            </button>
            <button
              type="button"
              disabled={
                updatingFuse ||
                (!processFreezeSupported && !snapshot.dockerAvailable)
              }
              onClick={handleToggleAutoFreeze}
              title={
                processFreezeSupported
                  ? isEn
                    ? "Automatically pause the offending process or Docker container once on 10s upload spike"
                    : "开启后：10s 突发上传超过阈值时自动暂停对应进程或容器一次"
                  : snapshot.dockerAvailable
                    ? isEn
                      ? "Local process pause is unsupported on this OS; applies to Docker containers only"
                      : "当前系统暂不支持暂停本地进程，仅对 Docker 容器生效"
                    : isEn
                      ? "Local process pause is unsupported on this OS and Docker is unavailable"
                      : "当前系统暂不支持暂停本地进程，且未检测到运行中的 Docker"
              }
              className={`border-l border-[#E2E8F0] px-2 py-0.5 font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${
                snapshot.autoFreezeOnBurst
                  ? "bg-red-50 text-red-700 hover:bg-red-100"
                  : "text-[#64748B] hover:bg-white hover:text-[#0F172A]"
              }`}
            >
              {isEn ? "Auto-Freeze" : "自动冻结"}{" "}
              {snapshot.autoFreezeOnBurst ? "ON" : "OFF"}
            </button>
            <button
              type="button"
              disabled={updatingFuse}
              onClick={() => void handleCycleAutoResumeSecs()}
              title={
                isEn
                  ? "Click to cycle auto-resume timer after auto-freeze (15 / 30 / 60 / 120 / 0 manual)"
                  : "点击切换自动冻结后的自动恢复倒计时 (15 / 30 / 60 / 120 / 0 手动)"
              }
              className="font-mono-tabular border-l border-[#E2E8F0] px-2 py-0.5 font-medium text-[#475569] hover:bg-white hover:text-[#0F172A] disabled:opacity-50"
            >
              {isEn ? "Auto-Resume:" : "自动恢复:"}{" "}
              {snapshot.autoResumeSecs > 0
                ? `${snapshot.autoResumeSecs}s`
                : isEn
                  ? "Manual"
                  : "手动"}
            </button>
          </div>

          <button
            type="button"
            onClick={toggleLocale}
            title={isEn ? "Switch UI language to Chinese" : "切换界面语言为英文"}
            className="font-mono-tabular rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2 py-1 text-[11px] font-semibold text-[#334155] hover:border-slate-300 hover:bg-white"
          >
            {isEn ? "中文" : "EN"}
          </button>

          {snapshot.inFlightCount > 0 && (
            <span className="font-mono-tabular inline-flex items-center gap-1.5 rounded-full bg-emerald-100 px-2.5 py-0.5 text-[11px] font-bold text-emerald-800">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-600" />
              In-Flight {snapshot.inFlightCount}
            </span>
          )}

          <button
            type="button"
            disabled={refreshing}
            onClick={() => void handleManualRefresh()}
            className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2.5 py-1 text-[11.5px] font-medium text-[#334155] hover:border-slate-300 hover:bg-white disabled:opacity-50"
          >
            {refreshing ? "..." : "Refresh"}
          </button>

          <button
            type="button"
            onClick={() =>
              setScreen((prev) =>
                prev.kind === "providers"
                  ? { kind: "overview" }
                  : { kind: "providers" }
              )
            }
            className={`rounded-md px-2.5 py-1 text-[11.5px] font-semibold transition-colors ${
              screen.kind === "providers"
                ? "bg-[#0F172A] text-white"
                : "border border-[#111827] bg-white text-[#111827] hover:bg-[#111827] hover:text-white"
            }`}
          >
            Providers{" "}
            <span className="font-mono-tabular opacity-80">
              ({snapshot.providers.length})
            </span>
          </button>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto flex w-full max-w-[1600px] flex-1 flex-col gap-3 p-4">
        <ErrorNotificationList
          errors={errors}
          locale={locale}
          onDismiss={dismissError}
          onDismissAll={dismissAllErrors}
        />

        {screen.kind === "providers" ? (
          <ProvidersView
            listenAddr={snapshot.listenAddr}
            providers={snapshot.providers}
            locale={locale}
            onBack={() => setScreen({ kind: "overview" })}
            onUpsertProvider={handleUpsertProvider}
            onDeleteProvider={handleDeleteProvider}
            onSetDefaultProvider={handleSetDefaultProvider}
            onReportError={pushError}
          />
        ) : screen.kind === "detail" && selectedApp ? (
          <AppDetailView
            listenAddr={snapshot.listenAddr}
            app={selectedApp}
            processes={snapshot.processes}
            connections={snapshot.connections}
            endpoints={snapshot.endpoints}
            recentTraffic={snapshot.recentTraffic}
            providers={snapshot.providers}
            inFlightCount={snapshot.inFlightCount}
            busyPid={busyPid}
            busyActionKey={busyActionKey}
            probingDocker={probingDocker}
            processFreezeSupported={processFreezeSupported}
            locale={locale}
            onBack={() => setScreen({ kind: "overview" })}
            onToggleProcessStop={(pid, stopped) =>
              void handleToggleProcessStop(pid, stopped)
            }
            onControlHop={handleControlHop}
            onProbeDocker={handleProbeDocker}
            onClearTraffic={handleClearTraffic}
          />
        ) : (
          <>
            {(auditReport !== null || auditScanning) && (
              <AuditBanner
                report={auditReport}
                scanning={auditScanning}
                locale={locale}
                onOpenDrawer={() => setAuditDrawerOpen(true)}
                onRescan={() => void handleRescanAudit()}
              />
            )}
            <AppOverviewGrid
              listenAddr={snapshot.listenAddr}
              appGroups={snapshot.appGroups}
              processes={snapshot.processes}
              recentTraffic={snapshot.recentTraffic}
              providers={snapshot.providers}
              busyActionKey={busyActionKey}
              processFreezeSupported={processFreezeSupported}
              locale={locale}
              onSelectApp={(appGroupId) =>
                setScreen({ kind: "detail", appGroupId })
              }
              onOpenProviders={() => setScreen({ kind: "providers" })}
              onControlHop={handleControlHop}
            />
          </>
        )}
      </main>

      {/* Compact Bottom Status Bar */}
      <footer className="sticky bottom-0 z-20 flex flex-wrap items-center justify-between gap-2 border-t border-[#E2E8F0] bg-white/95 px-4 py-1.5 text-[11px] text-[#64748B] backdrop-blur-[2px]">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium text-[#475569]">
            {isEn
              ? "Local-only AI network monitor"
              : "纯本地 AI 网络监控与熔断"}
          </span>
          {auditReport && (
            <>
              <span className="text-[#CBD5E1]">·</span>
              <button
                type="button"
                onClick={() => setAuditDrawerOpen(true)}
                className="font-mono-tabular font-semibold text-[#334155] hover:text-[#0F172A] hover:underline"
              >
                {isEn
                  ? `Audit: ${activeAuditCount} active`
                  : `安全审计: ${activeAuditCount} 项待处理`}
              </button>
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <SelfMetricsBadge metrics={snapshot.selfMetrics} locale={locale} />
        </div>
      </footer>

      <AuditDrawer
        open={auditDrawerOpen}
        report={auditReport}
        scanning={auditScanning}
        dismissingId={dismissingFindingId}
        locale={locale}
        onClose={() => setAuditDrawerOpen(false)}
        onRescan={() => void handleRescanAudit()}
        onDismissFinding={handleDismissAuditFinding}
      />

      <ConfirmActionDialog
        open={confirmEnableAutoFreeze}
        title={
          isEn
            ? "Enable Auto-Freeze on Burst Upload?"
            : "确认开启「突发上传自动冻结」？"
        }
        description={
          isEn
            ? "When any AI app exceeds the 10-second outbound threshold, Lucent will automatically pause its highest-TX process or Docker container."
            : "开启后，当任意 AI 应用 10 秒内累计上传流量超过阈值时，Lucent 将自动暂停其对应进程或 Docker 容器。"
        }
        details={[
          {
            label: isEn ? "Trigger Threshold" : "触发阈值",
            value: `${snapshot.burstThresholdMb} MB / 10s`,
            mono: true,
          },
          {
            label: isEn ? "Auto-Resume Timer" : "自动恢复时长",
            value:
              snapshot.autoResumeSecs > 0
                ? isEn
                  ? `Auto-resume after ${snapshot.autoResumeSecs}s`
                  : `${snapshot.autoResumeSecs}s 后自动恢复`
                : isEn
                  ? "0s (manual resume only)"
                  : "0s (仅手动恢复)",
            mono: true,
          },
        ]}
        note={
          isEn
            ? "You can resume any auto-frozen app in 1 click, and all frozen processes/containers are also restored automatically when Lucent exits."
            : "触发自动冻结后，您可以随时一键提前恢复；若 Lucent 退出，所有被自动冻结的进程与容器也会自动恢复。"
        }
        confirmLabel={isEn ? "Confirm Enable Auto-Freeze" : "确认开启自动冻结"}
        locale={locale}
        tone="warning"
        busy={updatingFuse}
        onConfirm={async () => {
          try {
            await executeSetAutoFreeze(true);
          } finally {
            setConfirmEnableAutoFreeze(false);
          }
        }}
        onCancel={() => setConfirmEnableAutoFreeze(false)}
      />
    </div>
  );
};

export default App;

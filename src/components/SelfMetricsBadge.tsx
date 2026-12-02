import React from "react";
import type { SelfMetrics } from "../types/monitor";
import {
  formatPollInterval,
  formatSocketProbeBackend,
  type Locale,
} from "../utils/i18n";

export interface SelfMetricsBadgeProps {
  metrics?: SelfMetrics;
  locale?: Locale;
}

function formatMemoryMb(memoryMb: number): string {
  if (!Number.isFinite(memoryMb) || memoryMb < 0) return "-- MB";
  if (memoryMb >= 1024) {
    return `${(memoryMb / 1024).toFixed(1)} GB`;
  }
  return `${Math.round(memoryMb)} MB`;
}

export const SelfMetricsBadge: React.FC<SelfMetricsBadgeProps> = ({
  metrics,
  locale = "zh",
}) => {
  if (!metrics) return null;

  const isEn = locale === "en";
  const cpuText = `${metrics.cpuUsagePct.toFixed(1)}%`;
  const memText = formatMemoryMb(metrics.memoryMb);
  const pollText = formatPollInterval(metrics.pollIntervalMs);
  const backendText = formatSocketProbeBackend(
    metrics.socketProbeBackend,
    locale
  );

  const isHealthy = metrics.cpuUsagePct < 2 && metrics.memoryMb < 150;
  const isElevated = metrics.cpuUsagePct >= 5 || metrics.memoryMb >= 250;

  const dotClass = isElevated
    ? "bg-red-500"
    : isHealthy
      ? "bg-emerald-500"
      : "bg-amber-500";

  const tooltip = isEn
    ? `Lucent self-overhead · CPU: ${cpuText} · RAM: ${memText} · Poll interval: ${pollText} · Socket probe: ${backendText} · Window: ${metrics.windowVisible ? "Visible" : "Background"}`
    : `Lucent 自身资源开销 · CPU: ${cpuText} · 内存: ${memText} · 采样间隔: ${pollText} · Socket 探针: ${backendText} · 窗口状态: ${metrics.windowVisible ? "前台可见" : "后台低频"}`;

  return (
    <div
      title={tooltip}
      aria-label={tooltip}
      className="font-mono-tabular inline-flex items-center gap-1.5 rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2 py-0.5 text-[10.5px] font-medium text-[#475569]"
    >
      <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotClass}`} />
      <span className="font-semibold text-[#0F172A]">Lucent</span>
      <span>{cpuText}</span>
      <span className="text-[#CBD5E1]">·</span>
      <span>{memText}</span>
      <span className="text-[#CBD5E1]">·</span>
      <span className="text-[#334155]">{backendText}</span>
      <span className="hidden text-[#CBD5E1] sm:inline">·</span>
      <span className="hidden text-[#64748B] sm:inline">{pollText}</span>
      {!metrics.windowVisible && (
        <span className="rounded bg-slate-200/80 px-1 py-px text-[9.5px] font-semibold text-[#475569]">
          {isEn ? "BG" : "后台"}
        </span>
      )}
    </div>
  );
};

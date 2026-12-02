import React from "react";
import type { AuditReport } from "../types/audit";
import type { Locale } from "../utils/i18n";

export interface AuditBannerProps {
  report: AuditReport | null;
  scanning: boolean;
  locale?: Locale;
  onOpenDrawer: () => void;
  onRescan: () => void;
}

export const AuditBanner: React.FC<AuditBannerProps> = ({
  report,
  scanning,
  locale = "zh",
  onOpenDrawer,
  onRescan,
}) => {
  const isEn = locale === "en";

  if (!report && !scanning) {
    return null;
  }

  if (!report && scanning) {
    return (
      <section
        aria-live="polite"
        className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#E2E8F0] bg-white px-4 py-3 shadow-2xs"
      >
        <div className="flex min-w-0 items-center gap-2.5">
          <span className="h-2 w-2 shrink-0 animate-pulse rounded-full bg-sky-500" />
          <div className="min-w-0">
            <p className="text-[12.5px] font-semibold text-[#0F172A]">
              {isEn
                ? "Scanning local AI session logs & MCP configs..."
                : "正在执行本机安全审计：扫描 AI 会话日志与 MCP 配置..."}
            </p>
            <p className="text-[11px] text-[#64748B]">
              {isEn
                ? "Read-only local discovery · Only masked previews are retained"
                : "纯本地只读扫描 · 严禁保存任何原始密钥或提示词原文"}
            </p>
          </div>
        </div>
      </section>
    );
  }

  if (!report) return null;

  const activeFindings = report.findings.filter((f) => !f.dismissed);
  const activeTotal = activeFindings.length;
  const dismissedCount = report.findings.length - activeTotal;
  const activeHigh = activeFindings.filter((f) => f.severity === "high").length;
  const activeMedium = activeFindings.filter(
    (f) => f.severity === "medium"
  ).length;
  const activeLow = activeFindings.filter((f) => f.severity === "low").length;
  const activeSessionLeaks = activeFindings.filter(
    (f) => f.category === "sessionSecretLeak"
  ).length;
  const activeMcpIssues = activeFindings.filter(
    (f) => f.category !== "sessionSecretLeak"
  ).length;

  const tone: "high" | "medium" | "clean" =
    activeHigh > 0 ? "high" : activeTotal > 0 ? "medium" : "clean";

  const containerToneClass =
    tone === "high"
      ? "border-red-300 bg-red-50/35"
      : tone === "medium"
        ? "border-amber-300 bg-amber-50/35"
        : "border-emerald-200 bg-emerald-50/30";

  const dotClass =
    tone === "high"
      ? "bg-red-600"
      : tone === "medium"
        ? "bg-amber-500"
        : "bg-emerald-600";

  const headline =
    activeTotal > 0
      ? isEn
        ? `Local Security Audit: ${activeTotal} active ${activeTotal === 1 ? "finding" : "findings"}`
        : `本机安全审计：发现 ${activeTotal} 项待处理风险`
      : isEn
        ? "Local Security Audit: No active risks detected"
        : "本机安全审计：未发现待处理风险";

  return (
    <section
      aria-label={isEn ? "Local security audit summary" : "本机安全审计摘要"}
      className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 transition-colors ${containerToneClass}`}
    >
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className={`h-2 w-2 shrink-0 rounded-full ${dotClass}`} />
          <h2 className="text-[13px] font-bold tracking-tight text-[#0F172A]">
            {headline}
          </h2>

          {activeHigh > 0 && (
            <span className="font-mono-tabular rounded-full bg-red-100 px-2 py-0.5 text-[10.5px] font-bold text-red-700 ring-1 ring-red-200">
              {activeHigh} {isEn ? "High" : "高危"}
            </span>
          )}
          {activeMedium > 0 && (
            <span className="font-mono-tabular rounded-full bg-amber-100 px-2 py-0.5 text-[10.5px] font-bold text-amber-800 ring-1 ring-amber-200">
              {activeMedium} {isEn ? "Medium" : "中危"}
            </span>
          )}
          {activeLow > 0 && (
            <span className="font-mono-tabular rounded-full bg-slate-100 px-2 py-0.5 text-[10.5px] font-semibold text-[#334155] ring-1 ring-[#E2E8F0]">
              {activeLow} {isEn ? "Low" : "低危"}
            </span>
          )}

          {activeSessionLeaks > 0 && (
            <span className="font-mono-tabular rounded bg-white/90 px-1.5 py-0.5 text-[10.5px] font-medium text-[#334155] ring-1 ring-[#E2E8F0]">
              {isEn
                ? `${activeSessionLeaks} Session ${activeSessionLeaks === 1 ? "Leak" : "Leaks"}`
                : `${activeSessionLeaks} 条会话泄露`}
            </span>
          )}
          {activeMcpIssues > 0 && (
            <span className="font-mono-tabular rounded bg-white/90 px-1.5 py-0.5 text-[10.5px] font-medium text-[#334155] ring-1 ring-[#E2E8F0]">
              {isEn
                ? `${activeMcpIssues} MCP ${activeMcpIssues === 1 ? "Risk" : "Risks"}`
                : `${activeMcpIssues} 项 MCP 风险`}
            </span>
          )}
          {dismissedCount > 0 && (
            <span className="font-mono-tabular text-[10.5px] text-[#64748B]">
              {isEn ? `${dismissedCount} dismissed` : `已忽略 ${dismissedCount} 项`}
            </span>
          )}
        </div>

        <p className="font-mono-tabular mt-1 pl-4 text-[11px] text-[#64748B]">
          {isEn
            ? `Scanned ${report.summary.scannedSessionFiles} session logs & ${report.summary.scannedMcpFiles} MCP configs (last ${report.lookbackDays}d · ${report.durationMs}ms) · Read-only & masked`
            : `已只读扫描 ${report.summary.scannedSessionFiles} 份会话日志与 ${report.summary.scannedMcpFiles} 份 MCP 配置（近 ${report.lookbackDays} 天 · 耗时 ${report.durationMs}ms）· 仅保留脱敏预览`}
        </p>
      </div>

      <div className="flex shrink-0 items-center gap-2">
        <button
          type="button"
          disabled={scanning}
          onClick={onRescan}
          className="rounded-md border border-[#E2E8F0] bg-white px-2.5 py-1 text-[11.5px] font-medium text-[#334155] transition-colors hover:border-slate-300 hover:bg-[#F8FAFC] hover:text-[#0F172A] disabled:opacity-50"
        >
          {scanning
            ? isEn
              ? "Scanning..."
              : "扫描中..."
            : isEn
              ? "Re-scan"
              : "重新扫描"}
        </button>

        <button
          type="button"
          onClick={onOpenDrawer}
          className={`rounded-md px-3 py-1 text-[11.5px] font-semibold transition-colors ${
            tone === "high"
              ? "bg-red-600 text-white hover:bg-red-700"
              : tone === "medium"
                ? "bg-[#0F172A] text-white hover:bg-slate-800"
                : "border border-[#111827] bg-white text-[#111827] hover:bg-[#111827] hover:text-white"
          }`}
        >
          {activeTotal > 0
            ? isEn
              ? "Inspect Findings"
              : "查看风险详情"
            : isEn
              ? "View Report"
              : "查看报告"}
        </button>
      </div>
    </section>
  );
};

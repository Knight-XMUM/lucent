import React, { useId, useMemo, useRef, useState } from "react";
import { useModalFocus } from "../hooks/useModalFocus";
import type { AuditFinding, AuditReport, AuditSeverity } from "../types/audit";
import {
  formatAuditCategory,
  formatAuditContextHint,
  formatAuditSeverity,
  formatAuditSourceKind,
  type Locale,
} from "../utils/i18n";

export interface AuditDrawerProps {
  open: boolean;
  report: AuditReport | null;
  scanning: boolean;
  dismissingId: string | null;
  locale?: Locale;
  onClose: () => void;
  onRescan: () => void;
  onDismissFinding: (findingId: string) => void | Promise<void>;
}

type AuditFilterTab = "all" | "session" | "mcp";

const SEVERITY_ORDER: Record<AuditSeverity, number> = {
  high: 0,
  medium: 1,
  low: 2,
};

function formatScanTime(ms: number): string {
  if (!ms) return "--";
  try {
    return new Date(ms).toLocaleString("en-GB", {
      hour12: false,
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return "--";
  }
}

function formatLocation(finding: AuditFinding): string {
  if (finding.lineNumber > 0) {
    return `${finding.filePath}:${finding.lineNumber}`;
  }
  return finding.filePath;
}

export const AuditDrawer: React.FC<AuditDrawerProps> = ({
  open,
  report,
  scanning,
  dismissingId,
  locale = "zh",
  onClose,
  onRescan,
  onDismissFinding,
}) => {
  const isEn = locale === "en";
  const titleId = useId();
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const panelRef = useRef<HTMLDivElement | null>(null);
  const [activeTab, setActiveTab] = useState<AuditFilterTab>("all");
  const [showDismissed, setShowDismissed] = useState<boolean>(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useModalFocus({
    open,
    containerRef: panelRef,
    initialFocusRef: closeBtnRef,
    onEscape: onClose,
  });

  const findings = report?.findings ?? [];

  const counts = useMemo(() => {
    const active = findings.filter((f) => !f.dismissed);
    const dismissed = findings.length - active.length;
    const pool = showDismissed ? findings : active;
    const session = pool.filter((f) => f.category === "sessionSecretLeak").length;
    const mcp = pool.filter((f) => f.category !== "sessionSecretLeak").length;
    return {
      activeTotal: active.length,
      activeHigh: active.filter((f) => f.severity === "high").length,
      activeMedium: active.filter((f) => f.severity === "medium").length,
      activeLow: active.filter((f) => f.severity === "low").length,
      activeSession: active.filter((f) => f.category === "sessionSecretLeak")
        .length,
      activeMcp: active.filter((f) => f.category !== "sessionSecretLeak").length,
      dismissed,
      tabAll: pool.length,
      tabSession: session,
      tabMcp: mcp,
    };
  }, [findings, showDismissed]);

  const visibleFindings = useMemo(() => {
    return findings
      .filter((f) => (showDismissed ? true : !f.dismissed))
      .filter((f) => {
        if (activeTab === "session") {
          return f.category === "sessionSecretLeak";
        }
        if (activeTab === "mcp") {
          return f.category !== "sessionSecretLeak";
        }
        return true;
      })
      .sort((a, b) => {
        if (a.dismissed !== b.dismissed) {
          return a.dismissed ? 1 : -1;
        }
        const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
        if (sevDiff !== 0) return sevDiff;
        return b.detectedAtMs - a.detectedAtMs;
      });
  }, [findings, showDismissed, activeTab]);

  if (!open) return null;

  const handleCopyLocation = async (finding: AuditFinding) => {
    const location = formatLocation(finding);
    try {
      await navigator.clipboard.writeText(location);
      setCopiedId(finding.id);
      window.setTimeout(() => {
        setCopiedId((current) => (current === finding.id ? null : current));
      }, 1600);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/40 backdrop-blur-[1px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="flex h-full w-full max-w-[760px] flex-col border-l border-[#E2E8F0] bg-[#F8FAFC] shadow-2xl"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-[#E2E8F0] bg-white px-5 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2
                id={titleId}
                className="text-[15px] font-bold tracking-tight text-[#0F172A]"
              >
                {isEn ? "Local Security Audit" : "本机安全审计报告"}
              </h2>
              <span className="rounded-full bg-[#F1F5F9] px-2 py-0.5 text-[10.5px] font-semibold text-[#475569]">
                {isEn ? "Read-only · Masked" : "只读展示 · 已脱敏"}
              </span>
            </div>
            {report && (
              <p className="font-mono-tabular mt-1 text-[11px] text-[#64748B]">
                {isEn
                  ? `Scanned ${formatScanTime(report.scannedAtMs)} · Last ${report.lookbackDays}d · ${report.durationMs}ms · ${report.summary.scannedSessionFiles} sessions · ${report.summary.scannedMcpFiles} MCP files`
                  : `扫描时间 ${formatScanTime(report.scannedAtMs)} · 近 ${report.lookbackDays} 天 · 耗时 ${report.durationMs}ms · ${report.summary.scannedSessionFiles} 份会话 · ${report.summary.scannedMcpFiles} 份 MCP 配置`}
              </p>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              disabled={scanning}
              onClick={onRescan}
              className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2.5 py-1 text-[11.5px] font-medium text-[#334155] transition-colors hover:border-slate-300 hover:bg-white hover:text-[#0F172A] disabled:opacity-50"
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
              ref={closeBtnRef}
              type="button"
              onClick={onClose}
              aria-label={isEn ? "Close audit drawer" : "关闭审计抽屉"}
              className="rounded-md border border-[#E2E8F0] bg-white px-2.5 py-1 text-[11.5px] font-semibold text-[#334155] transition-colors hover:border-slate-300 hover:bg-[#F8FAFC] hover:text-[#0F172A]"
            >
              {isEn ? "Close" : "关闭"}
            </button>
          </div>
        </div>

        {/* Summary Strip */}
        {report && (
          <div className="grid grid-cols-2 gap-2.5 border-b border-[#E2E8F0] bg-white px-5 py-3 sm:grid-cols-4">
            <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2">
              <div className="text-[10.5px] font-medium text-[#64748B]">
                {isEn ? "Active Risks" : "待处理风险"}
              </div>
              <div className="font-mono-tabular mt-0.5 flex items-baseline gap-1.5">
                <span className="text-[16px] font-bold text-[#0F172A]">
                  {counts.activeTotal}
                </span>
                {counts.activeHigh > 0 && (
                  <span className="text-[10.5px] font-semibold text-red-700">
                    {counts.activeHigh}
                    {isEn ? "H" : "高"}
                  </span>
                )}
                {counts.activeMedium > 0 && (
                  <span className="text-[10.5px] font-semibold text-amber-700">
                    {counts.activeMedium}
                    {isEn ? "M" : "中"}
                  </span>
                )}
                {counts.activeLow > 0 && (
                  <span className="text-[10.5px] font-semibold text-[#64748B]">
                    {counts.activeLow}
                    {isEn ? "L" : "低"}
                  </span>
                )}
              </div>
            </div>

            <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2">
              <div className="text-[10.5px] font-medium text-[#64748B]">
                {isEn ? "Session Leaks" : "会话密钥泄露"}
              </div>
              <div className="font-mono-tabular mt-0.5 text-[16px] font-bold text-[#0F172A]">
                {counts.activeSession}
              </div>
            </div>

            <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2">
              <div className="text-[10.5px] font-medium text-[#64748B]">
                {isEn ? "MCP Risks" : "MCP 配置风险"}
              </div>
              <div className="font-mono-tabular mt-0.5 text-[16px] font-bold text-[#0F172A]">
                {counts.activeMcp}
              </div>
            </div>

            <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2">
              <div className="text-[10.5px] font-medium text-[#64748B]">
                {isEn ? "Files Scanned" : "已扫描文件"}
              </div>
              <div className="font-mono-tabular mt-0.5 text-[16px] font-bold text-[#0F172A]">
                {report.summary.scannedSessionFiles +
                  report.summary.scannedMcpFiles}
              </div>
            </div>
          </div>
        )}

        {/* Filter Tabs */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] bg-white px-5 py-2.5">
          <div
            role="tablist"
            aria-label={isEn ? "Filter findings" : "筛选风险类别"}
            className="inline-flex items-center gap-1 rounded-lg bg-[#F1F5F9] p-0.5"
          >
            {(
              [
                {
                  id: "all" as const,
                  label: isEn ? "All" : "全部",
                  count: counts.tabAll,
                },
                {
                  id: "session" as const,
                  label: isEn ? "Session Leaks" : "会话泄露",
                  count: counts.tabSession,
                },
                {
                  id: "mcp" as const,
                  label: isEn ? "MCP Risks" : "MCP 风险",
                  count: counts.tabMcp,
                },
              ] as const
            ).map((tab) => {
              const selected = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  role="tab"
                  type="button"
                  aria-selected={selected}
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[11.5px] font-semibold transition-colors ${
                    selected
                      ? "bg-white text-[#0F172A] shadow-2xs"
                      : "text-[#64748B] hover:text-[#0F172A]"
                  }`}
                >
                  <span>{tab.label}</span>
                  <span className="font-mono-tabular text-[10.5px] opacity-75">
                    {tab.count}
                  </span>
                </button>
              );
            })}
          </div>

          {counts.dismissed > 0 && (
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11.5px] font-medium text-[#475569] select-none">
              <input
                type="checkbox"
                checked={showDismissed}
                onChange={(e) => setShowDismissed(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-[#CBD5E1] accent-[#0F172A]"
              />
              <span>
                {isEn
                  ? `Show dismissed (${counts.dismissed})`
                  : `显示已忽略 (${counts.dismissed})`}
              </span>
            </label>
          )}
        </div>

        {/* Findings List */}
        <div className="flex-1 overflow-y-auto px-5 py-4">
          {!report && scanning ? (
            <div className="rounded-xl border border-[#E2E8F0] bg-white px-5 py-12 text-center">
              <p className="text-[13px] font-semibold text-[#334155]">
                {isEn ? "Scanning local files..." : "正在扫描本地文件..."}
              </p>
            </div>
          ) : visibleFindings.length === 0 ? (
            <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-white px-5 py-12 text-center">
              <p className="text-[13.5px] font-semibold text-[#0F172A]">
                {isEn
                  ? "No active findings in this category"
                  : "当前分类下暂无待处理风险"}
              </p>
              <p className="mt-1 text-[12px] text-[#64748B]">
                {counts.dismissed > 0 && !showDismissed
                  ? isEn
                    ? `${counts.dismissed} dismissed item(s) are hidden. Enable "Show dismissed" above to review them.`
                    : `另有 ${counts.dismissed} 项已忽略记录未显示，可勾选上方“显示已忽略”查看。`
                  : isEn
                    ? "Your scanned local Claude Code / Codex sessions and MCP configs look clean."
                    : "已扫描的 Claude Code / Codex 会话日志与 MCP 配置未发现此类风险。"}
              </p>
            </div>
          ) : (
            <div className="flex flex-col gap-3">
              {visibleFindings.map((finding) => {
                const severityClass =
                  finding.severity === "high"
                    ? "bg-red-100 text-red-700 ring-red-200"
                    : finding.severity === "medium"
                      ? "bg-amber-100 text-amber-800 ring-amber-200"
                      : "bg-slate-100 text-[#475569] ring-[#E2E8F0]";

                const borderClass = finding.dismissed
                  ? "border-[#E2E8F0] bg-white/70 opacity-75"
                  : finding.severity === "high"
                    ? "border-red-200 bg-white"
                    : finding.severity === "medium"
                      ? "border-amber-200 bg-white"
                      : "border-[#E2E8F0] bg-white";

                const location = formatLocation(finding);
                const contextLabel = formatAuditContextHint(
                  finding.contextHint,
                  locale
                );
                const isDismissing = dismissingId === finding.id;

                return (
                  <article
                    key={finding.id}
                    className={`rounded-xl border p-4 shadow-2xs ${borderClass}`}
                  >
                    {/* Badges + Dismiss Action */}
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`font-mono-tabular rounded px-1.5 py-0.5 text-[10px] font-bold ring-1 ${severityClass}`}
                        >
                          {formatAuditSeverity(finding.severity, locale)}
                        </span>
                        <span className="rounded bg-[#F1F5F9] px-1.5 py-0.5 text-[10.5px] font-semibold text-[#334155]">
                          {formatAuditSourceKind(finding.sourceKind, locale)}
                        </span>
                        <span className="rounded border border-[#E2E8F0] bg-[#F8FAFC] px-1.5 py-0.5 text-[10.5px] font-medium text-[#475569]">
                          {formatAuditCategory(finding.category, locale)}
                        </span>
                        <span className="font-mono-tabular text-[10.5px] text-[#64748B]">
                          {finding.ruleId}
                        </span>
                      </div>

                      {finding.dismissed ? (
                        <span className="rounded bg-slate-100 px-2 py-0.5 text-[10.5px] font-semibold text-[#64748B]">
                          {isEn ? "Dismissed" : "已忽略"}
                        </span>
                      ) : (
                        <button
                          type="button"
                          // One dismissal at a time: overlapping responses could otherwise
                          // arrive out of order and show a just-dismissed finding as active.
                          disabled={dismissingId !== null}
                          onClick={() => void onDismissFinding(finding.id)}
                          className="shrink-0 rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2.5 py-0.5 text-[11px] font-medium text-[#475569] transition-colors hover:border-slate-300 hover:bg-white hover:text-[#0F172A] disabled:opacity-50"
                        >
                          {isDismissing
                            ? "..."
                            : isEn
                              ? "Dismiss"
                              : "忽略"}
                        </button>
                      )}
                    </div>

                    {/* Title */}
                    <h3 className="mt-2 text-[13.5px] font-bold tracking-tight text-[#0F172A]">
                      {isEn ? finding.titleEn : finding.titleZh}
                    </h3>

                    {/* File:Line + Context Hint */}
                    <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] px-2.5 py-1.5">
                      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                        <code className="font-mono-tabular break-all text-[11px] font-medium text-[#0F172A]">
                          {location}
                        </code>
                        {contextLabel && (
                          <span className="font-mono-tabular shrink-0 rounded bg-white px-1.5 py-0.5 text-[10px] font-semibold text-[#475569] ring-1 ring-[#E2E8F0]">
                            {contextLabel}
                          </span>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleCopyLocation(finding)}
                        className="shrink-0 rounded border border-[#E2E8F0] bg-white px-2 py-0.5 text-[10.5px] font-medium text-[#475569] hover:border-slate-300 hover:text-[#0F172A]"
                      >
                        {copiedId === finding.id
                          ? isEn
                            ? "Copied"
                            : "已复制"
                          : isEn
                            ? "Copy path"
                            : "复制路径"}
                      </button>
                    </div>

                    {/* Masked Preview */}
                    {finding.maskedPreview && (
                      <div className="mt-2.5">
                        <div className="text-[10.5px] font-semibold uppercase tracking-wide text-[#64748B]">
                          {isEn ? "Masked Preview" : "脱敏预览"}
                        </div>
                        <pre className="font-mono-tabular mt-1 overflow-x-auto rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] px-2.5 py-1.5 text-[11.5px] whitespace-pre-wrap break-all text-[#0F172A]">
                          {finding.maskedPreview}
                        </pre>
                      </div>
                    )}

                    {/* Remediation */}
                    <div className="mt-2.5 rounded-lg border border-slate-200/80 bg-slate-50/70 px-3 py-2">
                      <div className="text-[10.5px] font-semibold text-[#334155]">
                        {isEn ? "Recommended Remediation" : "修复建议"}
                      </div>
                      <p className="mt-0.5 text-[12px] leading-relaxed text-[#475569]">
                        {isEn ? finding.remediationEn : finding.remediationZh}
                      </p>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#E2E8F0] bg-white px-5 py-3 text-[11px] text-[#64748B]">
          <span>
            {isEn
              ? "Zero raw secret persistence · Lucent never modifies your session logs or MCP configs."
              : "零原文落盘 · Lucent 仅执行本地只读检查，绝不修改您的会话日志或 MCP 配置文件。"}
          </span>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-1 text-[11.5px] font-semibold text-[#334155] hover:border-slate-300 hover:bg-white hover:text-[#0F172A]"
          >
            {isEn ? "Done" : "完成"}
          </button>
        </div>
      </div>
    </div>
  );
};

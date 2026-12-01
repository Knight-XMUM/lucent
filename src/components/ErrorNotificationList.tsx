import React, { useState } from "react";
import {
  formatErrorForCopy,
  resolveErrorCopy,
  type NormalizedError,
} from "../utils/errors";
import type { Locale } from "../utils/i18n";

interface ErrorNotificationListProps {
  errors: NormalizedError[];
  locale?: Locale;
  onDismiss: (id: string) => void;
  onDismissAll: () => void;
}

function formatErrorTime(ms: number): string {
  try {
    return new Date(ms).toLocaleTimeString("en-GB", {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return "--:--:--";
  }
}

export const ErrorNotificationList: React.FC<ErrorNotificationListProps> = ({
  errors,
  locale = "zh",
  onDismiss,
  onDismissAll,
}) => {
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);

  if (errors.length === 0) return null;

  const isEn = locale === "en";

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleCopy = async (err: NormalizedError) => {
    const text = formatErrorForCopy(err, locale);
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(err.id);
      window.setTimeout(() => {
        setCopiedId((current) => (current === err.id ? null : current));
      }, 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <div
      role="region"
      aria-label={isEn ? "Error notifications" : "错误提示列表"}
      className="flex flex-col gap-2"
    >
      {errors.length > 1 && (
        <div className="flex items-center justify-between px-1 text-[11.5px] text-red-700">
          <span className="font-semibold">
            {isEn
              ? `${errors.length} unread error notifications`
              : `当前有 ${errors.length} 条未读错误提示`}
          </span>
          <button
            type="button"
            onClick={onDismissAll}
            className="rounded px-2 py-0.5 font-semibold text-red-700 hover:bg-red-100"
          >
            {isEn ? "Dismiss all" : "全部关闭"}
          </button>
        </div>
      )}

      {errors.map((err) => {
        const expanded = Boolean(expandedIds[err.id]);
        const hasDetail = err.detail.trim().length > 0;
        const { message, action } = resolveErrorCopy(err, locale);

        return (
          <div
            key={err.id}
            role="alert"
            className="rounded-lg border border-red-200 bg-red-50/95 px-3.5 py-2.5 text-[12px] text-red-900 shadow-2xs"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono-tabular rounded bg-red-100 px-1.5 py-0.5 text-[10.5px] font-bold text-red-800 ring-1 ring-red-200">
                    {err.code}
                  </span>
                  <span className="font-mono-tabular text-[10.5px] text-red-600/80">
                    {formatErrorTime(err.timestampMs)}
                  </span>
                </div>

                <p className="mt-1 font-semibold text-red-900">{message}</p>

                {action && (
                  <p className="mt-0.5 text-[11.5px] text-red-800/90">
                    {action}
                  </p>
                )}
              </div>

              <div className="flex shrink-0 items-center gap-1.5">
                {hasDetail && (
                  <button
                    type="button"
                    onClick={() => toggleExpand(err.id)}
                    className="rounded border border-red-200 bg-white/80 px-2 py-0.5 text-[11px] font-medium text-red-800 hover:bg-white"
                  >
                    {expanded
                      ? isEn
                        ? "Hide details"
                        : "收起详情"
                      : isEn
                        ? "Technical details"
                        : "查看技术详情"}
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => void handleCopy(err)}
                  className="rounded border border-red-200 bg-white/80 px-2 py-0.5 text-[11px] font-medium text-red-800 hover:bg-white"
                >
                  {copiedId === err.id
                    ? isEn
                      ? "Copied"
                      : "已复制"
                    : isEn
                      ? "Copy details"
                      : "复制详情"}
                </button>

                <button
                  type="button"
                  onClick={() => onDismiss(err.id)}
                  aria-label={isEn ? "Dismiss error" : "关闭此错误提示"}
                  className="rounded px-1.5 py-0.5 text-[11.5px] font-semibold text-red-700 hover:bg-red-100"
                >
                  {isEn ? "Dismiss" : "关闭"}
                </button>
              </div>
            </div>

            {expanded && hasDetail && (
              <pre className="font-mono-tabular mt-2 max-h-36 overflow-auto rounded border border-red-200/80 bg-white/90 px-2.5 py-2 text-[11px] whitespace-pre-wrap break-all text-slate-700">
                {err.detail}
              </pre>
            )}
          </div>
        );
      })}
    </div>
  );
};

import React, { useEffect, useId, useRef } from "react";
import type { Locale } from "../utils/i18n";

export interface ConfirmActionDetail {
  label: string;
  value: string;
  mono?: boolean;
}

export interface ConfirmActionDialogProps {
  open: boolean;
  title: string;
  description: string;
  details?: ConfirmActionDetail[];
  note?: string;
  confirmLabel: string;
  cancelLabel?: string;
  locale?: Locale;
  tone?: "danger" | "warning";
  busy?: boolean;
  onConfirm: () => void | Promise<void>;
  onCancel: () => void;
}

export const ConfirmActionDialog: React.FC<ConfirmActionDialogProps> = ({
  open,
  title,
  description,
  details,
  note,
  confirmLabel,
  cancelLabel,
  locale = "zh",
  tone = "danger",
  busy = false,
  onConfirm,
  onCancel,
}) => {
  const isEn = locale === "en";
  const resolvedCancelLabel = cancelLabel ?? (isEn ? "Cancel" : "取消");
  const titleId = useId();
  const descId = useId();
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!open) return;

    cancelBtnRef.current?.focus();

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) {
        e.preventDefault();
        onCancel();
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [open, busy, onCancel]);

  if (!open) return null;

  const isWarning = tone === "warning";

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4 backdrop-blur-[1px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !busy) {
          onCancel();
        }
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descId}
        className="w-full max-w-[440px] rounded-xl border border-[#E2E8F0] bg-white p-5 shadow-xl"
      >
        <div className="flex items-start gap-3">
          <div
            className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-[13px] font-bold ${
              isWarning
                ? "bg-amber-50 text-amber-700 ring-1 ring-amber-200"
                : "bg-red-50 text-red-700 ring-1 ring-red-200"
            }`}
            aria-hidden="true"
          >
            !
          </div>
          <div className="min-w-0 flex-1">
            <h3
              id={titleId}
              className="text-[14.5px] font-bold tracking-tight text-[#0F172A]"
            >
              {title}
            </h3>
            <p
              id={descId}
              className="mt-1 text-[12.5px] leading-relaxed text-[#475569]"
            >
              {description}
            </p>
          </div>
        </div>

        {details && details.length > 0 && (
          <dl className="mt-3.5 flex flex-col gap-1.5 rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2.5 text-[11.5px]">
            {details.map((item, idx) => (
              <div
                key={`${item.label}-${idx}`}
                className="flex items-baseline justify-between gap-3"
              >
                <dt className="shrink-0 font-medium text-[#64748B]">
                  {item.label}
                </dt>
                <dd
                  className={`truncate text-right font-semibold text-[#0F172A] ${
                    item.mono ? "font-mono-tabular" : ""
                  }`}
                  title={item.value}
                >
                  {item.value}
                </dd>
              </div>
            ))}
          </dl>
        )}

        {note && (
          <p className="mt-3 rounded-lg border border-slate-200/80 bg-slate-50 px-3 py-2 text-[11.5px] leading-relaxed text-[#475569]">
            {note}
          </p>
        )}

        <div className="mt-4 flex items-center justify-end gap-2">
          <button
            ref={cancelBtnRef}
            type="button"
            disabled={busy}
            onClick={onCancel}
            className="rounded-lg border border-[#E2E8F0] bg-white px-3.5 py-1.5 text-[12px] font-semibold text-[#334155] transition-colors hover:border-slate-300 hover:bg-[#F8FAFC] hover:text-[#0F172A] disabled:opacity-50"
          >
            {resolvedCancelLabel}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void onConfirm()}
            className={`rounded-lg px-3.5 py-1.5 text-[12px] font-semibold text-white transition-colors disabled:opacity-50 ${
              isWarning
                ? "bg-amber-600 hover:bg-amber-700"
                : "bg-red-600 hover:bg-red-700"
            }`}
          >
            {busy ? (isEn ? "Working..." : "执行中...") : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
};

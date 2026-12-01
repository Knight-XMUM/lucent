import React, { useState } from "react";
import type {
  ProtocolKind,
  RoutingProvider,
  UpsertProviderInput,
} from "../types/monitor";
import {
  normalizeError,
  resolveErrorCopy,
  type NormalizedError,
} from "../utils/errors";
import type { Locale } from "../utils/i18n";
import { ConfirmActionDialog } from "./ConfirmActionDialog";

interface ProvidersViewProps {
  listenAddr: string;
  providers: RoutingProvider[];
  locale?: Locale;
  onBack: () => void;
  onUpsertProvider: (input: UpsertProviderInput) => Promise<void>;
  onDeleteProvider: (slug: string) => Promise<void>;
  onSetDefaultProvider: (slug: string) => Promise<void>;
  onReportError?: (err: unknown, fallback: string) => void;
}

const PROTOCOL_BADGE: Record<
  ProtocolKind,
  { label: string; className: string }
> = {
  openai: { label: "OpenAI", className: "bg-emerald-50 text-emerald-700" },
  anthropic: { label: "Anthropic", className: "bg-amber-50 text-amber-700" },
  ollama: { label: "Ollama", className: "bg-blue-50 text-blue-700" },
  custom: { label: "Custom", className: "bg-slate-100 text-slate-700" },
};

export const ProvidersView: React.FC<ProvidersViewProps> = ({
  listenAddr,
  providers,
  locale = "zh",
  onBack,
  onUpsertProvider,
  onDeleteProvider,
  onSetDefaultProvider,
  onReportError,
}) => {
  const isEn = locale === "en";
  const [showAddForm, setShowAddForm] = useState(false);
  const [copiedSlug, setCopiedSlug] = useState<string | null>(null);
  const [busySlug, setBusySlug] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<NormalizedError | null>(null);
  const [pendingDelete, setPendingDelete] = useState<RoutingProvider | null>(
    null
  );

  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [protocol, setProtocol] = useState<ProtocolKind>("openai");
  const [upstreamUrl, setUpstreamUrl] = useState("");
  const [isDefault, setIsDefault] = useState(false);
  const [blockOnSecret, setBlockOnSecret] = useState(false);

  const handleCopy = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedSlug(key);
      window.setTimeout(() => setCopiedSlug(null), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  const handleAddSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanSlug = slug
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-_]/g, "");
    const cleanName = name.trim();
    const cleanUrl = upstreamUrl.trim();

    if (!cleanSlug || !cleanName || !cleanUrl) {
      setFormError(
        normalizeError(
          {
            code: "PROVIDER_INVALID_INPUT",
            message: "请填写完整的路径标识（Slug）、名称与 Upstream URL。",
            action: "补全表单必填项后再点击保存。",
            detail: "",
          },
          "请填写完整的 Slug、名称与 Upstream URL"
        )
      );
      return;
    }

    setSubmitting(true);
    setFormError(null);
    try {
      await onUpsertProvider({
        slug: cleanSlug,
        name: cleanName,
        protocol,
        upstreamUrl: cleanUrl,
        isDefault,
        blockOnSecret,
      });
      setSlug("");
      setName("");
      setProtocol("openai");
      setUpstreamUrl("");
      setIsDefault(false);
      setBlockOnSecret(false);
      setShowAddForm(false);
    } catch (err) {
      setFormError(normalizeError(err, "保存 Provider 失败"));
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggleBlockOnSecret = async (provider: RoutingProvider) => {
    setBusySlug(provider.slug);
    try {
      await onUpsertProvider({
        slug: provider.slug,
        name: provider.name,
        protocol: provider.protocol,
        upstreamUrl: provider.upstreamUrl,
        isDefault: provider.isDefault,
        blockOnSecret: !provider.blockOnSecret,
      });
    } catch (err) {
      onReportError?.(err, "更新敏感内容拦截开关失败");
    } finally {
      setBusySlug(null);
    }
  };

  const handleSetDefault = async (targetSlug: string) => {
    setBusySlug(targetSlug);
    try {
      await onSetDefaultProvider(targetSlug);
    } finally {
      setBusySlug(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!pendingDelete) return;
    const targetSlug = pendingDelete.slug;
    setBusySlug(targetSlug);
    try {
      await onDeleteProvider(targetSlug);
    } finally {
      setBusySlug(null);
      setPendingDelete(null);
    }
  };

  return (
    <section className="flex flex-1 flex-col rounded-xl border border-[#E2E8F0] bg-white shadow-[0_1px_3px_rgba(15,23,42,0.03)]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] px-4 py-3">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={onBack}
            className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] px-2.5 py-1 text-[12px] font-semibold text-[#334155] hover:border-slate-300 hover:bg-white hover:text-[#0F172A]"
          >
            {isEn ? "← Overview" : "← 返回总览"}
          </button>
          <div>
            <h1 className="text-[14.5px] font-bold text-[#0F172A]">
              Routing Providers{" "}
              <span className="font-mono-tabular text-[#64748B]">
                ({providers.length})
              </span>
            </h1>
            <p className="text-[11.5px] text-[#64748B]">
              Local Router{" "}
              <code className="font-mono-tabular text-[#334155]">
                {listenAddr}
              </code>{" "}
              {isEn
                ? "transparent multi-protocol pass-through · stores route URLs only, never reads or persists API keys"
                : "透明多协议透传 · 仅保存路由地址，绝不读取或存储 API Key"}
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => setShowAddForm((prev) => !prev)}
          className="rounded-md bg-[#111827] px-3 py-1.5 text-[12px] font-semibold text-white hover:bg-[#1E293B]"
        >
          {showAddForm
            ? isEn
              ? "Hide Form"
              : "收起表单"
            : "+ Add Provider"}
        </button>
      </div>

      {showAddForm && (
        <form
          onSubmit={handleAddSubmit}
          className="border-b border-[#E2E8F0] bg-[#F8FAFC] px-4 py-3.5"
        >
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <label className="block text-[11px] font-semibold text-[#475569]">
                Slug (URL 路径标识)
              </label>
              <input
                type="text"
                placeholder="e.g. openrouter"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                className="font-mono-tabular mt-1 w-full rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-[12px] text-[#0F172A] focus:border-[#111827] focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] font-semibold text-[#475569]">
                Name
              </label>
              <input
                type="text"
                placeholder="e.g. OpenRouter"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="mt-1 w-full rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-[12px] text-[#0F172A] focus:border-[#111827] focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] font-semibold text-[#475569]">
                Protocol
              </label>
              <select
                value={protocol}
                onChange={(e) => setProtocol(e.target.value as ProtocolKind)}
                className="mt-1 w-full rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-[12px] text-[#0F172A] focus:border-[#111827] focus:outline-none"
              >
                <option value="openai">OpenAI Compatible</option>
                <option value="anthropic">Anthropic Messages</option>
                <option value="ollama">Ollama Local</option>
                <option value="custom">Custom HTTP</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] font-semibold text-[#475569]">
                Upstream URL
              </label>
              <input
                type="url"
                placeholder="https://openrouter.ai/api"
                value={upstreamUrl}
                onChange={(e) => setUpstreamUrl(e.target.value)}
                className="font-mono-tabular mt-1 w-full rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-[12px] text-[#0F172A] focus:border-[#111827] focus:outline-none"
              />
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-4 text-[12px] text-[#334155]">
              <label className="inline-flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={isDefault}
                  onChange={(e) => setIsDefault(e.target.checked)}
                  className="rounded border-slate-300"
                />
                {isEn ? "Set as Default Provider" : "设为 Default Provider"}
              </label>
              <label className="inline-flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={blockOnSecret}
                  onChange={(e) => setBlockOnSecret(e.target.checked)}
                  className="rounded border-slate-300"
                />
                {isEn
                  ? "Block on Secret (block matching private key patterns)"
                  : "Block on Secret（检测到私钥时阻断）"}
              </label>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="submit"
                disabled={submitting}
                className="rounded-md bg-[#111827] px-3.5 py-1.5 text-[12px] font-semibold text-white hover:bg-[#1E293B] disabled:opacity-50"
              >
                {submitting
                  ? isEn
                    ? "Saving..."
                    : "保存中..."
                  : isEn
                    ? "Save Provider"
                    : "保存 Provider"}
              </button>
            </div>
          </div>

          {formError && (() => {
            const { message, action } = resolveErrorCopy(formError, locale);
            return (
              <div
                role="alert"
                className="mt-2.5 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-[11.5px] text-red-800"
              >
                <div className="flex items-center gap-2">
                  <span className="font-mono-tabular rounded bg-red-100 px-1.5 py-0.5 text-[10px] font-bold text-red-800">
                    {formError.code}
                  </span>
                  <span className="font-semibold">{message}</span>
                </div>
                {action && (
                  <p className="mt-1 text-[11px] text-red-700/90">{action}</p>
                )}
              </div>
            );
          })()}
        </form>
      )}

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-[12px]">
          <thead>
            <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[11px] font-semibold text-[#64748B]">
              <th className="px-4 py-2">Name</th>
              <th className="px-4 py-2">Protocol</th>
              <th className="px-4 py-2">Upstream URL</th>
              <th className="px-4 py-2">Local Route (Click to Copy)</th>
              <th className="px-4 py-2">Default</th>
              <th className="px-4 py-2">Block on Secret</th>
              <th className="px-4 py-2 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#F1F5F9]">
            {providers.map((p) => {
              const proto = PROTOCOL_BADGE[p.protocol];
              const isBusy = busySlug === p.slug;
              return (
                <tr key={p.slug} className="hover:bg-[#F8FAFC]/80">
                  <td className="px-4 py-2.5">
                    <div className="font-semibold text-[#0F172A]">{p.name}</div>
                    {p.autoDetectedSource && (
                      <div className="font-mono-tabular text-[10.5px] text-emerald-700">
                        {p.autoDetectedSource}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-2.5">
                    <span
                      className={`rounded px-2 py-0.5 text-[11px] font-semibold ${proto.className}`}
                    >
                      {proto.label}
                    </span>
                  </td>
                  <td className="font-mono-tabular max-w-[210px] truncate px-4 py-2.5 text-[#475569]">
                    {p.upstreamUrl}
                  </td>
                  <td className="px-4 py-2.5">
                    <button
                      type="button"
                      onClick={() => void handleCopy(p.localBaseUrl, p.slug)}
                      className="font-mono-tabular inline-flex items-center gap-1.5 rounded border border-[#E2E8F0] bg-[#F8FAFC] px-2 py-1 text-[11px] text-[#0F172A] hover:border-slate-300 hover:bg-white"
                    >
                      <span>{p.localBaseUrl}</span>
                      <span className="text-[10px] font-semibold text-[#64748B]">
                        {copiedSlug === p.slug ? "Copied" : "Copy"}
                      </span>
                    </button>
                  </td>
                  <td className="px-4 py-2.5">
                    <button
                      type="button"
                      disabled={p.isDefault || isBusy}
                      onClick={() => void handleSetDefault(p.slug)}
                      className={`rounded px-2 py-0.5 text-[11px] font-semibold transition-colors ${
                        p.isDefault
                          ? "bg-[#0F172A] text-white"
                          : "border border-[#E2E8F0] bg-white text-[#475569] hover:border-slate-400"
                      }`}
                    >
                      {p.isDefault ? "Default" : "Set Default"}
                    </button>
                  </td>
                  <td className="px-4 py-2.5">
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => void handleToggleBlockOnSecret(p)}
                      className={`rounded px-2 py-0.5 text-[11px] font-semibold transition-colors ${
                        p.blockOnSecret
                          ? "bg-red-50 text-red-700 ring-1 ring-red-200"
                          : "bg-slate-100 text-[#64748B] hover:bg-slate-200"
                      }`}
                    >
                      {p.blockOnSecret ? "ON" : "OFF"}
                    </button>
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => setPendingDelete(p)}
                      className="text-[11.5px] font-medium text-[#64748B] hover:text-red-600 disabled:opacity-50"
                    >
                      {isEn ? "Delete" : "删除"}
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <ConfirmActionDialog
        open={pendingDelete !== null}
        title={isEn ? "Delete Provider?" : "确认删除 Provider？"}
        description={
          isEn
            ? "This local route will stop working immediately and clients pointing to this path will no longer be forwarded."
            : "删除后该本地路由将立即失效，指向此路径的客户端请求将无法继续转发。"
        }
        details={
          pendingDelete
            ? [
                {
                  label: isEn ? "Provider Name" : "Provider 名称",
                  value: pendingDelete.name,
                },
                { label: "Slug", value: pendingDelete.slug, mono: true },
                {
                  label: "Upstream URL",
                  value: pendingDelete.upstreamUrl,
                  mono: true,
                },
              ]
            : undefined
        }
        confirmLabel={isEn ? "Confirm Delete" : "确认删除"}
        locale={locale}
        tone="danger"
        busy={pendingDelete !== null && busySlug === pendingDelete.slug}
        onConfirm={handleConfirmDelete}
        onCancel={() => setPendingDelete(null)}
      />
    </section>
  );
};

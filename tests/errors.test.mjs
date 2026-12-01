import test from "node:test";
import assert from "node:assert/strict";
import {
  CLIENT_ERROR_CATALOG,
  MonitorApiError,
  formatErrorForCopy,
  normalizeError,
  parseAppErrorPayload,
  resolveErrorCopy,
} from "../.test-dist/utils/errors.js";

test("normalizes bilingual structured Tauri AppError objects without dropping details", () => {
  const rawTauriRejection = {
    code: "DOCKER_DAEMON_UNAVAILABLE",
    message: "无法暂停容器：Docker 服务当前没有运行。",
    action: "请先打开 Docker Desktop 或 OrbStack，待服务就绪后再试。",
    messageEn: "Cannot pause container: the Docker daemon is not running.",
    actionEn: "Open Docker Desktop or OrbStack and retry once ready.",
    detail: "Cannot connect to the Docker daemon at unix:///var/run/docker.sock",
  };

  const normalized = normalizeError(rawTauriRejection, "链路控制操作执行失败");
  assert.equal(normalized.code, "DOCKER_DAEMON_UNAVAILABLE");
  assert.equal(resolveErrorCopy(normalized, "zh").message, rawTauriRejection.message);
  assert.equal(resolveErrorCopy(normalized, "en").message, rawTauriRejection.messageEn);
  assert.equal(resolveErrorCopy(normalized, "en").action, rawTauriRejection.actionEn);
  assert.equal(normalized.detail, rawTauriRejection.detail);
});

test("CLIENT_ERROR_CATALOG contains only pure client/transport codes (no backend duplication)", () => {
  const keys = Object.keys(CLIENT_ERROR_CATALOG).sort();
  assert.deepEqual(keys, [
    "ADMIN_HTTP_DISABLED",
    "ADMIN_ORIGIN_FORBIDDEN",
    "ADMIN_UNAUTHORIZED",
    "ROUTER_UNREACHABLE",
    "UNKNOWN_ERROR",
  ]);
});

test("normalizes raw string rejections from Tauri invoke instead of falling back to generic text", () => {
  const normalized = normalizeError(
    "Process 12345 is not in active monitored list",
    "链路控制操作执行失败"
  );
  assert.equal(normalized.code, "BACKEND_ERROR");
  assert.equal(
    normalized.message,
    "Process 12345 is not in active monitored list"
  );
  assert.equal(
    normalized.detail,
    "Process 12345 is not in active monitored list"
  );
});

test("normalizes JSON-encoded AppError strings", () => {
  const jsonString = JSON.stringify({
    code: "PROVIDER_SELF_LOOP",
    message: "配置有误：上游地址指向了 Lucent 自己的本地路由端口。",
    action: "请修改为真实服务商域名。",
    messageEn: "Misconfiguration: upstream URL points back to Lucent.",
    actionEn: "Set Upstream URL to the real provider endpoint.",
    detail: "upstream=http://127.0.0.1:3425",
  });

  const normalized = normalizeError(jsonString, "保存 Provider 失败");
  assert.equal(normalized.code, "PROVIDER_SELF_LOOP");
  assert.equal(
    resolveErrorCopy(normalized, "en").message,
    "Misconfiguration: upstream URL points back to Lucent."
  );
  assert.equal(normalized.detail, "upstream=http://127.0.0.1:3425");
});

test("normalizes MonitorApiError with structured payload and with HTTP status fallback", () => {
  const withPayload = new MonitorApiError("Unauthorized", 401, {
    code: "ADMIN_UNAUTHORIZED",
    message: "管理接口鉴权失败：缺少有效的访问令牌。",
    action: "请从终端复制令牌。",
    detail: "Missing Authorization header",
  });
  const norm1 = normalizeError(withPayload);
  assert.equal(norm1.code, "ADMIN_UNAUTHORIZED");
  assert.equal(norm1.message, "管理接口鉴权失败：缺少有效的访问令牌。");
  assert.equal(norm1.detail, "Missing Authorization header");

  const withoutPayload = new MonitorApiError("", 404);
  const norm2 = normalizeError(withoutPayload);
  assert.equal(norm2.code, "ADMIN_HTTP_DISABLED");
  assert.match(norm2.message, /HTTP 管理接口/);
  assert.match(norm2.messageEn, /HTTP admin API/);
});

test("normalizes standard Error instances, nested error objects, and unknown values", () => {
  const stdErr = new TypeError("Failed to fetch");
  const normStd = normalizeError(stdErr, "刷新失败");
  assert.equal(normStd.code, "TYPEERROR");
  assert.equal(normStd.message, "Failed to fetch");

  const nested = {
    error: {
      code: "PROC_PROTECTED_SYSTEM",
      message: "禁止暂停系统核心进程。",
      action: "请选择其他 AI 应用进程。",
      detail: "pid=1",
    },
  };
  const normNested = normalizeError(nested, "操作失败");
  assert.equal(normNested.code, "PROC_PROTECTED_SYSTEM");

  const emptyNorm = normalizeError("", "刷新实时快照失败");
  assert.equal(emptyNorm.code, "UNKNOWN_ERROR");
  assert.equal(emptyNorm.message, "刷新实时快照失败");

  const objNorm = normalizeError({ foo: "bar" }, "保存失败");
  assert.equal(objNorm.detail, '{"foo":"bar"}');
});

test("parseAppErrorPayload handles invalid JSON safely and formatErrorForCopy respects locale", () => {
  assert.equal(parseAppErrorPayload("not json"), null);
  assert.equal(parseAppErrorPayload("{invalid"), null);

  const normalized = normalizeError({
    code: "UPSTREAM_TIMEOUT",
    message: "连不上 api.openai.com（连接或响应超时）。",
    action: "请检查网络连接后重试。",
    messageEn: "Timed out connecting to api.openai.com.",
    actionEn: "Check your network connection and retry.",
    detail: "tcp connect timeout after 30s",
  });
  const copiedZh = formatErrorForCopy(normalized, "zh");
  assert.match(copiedZh, /\[Lucent Error\] UPSTREAM_TIMEOUT/);
  assert.match(copiedZh, /Message: 连不上 api\.openai\.com/);

  const copiedEn = formatErrorForCopy(normalized, "en");
  assert.match(copiedEn, /Message: Timed out connecting to api\.openai\.com/);
  assert.match(copiedEn, /Detail: tcp connect timeout after 30s/);
});

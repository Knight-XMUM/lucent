import test from "node:test";
import assert from "node:assert/strict";
import {
  MonitorApiError,
  formatErrorForCopy,
  normalizeError,
  parseAppErrorPayload,
} from "./errors.ts";

test("normalizes structured Tauri AppError objects without dropping details", () => {
  const rawTauriRejection = {
    code: "DOCKER_DAEMON_UNAVAILABLE",
    message: "无法暂停容器：Docker 服务当前没有运行。",
    action: "请先打开 Docker Desktop 或 OrbStack，待服务就绪后再试。",
    detail: "Cannot connect to the Docker daemon at unix:///var/run/docker.sock",
  };

  const normalized = normalizeError(rawTauriRejection, "链路控制操作执行失败");
  assert.equal(normalized.code, "DOCKER_DAEMON_UNAVAILABLE");
  assert.equal(normalized.message, "无法暂停容器：Docker 服务当前没有运行。");
  assert.equal(
    normalized.action,
    "请先打开 Docker Desktop 或 OrbStack，待服务就绪后再试。"
  );
  assert.equal(
    normalized.detail,
    "Cannot connect to the Docker daemon at unix:///var/run/docker.sock"
  );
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
    detail: "upstream=http://127.0.0.1:3425",
  });

  const normalized = normalizeError(jsonString, "保存 Provider 失败");
  assert.equal(normalized.code, "PROVIDER_SELF_LOOP");
  assert.equal(
    normalized.message,
    "配置有误：上游地址指向了 Lucent 自己的本地路由端口。"
  );
  assert.equal(normalized.action, "请修改为真实服务商域名。");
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
});

test("normalizes standard Error instances and nested error objects", () => {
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
  assert.equal(normNested.message, "禁止暂停系统核心进程。");
});

test("falls back cleanly on empty string, null, and unknown objects", () => {
  const emptyNorm = normalizeError("", "刷新实时快照失败");
  assert.equal(emptyNorm.code, "UNKNOWN_ERROR");
  assert.equal(emptyNorm.message, "刷新实时快照失败");

  const nullNorm = normalizeError(null, "清空流量记录失败");
  assert.equal(nullNorm.code, "UNKNOWN_ERROR");
  assert.equal(nullNorm.message, "清空流量记录失败");

  const objNorm = normalizeError({ foo: "bar" }, "保存失败");
  assert.equal(objNorm.code, "UNKNOWN_ERROR");
  assert.equal(objNorm.message, "保存失败");
  assert.equal(objNorm.detail, '{"foo":"bar"}');
});

test("parseAppErrorPayload handles invalid JSON safely and formatErrorForCopy includes all fields", () => {
  assert.equal(parseAppErrorPayload("not json"), null);
  assert.equal(parseAppErrorPayload("{invalid"), null);

  const normalized = normalizeError({
    code: "UPSTREAM_TIMEOUT",
    message: "连不上 api.openai.com（连接或响应超时）。",
    action: "请检查网络连接后重试。",
    detail: "tcp connect timeout after 30s",
  });
  const copied = formatErrorForCopy(normalized);
  assert.match(copied, /\[Lucent Error\] UPSTREAM_TIMEOUT/);
  assert.match(copied, /Message: 连不上 api\.openai\.com/);
  assert.match(copied, /Action: 请检查网络连接后重试。/);
  assert.match(copied, /Detail: tcp connect timeout after 30s/);
});

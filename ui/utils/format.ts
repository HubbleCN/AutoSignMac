import { ElMessage } from "element-plus";

export const PAGES = ["仪表盘", "设备管理", "签名身份", "应用管理", "任务中心", "系统设置"] as const;

export const PAGE_SUBTITLES = [
  "证书有效期、设备在线状态与自动续签总览",
  "通过 macOS CoreDevice 自动发现并管理物理 iOS 设备",
  "本机钥匙串 Apple Development 身份与描述文件缓存",
  "管理 7 天自动续签计划与 AES-256-GCM 加密 IPA 版本库",
  "实时查看签名、安装、核验与重试记录",
  "续签策略、开机自启与口令加密备份恢复",
] as const;

export const STATES: Record<string, string> = {
  verified: "核验通过",
  queued: "等待执行",
  building: "正在编译工程",
  signing: "正在签名",
  installing: "正在安装",
  verifying: "等待核验",
  waiting_profile: "等待新描述文件",
  offline: "等待设备上线",
  locked: "等待设备解锁",
  auth: "等待 Xcode 登录",
  retry: "等待重试",
  paused: "已暂停",
  failed: "失败",
  cancelled: "已取消",
};

export const ACTIVE_STATES = new Set([
  "queued",
  "building",
  "signing",
  "installing",
  "verifying",
  "waiting_profile",
  "retry",
]);

export const ATTENTION_STATES = new Set(["paused", "failed", "auth", "offline", "locked"]);

export function jobTone(state: string): "green" | "blue" | "orange" | "red" | "gray" {
  if (state === "verified") return "green";
  if (
    state === "building" ||
    state === "signing" ||
    state === "installing" ||
    state === "verifying" ||
    state === "queued"
  ) {
    return "blue";
  }
  if (state === "failed") return "red";
  if (state === "cancelled") return "gray";
  return "orange";
}

export function isJobSpinning(state: string): boolean {
  return state === "building" || state === "signing" || state === "installing" || state === "verifying";
}

export function remaining(expires: number, nowSec: number): number {
  return expires > 0 ? expires - nowSec : 0;
}

export function expiryColor(expires: number, nowSec: number, policyHours: number): string {
  if (!expires) return "gray";
  const r = remaining(expires, nowSec);
  return r <= 0 ? "red" : r < 86400 ? "red" : r <= policyHours * 3600 ? "orange" : "green";
}

export function humanRemaining(expires: number, nowSec: number): string {
  if (!expires) return "待首次安装";
  const r = remaining(expires, nowSec);
  if (r <= 0) return "已过期";
  const days = Math.floor(r / 86400);
  const hours = Math.floor((r / 3600) % 24);
  if (days === 0 && hours === 0) return Math.max(1, Math.floor(r / 60)) + " 分钟";
  return days + " 天 " + hours + " 小时";
}

export function progressPct(expires: number, nowSec: number): number {
  if (!expires) return 0;
  return Math.max(0, Math.min(100, 100 - remaining(expires, nowSec) / 6048));
}

export function formatBytes(size: number): string {
  if (size >= 1048576) return (size / 1048576).toFixed(2) + " MB";
  return Math.max(1, Math.round(size / 1024)) + " KB";
}

export function date(ts?: number | null): string {
  return ts
    ? new Date(ts * 1000).toLocaleString("zh-CN", {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      })
    : "—";
}

export function dateWithYear(ts?: number | null): string {
  return ts
    ? new Date(ts * 1000).toLocaleString("zh-CN", {
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      })
    : "—";
}

export function timeOnly(ts?: number | null): string {
  return ts
    ? new Date(ts * 1000).toLocaleTimeString("zh-CN", {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      })
    : "—";
}

export function certRemainingDays(ts: number, nowSec: number): string {
  if (!ts) return "";
  const diff = ts - nowSec;
  if (diff <= 0) return "已过期";
  return `剩余 ${Math.ceil(diff / 86400)} 天`;
}

export function shortSha1(sha1: string): string {
  if (sha1.length <= 16) return sha1;
  return `${sha1.slice(0, 8)}…${sha1.slice(-8)}`;
}

export function projectBaseName(path: string): string {
  const clean = path.replace(/\/+$/, "");
  const parts = clean.split("/");
  return parts[parts.length - 1] || clean;
}

export function shortenHomePath(path: string): string {
  return path.replace(/^\/Users\/[^/]+/, "~");
}

export function projectParentDir(path: string): string {
  const clean = path.replace(/\/+$/, "");
  const idx = clean.lastIndexOf("/");
  if (idx <= 0) return shortenHomePath(clean);
  return shortenHomePath(clean.slice(0, idx));
}

export function errMsg(e: unknown): string {
  if (typeof e === "string") return e;
  if (e instanceof Error) return e.message;
  return String(e || "操作失败");
}

export async function copyText(text: string, label: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    ElMessage.success(`已复制${label}`);
  } catch {
    ElMessage.error(`复制${label}失败`);
  }
}

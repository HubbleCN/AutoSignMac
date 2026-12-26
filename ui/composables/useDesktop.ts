import { ref, computed } from "vue";
import { ElMessage } from "element-plus";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { listen } from "@tauri-apps/api/event";
import {
  type DesktopState,
  getState,
  importIpa,
  triggerScanNow,
} from "../api";
import { ACTIVE_STATES, ATTENTION_STATES, errMsg } from "../utils/format";

const page = ref(0);
const dark = ref(localStorage.theme === "dark");
const error = ref("");
const busy = ref(false);
const syncing = ref(false);
const lastSynced = ref(0);
const now = ref(Date.now() / 1000);
const ipaDragOver = ref(false);

const data = ref<DesktopState>({
  policy: { hours: 72, scan: 30, retry: 30, threshold: 5, autostart: false },
  identities: [],
  profiles: [],
  devices: [],
  hidden_devices: [],
  apps: [],
  library: [],
  jobs: [],
  events: [],
  worker: { running: false, last_tick: 0, last_scan: 0, last_probe: 0, last_error: "" },
});

function applyTheme() {
  document.documentElement.classList.toggle("dark", dark.value);
  localStorage.theme = dark.value ? "dark" : "light";
}
applyTheme();

const activeWorker = computed(() => data.value.worker?.running);
const onlineCount = computed(() => data.value.devices.filter((d) => d.online).length);
const expiringCount = computed(
  () =>
    data.value.apps.filter(
      (a) => a.expires > now.value && a.expires - now.value < data.value.policy.hours * 3600,
    ).length,
);
const expiredCount = computed(
  () => data.value.apps.filter((a) => a.expires > 0 && a.expires <= now.value).length,
);
const activeJobsCount = computed(() =>
  data.value.jobs.filter((j) => ACTIVE_STATES.has(j.state) || j.ended === null).length,
);
const attentionJobsCount = computed(() =>
  data.value.jobs.filter((j) => ATTENTION_STATES.has(j.state)).length,
);
const identityWarnCount = computed(() =>
  data.value.identities.filter(
    (id) => !id.valid || (id.cert_expires > 0 && id.cert_expires <= now.value),
  ).length,
);
const pending = computed(() => data.value.jobs.some((j) => j.ended === null));

const navMeta = computed<Array<{ text: string; cls: string } | null>>(() => [
  null,
  data.value.devices.length
    ? { text: `${onlineCount.value}/${data.value.devices.length}`, cls: onlineCount.value ? "good" : "" }
    : null,
  identityWarnCount.value
    ? { text: `${identityWarnCount.value}`, cls: "warn" }
    : data.value.identities.length
      ? { text: `${data.value.identities.length}`, cls: "" }
      : null,
  data.value.apps.length
    ? { text: `${data.value.apps.length}`, cls: expiringCount.value || expiredCount.value ? "warn" : "" }
    : null,
  attentionJobsCount.value
    ? { text: `${attentionJobsCount.value}`, cls: "warn" }
    : activeJobsCount.value
      ? { text: `${activeJobsCount.value}`, cls: "active" }
      : null,
  null,
]);

async function sync(forceRefresh = false) {
  if (syncing.value) return;
  syncing.value = true;
  try {
    data.value = await getState(forceRefresh);
    now.value = Date.now() / 1000;
    lastSynced.value = now.value;
    error.value = "";
  } catch (e) {
    error.value = errMsg(e);
  } finally {
    syncing.value = false;
  }
}

async function task(fn: () => Promise<void>) {
  if (busy.value) return;
  busy.value = true;
  try {
    await fn();
  } catch (e) {
    const msg = errMsg(e);
    if (msg && msg !== "cancel") {
      ElMessage.error(msg);
    }
  } finally {
    busy.value = false;
  }
}

function scanNow() {
  task(async () => {
    await triggerScanNow();
    ElMessage.success("已唤醒后台调度器立即扫描");
    window.setTimeout(() => {
      sync();
    }, 800);
  });
}

function isAppBuilding(appId: number): boolean {
  return data.value.jobs.some(
    (j) => j.app_id === appId && j.ended === null && j.state === "building",
  );
}

function matchProfileApp(bundleId: string): {
  appName: string;
  iconUrl: string | null;
  isExtension: boolean;
} {
  const lower = bundleId.toLowerCase();
  for (const app of data.value.apps) {
    const base = app.signed_bundle_id.toLowerCase();
    if (lower === base) {
      return { appName: app.name, iconUrl: app.icon_data_url, isExtension: false };
    }
  }
  for (const item of data.value.library) {
    const base = item.bundle.toLowerCase();
    if (lower === base) {
      return { appName: item.name, iconUrl: item.icon_data_url, isExtension: false };
    }
  }
  for (const app of data.value.apps) {
    const base = app.signed_bundle_id.toLowerCase();
    if (base && lower.startsWith(`${base}.`)) {
      return { appName: app.name, iconUrl: app.icon_data_url, isExtension: true };
    }
  }
  for (const item of data.value.library) {
    const base = item.bundle.toLowerCase();
    if (base && lower.startsWith(`${base}.`)) {
      return { appName: item.name, iconUrl: item.icon_data_url, isExtension: true };
    }
  }
  return { appName: "", iconUrl: null, isExtension: false };
}

function handleImportIpaPath(path: string) {
  if (!path.toLowerCase().endsWith(".ipa")) {
    ElMessage.warning("请拖入 .ipa 格式的应用安装包");
    return;
  }
  task(async () => {
    const item = await importIpa(path);
    await sync();
    ElMessage.success(`已导入并加密保存 ${item.name}`);
  });
}

let timer: number | undefined;
let unlistenDrag: (() => void) | undefined;
let unlistenState: (() => void) | undefined;
let lifecycleMounted = false;

async function startDesktopLifecycle() {
  if (lifecycleMounted) return;
  lifecycleMounted = true;
  await sync(true);
  timer = window.setInterval(() => {
    now.value = Date.now() / 1000;
    if (!document.hidden) sync(false);
  }, 15000);

  try {
    unlistenState = await listen("state-changed", () => {
      sync(false);
    });
  } catch {
    // ignore outside Tauri webview
  }

  try {
    unlistenDrag = await getCurrentWebview().onDragDropEvent((event) => {
      if (event.payload.type === "over" || event.payload.type === "enter") {
        ipaDragOver.value = true;
      } else if (event.payload.type === "leave") {
        ipaDragOver.value = false;
      } else if (event.payload.type === "drop") {
        ipaDragOver.value = false;
        const first = event.payload.paths?.[0];
        if (first) {
          page.value = 3;
          handleImportIpaPath(first);
        }
      }
    });
  } catch {
    // ignore outside Tauri webview (e.g. browser preview)
  }
}

function stopDesktopLifecycle() {
  lifecycleMounted = false;
  if (timer) {
    clearInterval(timer);
    timer = undefined;
  }
  if (unlistenDrag) {
    unlistenDrag();
    unlistenDrag = undefined;
  }
  if (unlistenState) {
    unlistenState();
    unlistenState = undefined;
  }
}

export function useDesktop() {
  return {
    page,
    dark,
    error,
    busy,
    syncing,
    lastSynced,
    now,
    ipaDragOver,
    data,
    activeWorker,
    onlineCount,
    expiringCount,
    expiredCount,
    activeJobsCount,
    attentionJobsCount,
    identityWarnCount,
    pending,
    navMeta,
    applyTheme,
    sync,
    task,
    scanNow,
    isAppBuilding,
    matchProfileApp,
    handleImportIpaPath,
    startDesktopLifecycle,
    stopDesktopLifecycle,
  };
}

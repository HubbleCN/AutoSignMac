<script setup lang="ts">
import { onMounted, onUnmounted } from "vue";
import {
  Boxes,
  History,
  LayoutDashboard,
  Moon,
  RefreshCw,
  Settings2,
  Smartphone,
  Sun,
  TriangleAlert,
  UserCheck,
  Zap,
} from "lucide-vue-next";
import appIconUrl from "./assets/app-icon.png";
import { useDesktop } from "./composables/useDesktop";
import { PAGE_SUBTITLES, PAGES, date, timeOnly } from "./utils/format";
import DashboardPage from "./pages/DashboardPage.vue";
import DevicesPage from "./pages/DevicesPage.vue";
import IdentitiesPage from "./pages/IdentitiesPage.vue";
import AppsPage from "./pages/AppsPage.vue";
import JobsPage from "./pages/JobsPage.vue";
import SettingsPage from "./pages/SettingsPage.vue";

const icons = [LayoutDashboard, Smartphone, UserCheck, Boxes, History, Settings2];
const pageComponents = [
  DashboardPage,
  DevicesPage,
  IdentitiesPage,
  AppsPage,
  JobsPage,
  SettingsPage,
];

const {
  page,
  dark,
  error,
  busy,
  syncing,
  lastSynced,
  data,
  activeWorker,
  navMeta,
  applyTheme,
  sync,
  scanNow,
  startDesktopLifecycle,
  stopDesktopLifecycle,
} = useDesktop();

onMounted(() => {
  startDesktopLifecycle();
});

onUnmounted(() => {
  stopDesktopLifecycle();
});
</script>

<template>
  <div class="shell">
    <aside>
      <div class="brand">
        <img :src="appIconUrl" alt="AutoSignMac" class="brand-icon-img" />
        <span class="brand-text">
          <span class="brand-name">AutoSignMac</span>
          <span class="brand-sub">Xcode 原生无线续签</span>
        </span>
      </div>

      <nav>
        <button
          v-for="(title, i) in PAGES"
          :key="title"
          @click="page = i"
          :class="{ selected: i === page }"
          :aria-current="i === page ? 'page' : undefined"
        >
          <component :is="icons[i]" />
          <span class="nav-label">{{ title }}</span>
          <span v-if="navMeta[i]" class="nav-badge" :class="navMeta[i]!.cls">
            {{ navMeta[i]!.text }}
          </span>
        </button>
      </nav>

      <div class="sidebar-footer">
        <div class="worker-card">
          <span class="dot" :class="{ on: activeWorker }"></span>
          <div class="worker-meta" style="flex: 1">
            <b>{{ activeWorker ? "后台调度常驻中" : "调度器未启动" }}</b>
            <small>
              {{ data.worker?.last_scan ? "上次扫描 " + date(data.worker.last_scan) : "Xcode 官方凭证引擎" }}
            </small>
            <button
              class="text-btn"
              style="padding: 2px 0; margin-top: 4px; font-size: 11.5px"
              :disabled="busy"
              @click="scanNow"
            >
              <Zap style="width: 12px; height: 12px" />立即扫描
            </button>
          </div>
        </div>
      </div>
    </aside>

    <main>
      <header>
        <div class="header-titles">
          <h1>{{ PAGES[page] }}</h1>
          <div class="header-sub">{{ PAGE_SUBTITLES[page] }}</div>
        </div>
        <div class="spacer"></div>
        <span v-if="lastSynced" class="sync-pill" title="任务状态变更时实时推送">
          <span class="mini-dot"></span>{{ timeOnly(lastSynced) }}
        </span>
        <button class="icon-btn" title="刷新" @click="sync(true)" :disabled="syncing">
          <RefreshCw :class="{ spin: syncing }" />
        </button>
        <button
          class="icon-btn"
          :title="dark ? '切换浅色主题' : '切换深色主题'"
          @click="dark = !dark; applyTheme();"
        >
          <Sun v-if="dark" /><Moon v-else />
        </button>
      </header>

      <div class="content">
        <div v-if="error" class="alert-box danger" style="margin-top: 0; margin-bottom: 16px">
          <TriangleAlert /><span>{{ error }}</span>
        </div>

        <component :is="pageComponents[page]" />
      </div>
    </main>
  </div>
</template>

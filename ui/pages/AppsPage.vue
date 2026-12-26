<script setup lang="ts">
import { ref, computed } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import {
  Boxes,
  FileArchive,
  Hammer,
  Play,
  RefreshCw,
  Search,
  Trash2,
  UploadCloud,
} from "lucide-vue-next";
import {
  type LibraryItem,
  deleteLibraryIpa,
  importIpa,
  pickIpaFile,
  renewAllApps,
} from "../api";
import { useDesktop } from "../composables/useDesktop";
import { date, dateWithYear, formatBytes } from "../utils/format";
import ManagedAppCard from "../components/ManagedAppCard.vue";
import IpaDeployDialog from "../components/IpaDeployDialog.vue";
import XcodeBindDialog from "../components/XcodeBindDialog.vue";
import XcodeDeployDialog from "../components/XcodeDeployDialog.vue";

const { data, busy, pending, ipaDragOver, sync, task } = useDesktop();

const ipaQuery = ref("");
const ipaDeployRef = ref<InstanceType<typeof IpaDeployDialog>>();
const xcodeBindRef = ref<InstanceType<typeof XcodeBindDialog>>();
const xcodeDeployRef = ref<InstanceType<typeof XcodeDeployDialog>>();

const filteredLibrary = computed(() => {
  const q = ipaQuery.value.trim().toLowerCase();
  if (!q) return data.value.library;
  return data.value.library.filter(
    (item) => item.name.toLowerCase().includes(q) || item.bundle.toLowerCase().includes(q),
  );
});

function handlePickIpa() {
  task(async () => {
    const path = await pickIpaFile();
    if (!path) return;
    await importIpa(path);
    await sync();
    ElMessage.success("已通过预检并加密保存 IPA");
  });
}

function removeIpa(item: LibraryItem) {
  task(async () => {
    await ElMessageBox.confirm(`确认从版本库删除 ${item.name}？`, "删除 IPA", {
      confirmButtonText: "删除",
      cancelButtonText: "取消",
    });
    await deleteLibraryIpa(item.hash);
    await sync();
    ElMessage.success("已删除 IPA");
  });
}

function doRenewAll() {
  task(async () => {
    await ElMessageBox.confirm("将把所有托管应用加入原生签名续签队列。", "确认全部续签", {
      confirmButtonText: "加入队列",
      cancelButtonText: "取消",
    });
    const n = await renewAllApps();
    await sync();
    ElMessage.success(`已为 ${n} 个应用加入续签队列`);
  });
}
</script>

<template>
  <!-- Managed Apps -->
  <section>
    <div class="line heading">
      <div class="heading-left">
        <h2>托管应用</h2>
        <span v-if="data.apps.length" class="count-pill">{{ data.apps.length }}</span>
      </div>
      <div class="heading-actions">
        <button class="secondary" :disabled="busy" @click="xcodeDeployRef?.open()">
          <Hammer />从 Xcode 工程部署
        </button>
        <button class="primary" :disabled="!data.apps.length || busy" @click="doRenewAll">
          <RefreshCw :class="{ spin: pending }" />{{ pending ? "续签处理中" : "全部续签" }}
        </button>
      </div>
    </div>

    <div v-if="data.apps.length" class="stack">
      <ManagedAppCard
        v-for="app in data.apps"
        :key="app.id"
        :app="app"
        show-manage-actions
        @bind-xcode="(a) => xcodeBindRef?.open(a)"
      />
    </div>

    <div class="card empty" v-else>
      <div class="empty-icon"><Boxes /></div>
      <b>尚未部署托管应用</b>
      <p>确认「签名身份」和「设备管理」就绪后，可直接从 Xcode 工程部署，或导入 .ipa 安装包加入 7 天自动续签。</p>
      <div class="line" style="justify-content: center; gap: 10px">
        <button class="secondary" @click="xcodeDeployRef?.open()" :disabled="busy">
          <Hammer />从 Xcode 工程部署
        </button>
        <button class="primary" @click="handlePickIpa" :disabled="busy">
          <UploadCloud />导入 IPA
        </button>
      </div>
    </div>
  </section>

  <!-- Encrypted IPA Library -->
  <section>
    <div class="line heading">
      <div class="heading-left">
        <h2>加密 IPA 版本库</h2>
        <span v-if="data.library.length" class="count-pill">{{ data.library.length }}</span>
      </div>
      <button class="primary" @click="handlePickIpa" :disabled="busy">
        <UploadCloud />导入 IPA
      </button>
    </div>

    <div class="card pad">
      <div
        class="dropzone"
        :class="{ 'drag-over': ipaDragOver }"
        role="button"
        tabindex="0"
        @click="handlePickIpa"
        @keydown.enter.prevent="handlePickIpa"
      >
        <div class="dropzone-icon"><UploadCloud /></div>
        <div class="dropzone-text">
          <b>点击选择或直接拖入 .ipa 安装包</b>
          <small>自动执行单架构 arm64 与未加密预检（最大 256 MiB），使用 AES-256-GCM 加密存储，同一应用仅保留最新版本</small>
        </div>
      </div>

      <div v-if="data.library.length > 3" class="toolbar">
        <div class="search-box">
          <Search />
          <input v-model="ipaQuery" placeholder="按应用名称或 Bundle ID 筛选…" />
        </div>
        <small>显示 {{ filteredLibrary.length }} / {{ data.library.length }} 个</small>
      </div>

      <div v-for="item in filteredLibrary" :key="item.hash" class="ipa-item">
        <img
          v-if="item.icon_data_url"
          :src="item.icon_data_url"
          :alt="item.name"
          class="app-icon-img sm"
        />
        <div v-else class="ipa-icon"><FileArchive /></div>
        <div class="min0" style="flex: 1">
          <div class="line" style="gap: 8px; flex-wrap: wrap">
            <b>{{ item.name }}</b>
            <span class="badge no-dot mono">{{ item.version }} ({{ item.build }})</span>
          </div>
          <div class="meta-row">
            <span class="mono">{{ item.bundle }}</span>
            <span>·</span>
            <span>{{ item.extensions }} 个扩展</span>
            <span>·</span>
            <span class="tabular">{{ formatBytes(item.size) }}</span>
            <span>·</span>
            <span class="tabular" :title="dateWithYear(item.created)">更新于 {{ date(item.created) }}</span>
          </div>
        </div>
        <div class="heading-actions">
          <button class="primary sm" @click="ipaDeployRef?.open(item)" :disabled="busy">
            <Play />签名并安装
          </button>
          <button class="danger sm" @click="removeIpa(item)" :disabled="busy" title="删除">
            <Trash2 />
          </button>
        </div>
      </div>

      <div v-if="!data.library.length" class="empty" style="padding: 20px 12px">
        <p>暂无已导入的 IPA 安装包，点击或拖入上方区域即可开始。</p>
      </div>
      <div v-else-if="!filteredLibrary.length" class="empty" style="padding: 20px 12px">
        <p>未找到匹配「{{ ipaQuery }}」的安装包。</p>
      </div>
    </div>
  </section>

  <IpaDeployDialog ref="ipaDeployRef" />
  <XcodeBindDialog ref="xcodeBindRef" />
  <XcodeDeployDialog ref="xcodeDeployRef" />
</template>

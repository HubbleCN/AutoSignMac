<script setup lang="ts">
import { computed, onBeforeUnmount, ref, useId, watch } from "vue";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import type { UnlistenFn } from "@tauri-apps/api/event";
import { ElMessage } from "element-plus";
import {
  Check,
  FolderGit2,
  FolderOpen,
  Hammer,
  Link2,
  LoaderCircle,
} from "lucide-vue-next";
import {
  type RecentXcodeProject,
  type XcodeProjectInfo,
  inspectXcodeProject,
  listRecentXcodeProjects,
  pickXcodeProject,
} from "../api";
import { errMsg, projectBaseName, projectParentDir } from "../utils/format";

const props = withDefaults(
  defineProps<{
    projectPath: string;
    scheme: string;
    configuration: string;
    active: boolean;
    stepNumber?: number;
    title?: string;
  }>(),
  {
    title: "选择源码工程",
  },
);

const emit = defineEmits<{
  "update:projectPath": [value: string];
  "update:scheme": [value: string];
  "update:configuration": [value: string];
  inspected: [info: XcodeProjectInfo | null];
}>();

const schemeId = useId();
const recentProjects = ref<RecentXcodeProject[]>([]);
const loadingRecent = ref(false);
const inspecting = ref(false);
const inspectingPath = ref("");
const info = ref<XcodeProjectInfo | null>(null);
const showManualInput = ref(false);
const manualPath = ref("");
const dragging = ref(false);

let unlistenDrag: UnlistenFn | null = null;
let dragGen = 0;

function normalizePath(p: string): string {
  return p.trim().replace(/\/+$/, "");
}

function isSelected(path: string): boolean {
  const cur = normalizePath(props.projectPath);
  return cur.length > 0 && cur === normalizePath(path);
}

const selectedInRecent = computed(() =>
  recentProjects.value.some((item) => isSelected(item.path)),
);

const selectedKind = computed(() => {
  const p = normalizePath(props.projectPath).toLowerCase();
  if (p.endsWith(".xcworkspace")) return "xcworkspace";
  return "xcodeproj";
});

const selectedDisplayName = computed(() => {
  if (!props.projectPath.trim()) return "";
  return projectBaseName(props.projectPath);
});

async function loadRecent() {
  loadingRecent.value = true;
  try {
    recentProjects.value = await listRecentXcodeProjects();
  } catch {
    recentProjects.value = [];
  } finally {
    loadingRecent.value = false;
  }
}

async function inspect(path: string, preferredScheme?: string, preferredConfig?: string) {
  const clean = normalizePath(path);
  if (!clean) return;
  inspecting.value = true;
  inspectingPath.value = clean;
  try {
    const res = await inspectXcodeProject(clean);
    info.value = res;
    emit("update:projectPath", res.path);
    const nextScheme =
      preferredScheme && res.schemes.includes(preferredScheme)
        ? preferredScheme
        : res.schemes.includes(props.scheme)
          ? props.scheme
          : res.schemes[0] || "";
    const nextConfig =
      preferredConfig && res.configurations.includes(preferredConfig)
        ? preferredConfig
        : res.configurations.includes(props.configuration)
          ? props.configuration
          : res.configurations[0] || "Release";
    emit("update:scheme", nextScheme);
    emit("update:configuration", nextConfig);
    emit("inspected", res);
  } catch (e) {
    info.value = null;
    emit("inspected", null);
    ElMessage.error(errMsg(e));
  } finally {
    inspecting.value = false;
    inspectingPath.value = "";
  }
}

async function selectProject(path: string) {
  const clean = normalizePath(path);
  if (!clean) return;
  manualPath.value = clean;
  showManualInput.value = false;
  emit("update:projectPath", clean);
  await inspect(clean);
}

async function browse() {
  const path = await pickXcodeProject();
  if (!path) return;
  await selectProject(path);
}

function toggleManual() {
  showManualInput.value = !showManualInput.value;
  if (showManualInput.value) {
    manualPath.value = props.projectPath;
  }
}

async function submitManual() {
  const clean = normalizePath(manualPath.value);
  if (!clean) return;
  await selectProject(clean);
}

function stopDragListener() {
  dragGen++;
  dragging.value = false;
  if (unlistenDrag) {
    unlistenDrag();
    unlistenDrag = null;
  }
}

async function startDragListener() {
  stopDragListener();
  const gen = dragGen;
  try {
    const unlisten = await getCurrentWebview().onDragDropEvent((event) => {
      if (gen !== dragGen) return;
      const payload = event.payload;
      if (payload.type === "enter" || payload.type === "over") {
        dragging.value = true;
      } else if (payload.type === "leave") {
        dragging.value = false;
      } else if (payload.type === "drop") {
        dragging.value = false;
        const match = payload.paths.find((p) => {
          const lower = p.toLowerCase();
          return lower.endsWith(".xcodeproj") || lower.endsWith(".xcworkspace");
        });
        if (match) {
          void selectProject(match);
        } else {
          ElMessage.warning("请拖入 .xcodeproj 或 .xcworkspace 工程目录");
        }
      }
    });
    if (gen === dragGen) {
      unlistenDrag = unlisten;
    } else {
      unlisten();
    }
  } catch {
    // Fallback cleanly if drag-drop listener is unavailable
  }
}

watch(
  () => props.active,
  (isActive) => {
    if (isActive) {
      showManualInput.value = false;
      manualPath.value = props.projectPath;
      info.value = null;
      void loadRecent();
      void startDragListener();
      if (props.projectPath.trim()) {
        void inspect(props.projectPath, props.scheme, props.configuration);
      }
    } else {
      stopDragListener();
    }
  },
  { immediate: true },
);

onBeforeUnmount(() => {
  stopDragListener();
});
</script>

<template>
  <div class="dialog-section" :class="{ 'is-drag-over': dragging }">
    <div class="dialog-section-head">
      <div class="dialog-section-title">
        <span v-if="stepNumber !== undefined" class="step-num">{{ stepNumber }}</span>
        <Hammer v-else />
        <span>{{ title }}</span>
      </div>
      <div class="picker-head-actions">
        <button type="button" class="ghost sm" :disabled="inspecting" @click="toggleManual">
          <Link2 />{{ showManualInput ? "收起路径" : "手动路径" }}
        </button>
        <button type="button" class="secondary sm" :disabled="inspecting" @click="browse">
          <FolderOpen />浏览…
        </button>
      </div>
    </div>

    <div v-if="showManualInput" class="path-row">
      <input
        v-model="manualPath"
        class="mono"
        placeholder="/Users/.../MyApp.xcodeproj"
        @keydown.enter.prevent="submitManual"
      />
      <button
        type="button"
        class="secondary"
        :disabled="inspecting || !manualPath.trim()"
        @click="submitManual"
      >
        识别
      </button>
    </div>

    <template v-if="recentProjects.length > 0">
      <div class="recent-projects-label">
        {{ dragging ? "松开以选用此 Xcode 工程" : "最近在 Xcode 中打开（点击直接选用，或直接拖入工程）" }}
      </div>
      <div class="recent-projects">
        <button
          v-for="item in recentProjects"
          :key="item.path"
          type="button"
          class="recent-project-item"
          :class="{ selected: isSelected(item.path) }"
          :title="item.path"
          :disabled="inspecting && inspectingPath !== normalizePath(item.path)"
          @click="selectProject(item.path)"
        >
          <span class="recent-project-icon">
            <FolderGit2 />
          </span>
          <span class="recent-project-main">
            <span class="recent-project-top">
              <b>{{ item.name }}</b>
              <span class="kind-tag">{{ item.kind }}</span>
            </span>
            <span class="recent-project-path">{{ projectParentDir(item.path) }}</span>
          </span>
          <span class="recent-project-check">
            <LoaderCircle
              v-if="inspecting && inspectingPath === normalizePath(item.path)"
              class="spin"
            />
            <Check v-else-if="isSelected(item.path)" />
          </span>
        </button>
      </div>
    </template>

    <button
      v-else-if="!loadingRecent && !projectPath.trim()"
      type="button"
      class="drop-empty-box"
      :disabled="inspecting"
      @click="browse"
    >
      <FolderOpen />
      <span>{{ dragging ? "松开以选用此 Xcode 工程" : "点击浏览或拖入 .xcodeproj / .xcworkspace" }}</span>
    </button>

    <div v-if="projectPath.trim() && !selectedInRecent" class="selected-project-card" :title="projectPath">
      <span class="recent-project-icon">
        <FolderGit2 />
      </span>
      <div class="recent-project-main">
        <div class="recent-project-top">
          <b>{{ selectedDisplayName }}</b>
          <span class="kind-tag">{{ selectedKind }}</span>
        </div>
        <div class="recent-project-path">{{ projectParentDir(projectPath) }}</div>
      </div>
      <button type="button" class="secondary sm" :disabled="inspecting" @click="browse">
        更换
      </button>
    </div>

    <div v-if="inspecting && !selectedInRecent" class="hint-line picker-loading">
      <LoaderCircle class="spin" />
      <span>正在读取 Scheme 与构建配置…</span>
    </div>

    <div v-if="info" class="form-grid align-fields picker-config-row">
      <div class="field-group">
        <label class="field-label" :for="schemeId">Scheme</label>
        <select
          :id="schemeId"
          :value="scheme"
          @change="emit('update:scheme', ($event.target as HTMLSelectElement).value)"
        >
          <option v-for="s in info.schemes" :key="s" :value="s">{{ s }}</option>
        </select>
      </div>
      <div class="field-group">
        <span class="field-label">构建配置</span>
        <div class="segmented full">
          <button
            v-for="cfg in info.configurations"
            :key="cfg"
            type="button"
            :class="{ active: configuration === cfg }"
            @click="emit('update:configuration', cfg)"
          >
            {{ cfg }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

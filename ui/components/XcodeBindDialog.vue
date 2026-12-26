<script setup lang="ts">
import { ref } from "vue";
import { ElDialog, ElMessage } from "element-plus";
import { Hammer } from "lucide-vue-next";
import {
  type ManagedAppView,
  bindAppXcodeProject,
  buildAndUpdateApp,
} from "../api";
import { useDesktop } from "../composables/useDesktop";
import XcodeProjectPicker from "./XcodeProjectPicker.vue";

const { page, busy, sync, task } = useDesktop();

const visible = ref(false);
const target = ref<ManagedAppView | null>(null);
const form = ref({
  project_path: "",
  scheme: "",
  configuration: "Release",
});

function open(app: ManagedAppView) {
  target.value = app;
  form.value = {
    project_path: app.xcode_project || "",
    scheme: app.xcode_scheme || "",
    configuration: app.xcode_config || "Release",
  };
  visible.value = true;
}

function save(andBuild: boolean) {
  if (!target.value) return;
  const app = target.value;
  task(async () => {
    await bindAppXcodeProject(
      app.id,
      form.value.project_path.trim(),
      form.value.scheme.trim(),
      form.value.configuration,
    );
    visible.value = false;
    await sync();
    if (andBuild) {
      await buildAndUpdateApp(app.id);
      await sync();
      ElMessage.success(`已开始编译「${app.name}」，完成后自动覆盖安装`);
      page.value = 4;
    } else {
      ElMessage.success(`已保存「${app.name}」的 Xcode 工程绑定`);
    }
  });
}

function clearBind() {
  if (!target.value) return;
  const app = target.value;
  task(async () => {
    await bindAppXcodeProject(app.id, "", "", "Release");
    visible.value = false;
    await sync();
    ElMessage.success(`已解除「${app.name}」的工程绑定`);
  });
}

defineExpose({ open });
</script>

<template>
  <ElDialog
    v-model="visible"
    :title="target ? `绑定 Xcode 工程 · ${target.name}` : '绑定 Xcode 工程'"
    width="540px"
    align-center
    destroy-on-close
  >
    <form class="dialog-form" @submit.prevent="save(false)">
      <div class="dialog-tip">
        绑定本地 <code>.xcodeproj</code> 或 <code>.xcworkspace</code> 后，改完代码直接点「编译更新」即可自动打包、加密入库、保数据覆盖安装并延续 7 天自动续签。
      </div>

      <XcodeProjectPicker
        :active="visible"
        title="选择关联工程"
        v-model:project-path="form.project_path"
        v-model:scheme="form.scheme"
        v-model:configuration="form.configuration"
      />

      <div class="dialog-footer-row">
        <button
          v-if="target?.xcode_project"
          type="button"
          class="danger sm"
          :disabled="busy"
          @click="clearBind"
        >
          解除绑定
        </button>
        <div class="spacer"></div>
        <button type="button" class="secondary" :disabled="busy" @click="visible = false">
          取消
        </button>
        <button
          type="button"
          class="secondary"
          :disabled="busy || !form.project_path.trim() || !form.scheme.trim()"
          @click="save(false)"
        >
          保存绑定
        </button>
        <button
          type="button"
          class="primary"
          :disabled="busy || !form.project_path.trim() || !form.scheme.trim()"
          @click="save(true)"
        >
          <Hammer />保存并编译更新
        </button>
      </div>
    </form>
  </ElDialog>
</template>

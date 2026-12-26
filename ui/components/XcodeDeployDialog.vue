<script setup lang="ts">
import { ref } from "vue";
import { ElDialog, ElMessage, ElSwitch } from "element-plus";
import { Hammer } from "lucide-vue-next";
import { type XcodeProjectInfo, buildAndDeployNewApp } from "../api";
import { useDesktop } from "../composables/useDesktop";
import XcodeProjectPicker from "./XcodeProjectPicker.vue";

const { data, page, busy, sync, task } = useDesktop();

const visible = ref(false);
const lastAutoName = ref("");
const form = ref({
  project_path: "",
  scheme: "",
  configuration: "Release",
  device_udid: "",
  identity_sha1: "",
  name: "",
  signed_bundle_id: "",
  enabled: true,
});

function open() {
  lastAutoName.value = "";
  form.value = {
    project_path: "",
    scheme: "",
    configuration: "Release",
    device_udid: data.value.devices[0]?.udid || "",
    identity_sha1: data.value.identities[0]?.sha1 || "",
    name: "",
    signed_bundle_id: "",
    enabled: true,
  };
  visible.value = true;
}

function onInspected(res: XcodeProjectInfo | null) {
  if (!res) return;
  if (!form.value.name.trim() || form.value.name === lastAutoName.value) {
    form.value.name = res.name;
    lastAutoName.value = res.name;
  }
}

function submit() {
  if (
    !form.value.project_path.trim() ||
    !form.value.scheme.trim() ||
    !form.value.device_udid ||
    !form.value.identity_sha1
  ) {
    return;
  }
  task(async () => {
    await buildAndDeployNewApp({ ...form.value });
    visible.value = false;
    await sync();
    ElMessage.success("已开始从 Xcode 工程编译并部署到设备");
    page.value = 4;
  });
}

defineExpose({ open });
</script>

<template>
  <ElDialog
    v-model="visible"
    title="从 Xcode 工程编译并部署"
    width="560px"
    align-center
    destroy-on-close
  >
    <form class="dialog-form" @submit.prevent="submit">
      <XcodeProjectPicker
        :active="visible"
        :step-number="1"
        title="选择源码工程"
        v-model:project-path="form.project_path"
        v-model:scheme="form.scheme"
        v-model:configuration="form.configuration"
        @inspected="onInspected"
      />

      <div class="dialog-section">
        <div class="dialog-section-head">
          <div class="dialog-section-title">
            <span class="step-num">2</span>
            <span>部署目标与签名</span>
          </div>
        </div>

        <div class="form-grid align-fields">
          <div class="field-group">
            <label class="field-label" for="deploy-device">目标设备</label>
            <select id="deploy-device" v-model="form.device_udid">
              <option v-for="d in data.devices" :key="d.udid" :value="d.udid">
                {{ d.name }}（{{ d.online ? "在线" : "离线" }}）
              </option>
            </select>
          </div>
          <div class="field-group">
            <label class="field-label" for="deploy-identity">签名身份</label>
            <select id="deploy-identity" v-model="form.identity_sha1">
              <option v-for="id in data.identities" :key="id.sha1" :value="id.sha1">
                {{ id.email_hint || id.common_name }} ({{ id.team_id }})
              </option>
            </select>
          </div>
        </div>

        <div class="form-grid align-fields">
          <div class="field-group">
            <label class="field-label" for="deploy-name">
              显示名称 <span class="field-opt">可选</span>
            </label>
            <input id="deploy-name" v-model="form.name" placeholder="默认使用工程名" />
          </div>
          <div class="field-group">
            <label class="field-label" for="deploy-bundle">
              自定义 Bundle ID <span class="field-opt">可选</span>
            </label>
            <input
              id="deploy-bundle"
              class="mono"
              v-model="form.signed_bundle_id"
              placeholder="留空沿用工程配置"
            />
          </div>
        </div>

        <div class="switch-row">
          <div class="switch-row-text">
            <strong>加入 7 天自动续签计划</strong>
            <span>到期前自动通过无线重新签名，保留应用数据</span>
          </div>
          <ElSwitch v-model="form.enabled" />
        </div>
      </div>

      <div class="dialog-footer-row">
        <div class="spacer"></div>
        <button type="button" class="secondary" :disabled="busy" @click="visible = false">
          取消
        </button>
        <button
          type="submit"
          class="primary"
          :disabled="
            busy ||
            !form.project_path.trim() ||
            !form.scheme.trim() ||
            !form.device_udid ||
            !form.identity_sha1
          "
        >
          <Hammer />开始编译并保数据部署
        </button>
      </div>
    </form>
  </ElDialog>
</template>

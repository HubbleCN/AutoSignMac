<script setup lang="ts">
import { ref } from "vue";
import { ElDialog, ElMessage, ElSwitch } from "element-plus";
import { LoaderCircle, Play, TriangleAlert } from "lucide-vue-next";
import { type LibraryItem, deployApp } from "../api";
import { useDesktop } from "../composables/useDesktop";
import { formatBytes } from "../utils/format";

const { data, page, busy, sync, task } = useDesktop();

const visible = ref(false);
const target = ref<LibraryItem | null>(null);
const form = ref({
  device_udid: "",
  identity_sha1: "",
  signed_bundle_id: "",
  name: "",
  enabled: true,
});

function open(item: LibraryItem) {
  target.value = item;
  form.value = {
    device_udid: data.value.devices[0]?.udid || "",
    identity_sha1: data.value.identities[0]?.sha1 || "",
    signed_bundle_id: item.bundle,
    name: item.name,
    enabled: true,
  };
  visible.value = true;
}

function submit() {
  if (!target.value || !form.value.device_udid || !form.value.identity_sha1) return;
  task(async () => {
    const res = await deployApp({
      ipa_hash: target.value!.hash,
      device_udid: form.value.device_udid,
      identity_sha1: form.value.identity_sha1,
      signed_bundle_id: form.value.signed_bundle_id.trim(),
      name: form.value.name.trim(),
      enabled: form.value.enabled,
    });
    visible.value = false;
    await sync();
    ElMessage.success(
      res.upgraded
        ? "已原地更新托管应用并加入保数据覆盖升级队列"
        : "已加入原生签名与保数据覆盖安装队列",
    );
    page.value = 4;
  });
}

defineExpose({ open });
</script>

<template>
  <ElDialog
    v-model="visible"
    title="签名并保数据覆盖安装"
    width="480px"
    align-center
    destroy-on-close
  >
    <form class="dialog-form" v-if="target" @submit.prevent="submit">
      <div class="dialog-tip line" style="gap: 10px">
        <img
          v-if="target.icon_data_url"
          :src="target.icon_data_url"
          :alt="target.name"
          class="app-icon-img sm"
        />
        <div class="min0">
          <b>{{ target.name }}</b> · {{ target.version }} ({{ target.build }}) ·
          {{ formatBytes(target.size) }}
        </div>
      </div>
      <div v-if="!data.devices.length || !data.identities.length" class="alert-box warn" style="margin-top: 0">
        <TriangleAlert />
        <div>
          请先
          <button
            v-if="!data.devices.length"
            type="button"
            class="text-btn"
            style="padding: 0 2px"
            @click="visible = false; page = 1"
          >
            连接设备
          </button>
          <span v-if="!data.devices.length && !data.identities.length">和</span>
          <button
            v-if="!data.identities.length"
            type="button"
            class="text-btn"
            style="padding: 0 2px"
            @click="visible = false; page = 2"
          >
            配置签名身份
          </button>
          后再执行签名安装。
        </div>
      </div>
      <label>
        目标设备
        <select v-model="form.device_udid">
          <option v-for="d in data.devices" :key="d.udid" :value="d.udid">
            {{ d.name }} ({{ d.online ? "在线" : "离线" }})
          </option>
        </select>
      </label>
      <label>
        签名身份（钥匙串 Apple Development）
        <select v-model="form.identity_sha1">
          <option v-for="id in data.identities" :key="id.sha1" :value="id.sha1">
            {{ id.email_hint || id.common_name }} ({{ id.team_id }})
          </option>
        </select>
      </label>
      <label>
        显示名称
        <input v-model="form.name" />
      </label>
      <label>
        目标 Bundle ID（可自定义以防免费账号冲突）
        <input class="mono" v-model="form.signed_bundle_id" />
      </label>
      <div class="line">
        <span>加入 7 天自动续签计划</span>
        <div class="spacer"></div>
        <ElSwitch v-model="form.enabled" />
      </div>
      <button
        type="submit"
        class="primary"
        :disabled="busy || !form.device_udid || !form.identity_sha1"
      >
        <LoaderCircle v-if="busy" class="spin" />
        <Play v-else />
        立即签名并覆盖安装
      </button>
    </form>
  </ElDialog>
</template>

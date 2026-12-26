<script setup lang="ts">
import { ref, computed } from "vue";
import { ElDialog, ElMessage } from "element-plus";
import { RefreshCw, Search } from "lucide-vue-next";
import {
  type DeviceProfile,
  type DeviceView,
  type InstalledApp,
  getDeviceApps,
  getDeviceProfiles,
  restoreDevice,
} from "../api";
import { useDesktop } from "../composables/useDesktop";
import { expiryColor, humanRemaining } from "../utils/format";

const { data, now, busy, sync, task } = useDesktop();

const deviceAppsDialog = ref(false);
const deviceAppsTitle = ref("");
const deviceAppsQuery = ref("");
const deviceAppsList = ref<InstalledApp[]>([]);

const deviceProfilesDialog = ref(false);
const deviceProfilesTitle = ref("");
const deviceProfilesQuery = ref("");
const deviceProfilesList = ref<DeviceProfile[]>([]);

const hiddenDevicesDialog = ref(false);

const filteredDeviceApps = computed(() => {
  const q = deviceAppsQuery.value.trim().toLowerCase();
  if (!q) return deviceAppsList.value;
  return deviceAppsList.value.filter(
    (a) => a.name.toLowerCase().includes(q) || a.bundle_id.toLowerCase().includes(q),
  );
});

const filteredDeviceProfiles = computed(() => {
  const q = deviceProfilesQuery.value.trim().toLowerCase();
  if (!q) return deviceProfilesList.value;
  return deviceProfilesList.value.filter(
    (p) =>
      p.name.toLowerCase().includes(q) ||
      p.uuid.toLowerCase().includes(q) ||
      p.team_id.toLowerCase().includes(q),
  );
});

function openApps(dev: DeviceView) {
  task(async () => {
    const list = await getDeviceApps(dev.udid);
    deviceAppsTitle.value = `${dev.name} 已安装应用`;
    deviceAppsQuery.value = "";
    deviceAppsList.value = list;
    deviceAppsDialog.value = true;
  });
}

function openProfiles(dev: DeviceView) {
  task(async () => {
    const list = await getDeviceProfiles(dev.udid);
    deviceProfilesTitle.value = `${dev.name} 已安装描述文件`;
    deviceProfilesQuery.value = "";
    deviceProfilesList.value = list;
    deviceProfilesDialog.value = true;
  });
}

function openHidden() {
  hiddenDevicesDialog.value = true;
}

function doRestoreDevice(dev: DeviceView) {
  task(async () => {
    await restoreDevice(dev.udid);
    await sync();
    if (!data.value.hidden_devices.length) {
      hiddenDevicesDialog.value = false;
    }
    ElMessage.success(`已恢复设备「${dev.name}」`);
  });
}

defineExpose({ openApps, openProfiles, openHidden });
</script>

<template>
  <!-- Device Installed Apps Dialog -->
  <ElDialog
    v-model="deviceAppsDialog"
    :title="deviceAppsTitle"
    width="560px"
    align-center
    destroy-on-close
  >
    <div v-if="deviceAppsList.length">
      <div class="toolbar">
        <div class="search-box" style="max-width: none">
          <Search />
          <input v-model="deviceAppsQuery" placeholder="搜索应用名称或 Bundle ID…" />
        </div>
        <span class="count-pill">{{ filteredDeviceApps.length }}</span>
      </div>
      <div style="max-height: 55vh; overflow: auto; padding-right: 4px">
        <div v-for="a in filteredDeviceApps" :key="a.bundle_id" class="kv-row">
          <div class="min0">
            <b style="display: block; font-size: 13.5px">{{ a.name }}</b>
            <small class="mono">{{ a.bundle_id }}</small>
          </div>
          <span class="badge no-dot mono">{{ a.version }} ({{ a.build }})</span>
        </div>
        <p v-if="!filteredDeviceApps.length" style="text-align: center; padding: 20px 0">
          未匹配到相关应用。
        </p>
      </div>
    </div>
    <div v-else class="empty" style="padding: 20px 0">
      <p>未查询到非系统默认安装的应用。</p>
    </div>
  </ElDialog>

  <!-- Device Provisioning Profiles Dialog -->
  <ElDialog
    v-model="deviceProfilesDialog"
    :title="deviceProfilesTitle"
    width="600px"
    align-center
    destroy-on-close
  >
    <div v-if="deviceProfilesList.length">
      <div class="toolbar">
        <div class="search-box" style="max-width: none">
          <Search />
          <input v-model="deviceProfilesQuery" placeholder="搜索描述文件名称、Team ID 或 UUID…" />
        </div>
        <span class="count-pill">{{ filteredDeviceProfiles.length }}</span>
      </div>
      <div style="max-height: 55vh; overflow: auto; padding-right: 4px">
        <div v-for="p in filteredDeviceProfiles" :key="p.uuid" class="kv-row">
          <div class="min0" style="flex: 1">
            <b style="display: block; font-size: 13px">{{ p.name }}</b>
            <small class="mono">team={{ p.team_id }} · {{ p.uuid }}</small>
          </div>
          <span
            class="badge no-dot"
            :class="p.has_expired ? 'red' : expiryColor(p.expires, now, data.policy.hours)"
          >
            {{ p.has_expired ? "已过期" : humanRemaining(p.expires, now) }}
          </span>
        </div>
        <p v-if="!filteredDeviceProfiles.length" style="text-align: center; padding: 20px 0">
          未匹配到相关描述文件。
        </p>
      </div>
    </div>
    <div v-else class="empty" style="padding: 20px 0">
      <p>设备上暂无已安装的描述文件。</p>
    </div>
  </ElDialog>

  <!-- Hidden / Removed Devices Dialog -->
  <ElDialog
    v-model="hiddenDevicesDialog"
    title="已移除设备"
    width="540px"
    align-center
    destroy-on-close
  >
    <div v-if="data.hidden_devices.length" style="max-height: 55vh; overflow: auto; padding-right: 4px">
      <p style="margin-bottom: 12px">
        以下设备仅在 AutoSignMac 中隐藏，不影响 Xcode 配对记录。恢复后将重新参与列表展示与全部探测。
      </p>
      <div v-for="dev in data.hidden_devices" :key="dev.udid" class="kv-row">
        <div class="min0" style="flex: 1">
          <b style="display: block; font-size: 13.5px">{{ dev.name }}</b>
          <small>
            {{ dev.model || "iOS 设备" }} · iOS {{ dev.os_version || "未知" }} ·
            <span class="mono">{{ dev.udid_masked }}</span>
          </small>
        </div>
        <button class="secondary sm" @click="doRestoreDevice(dev)" :disabled="busy">
          <RefreshCw />恢复显示
        </button>
      </div>
    </div>
    <div v-else class="empty" style="padding: 20px 0">
      <p>当前没有已移除的设备。</p>
    </div>
  </ElDialog>
</template>

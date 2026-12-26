<script setup lang="ts">
import { ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import {
  FileBadge,
  KeyRound,
  RefreshCw,
  Search,
  ShieldCheck,
  Smartphone,
  Trash2,
  TriangleAlert,
  Wifi,
} from "lucide-vue-next";
import {
  type DeviceView,
  hideDevice,
  probeSingleDevice,
  refreshDevices,
} from "../api";
import { useDesktop } from "../composables/useDesktop";
import { date } from "../utils/format";
import DeviceDialogs from "../components/DeviceDialogs.vue";

const { data, busy, sync, task } = useDesktop();

const probingUdid = ref("");
const dialogsRef = ref<InstanceType<typeof DeviceDialogs>>();

function doRefreshDevices(probe: boolean) {
  task(async () => {
    const list = await refreshDevices(probe);
    await sync();
    if (probe) {
      const online = list.filter((d) => d.online).length;
      ElMessage.info(`探测完成：${online} / ${list.length} 台在线`);
    } else {
      ElMessage.success(`已发现 ${list.length} 台物理设备`);
    }
  });
}

function doProbeDevice(dev: DeviceView) {
  task(async () => {
    probingUdid.value = dev.udid;
    try {
      const res = await probeSingleDevice(dev.udid);
      await sync();
      if (res.online) {
        const lockLabel = res.locked === true ? "已锁屏" : res.locked === false ? "已解锁" : "在线";
        ElMessage.success(`${dev.name} 在线（${lockLabel}）`);
      } else {
        ElMessage.warning(`${dev.name} 离线：${res.last_error || "无法连接"}`);
      }
    } finally {
      probingUdid.value = "";
    }
  });
}

function doHideDevice(dev: DeviceView) {
  task(async () => {
    await ElMessageBox.confirm(
      `确认从 AutoSignMac 中移除「${dev.name}」？这仅在列表中隐藏该设备，不影响 Xcode 配对记录，可随时在「已移除」中恢复。`,
      "移除设备",
      { confirmButtonText: "移除", cancelButtonText: "取消" },
    );
    await hideDevice(dev.udid);
    await sync();
    ElMessage.success(`已移除设备「${dev.name}」`);
  });
}
</script>

<template>
  <section>
    <div class="line heading">
      <div class="heading-left">
        <h2>物理设备管理</h2>
        <span v-if="data.devices.length" class="count-pill">{{ data.devices.length }}</span>
      </div>
      <div class="heading-actions">
        <button
          v-if="data.hidden_devices.length"
          class="secondary"
          @click="dialogsRef?.openHidden()"
          :disabled="busy"
        >
          已移除 ({{ data.hidden_devices.length }})
        </button>
        <button class="secondary" @click="doRefreshDevices(false)" :disabled="busy">
          <RefreshCw />刷新发现
        </button>
        <button
          class="primary"
          @click="doRefreshDevices(true)"
          :disabled="busy || !!probingUdid"
        >
          <Wifi />全部探测
        </button>
      </div>
    </div>

    <div
      v-if="data.devices.length"
      :class="data.devices.length === 1 ? 'card-grid single' : 'card-grid'"
    >
      <div v-for="dev in data.devices" :key="dev.udid" class="card pad">
        <div class="line">
          <div class="device-icon" :class="{ online: dev.online }"><Smartphone /></div>
          <div class="min0" style="flex: 1">
            <b>{{ dev.name }}</b>
            <small>{{ dev.model || "iOS 设备" }} · iOS {{ dev.os_version || "未知" }}</small>
          </div>
          <span class="badge" :class="{ green: dev.online }">{{ dev.online ? "在线" : "离线" }}</span>
        </div>

        <div style="margin-top: 12px">
          <div class="kv-row">
            <span class="kv-key"><Wifi />传输方式</span>
            <span class="kv-val mono">{{ dev.transport_type || "CoreDevice 自动" }}</span>
          </div>
          <div class="kv-row">
            <span class="kv-key"><ShieldCheck />锁屏 / 检测</span>
            <span class="kv-val tabular">
              {{ dev.online ? (dev.locked === null ? "已连接" : dev.locked ? "已锁屏" : "已解锁") : "—" }} ·
              {{ date(dev.last_seen) }}
            </span>
          </div>
          <div class="kv-row">
            <span class="kv-key"><KeyRound />UDID</span>
            <span class="kv-val mono">{{ dev.udid_masked }}</span>
          </div>
        </div>

        <div v-if="dev.last_error" class="alert-box warn">
          <TriangleAlert /><span>{{ dev.last_error }}</span>
        </div>

        <div class="line foot">
          <button
            class="secondary sm"
            @click="doProbeDevice(dev)"
            :disabled="busy || probingUdid === dev.udid"
          >
            <RefreshCw :class="{ spin: probingUdid === dev.udid }" />
            {{ probingUdid === dev.udid ? "探测中…" : "探测" }}
          </button>
          <button class="secondary sm" @click="dialogsRef?.openApps(dev)" :disabled="busy">
            <Search />已装应用
          </button>
          <button class="secondary sm" @click="dialogsRef?.openProfiles(dev)" :disabled="busy">
            <FileBadge />描述文件
          </button>
          <div class="spacer"></div>
          <button class="danger sm" @click="doHideDevice(dev)" :disabled="busy">
            <Trash2 />移除
          </button>
        </div>
      </div>
    </div>

    <div class="card empty" v-else>
      <div class="empty-icon"><Smartphone /></div>
      <b>未发现物理 iPhone / iPad</b>
      <p>请使用 USB 将设备连接至此 Mac 并信任此电脑（开启开发者模式），之后即可无线自动续签。</p>
      <button class="secondary" @click="doRefreshDevices(true)" :disabled="busy">
        <RefreshCw />重新扫描设备
      </button>
    </div>
  </section>

  <DeviceDialogs ref="dialogsRef" />
</template>

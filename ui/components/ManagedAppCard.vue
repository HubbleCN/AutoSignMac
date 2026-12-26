<script setup lang="ts">
import { ElSwitch, ElMessage, ElMessageBox } from "element-plus";
import {
  Activity,
  Clock3,
  Hammer,
  Link2,
  LoaderCircle,
  RefreshCw,
  Settings2,
  Trash2,
  TriangleAlert,
} from "lucide-vue-next";
import {
  type ManagedAppView,
  buildAndUpdateApp,
  deleteApp,
  renewApp,
  setAppEnabled,
} from "../api";
import { useDesktop } from "../composables/useDesktop";
import {
  date,
  expiryColor,
  humanRemaining,
  progressPct,
  projectBaseName,
} from "../utils/format";

const props = defineProps<{
  app: ManagedAppView;
  showManageActions?: boolean;
}>();

const emit = defineEmits<{
  (e: "bind-xcode", app: ManagedAppView): void;
}>();

const { data, now, busy, sync, task, isAppBuilding } = useDesktop();

function doRenewOne() {
  task(async () => {
    await renewApp(props.app.id);
    await sync();
    ElMessage.success(`已为 ${props.app.name} 加入续签队列`);
  });
}

function toggleAuto(val: unknown) {
  task(async () => {
    await setAppEnabled(props.app.id, Boolean(val));
    await sync();
  });
}

function doRemove() {
  task(async () => {
    await ElMessageBox.confirm(
      `确认解绑托管应用「${props.app.name}」（不会卸载手机上的应用）？`,
      "解绑应用",
      { confirmButtonText: "解绑", cancelButtonText: "取消" },
    );
    await deleteApp(props.app.id);
    await sync();
    ElMessage.success("已解绑应用");
  });
}

function doBuildAndUpdate() {
  task(async () => {
    await buildAndUpdateApp(props.app.id);
    await sync();
    ElMessage.success(`已开始增量编译「${props.app.name}」，完成后自动覆盖安装`);
  });
}
</script>

<template>
  <article class="card period">
    <div class="app-head">
      <img
        v-if="app.icon_data_url"
        :src="app.icon_data_url"
        :alt="app.name"
        class="app-icon-img"
      />
      <div v-else class="tile" :class="expiryColor(app.expires, now, data.policy.hours)">
        <Activity />
      </div>
      <div class="min0" style="flex: 1">
        <div class="line" style="gap: 8px; flex-wrap: wrap">
          <h2>{{ app.name }}</h2>
          <span
            v-if="app.ipa_version"
            class="badge no-dot mono"
            style="font-size: 11px; padding: 1px 7px"
          >
            v{{ app.ipa_version }} ({{ app.ipa_build }})
          </span>
        </div>
        <div class="meta-row">
          <span class="mono">{{ app.signed_bundle_id }}</span>
          <span>·</span>
          <span>
            <i class="meta-dot" :class="{ on: app.device_online }"></i
            >{{ app.device_name || "未知设备" }}
          </span>
          <span>·</span>
          <span>{{ app.identity_email || app.team_id }}</span>
        </div>
      </div>
      <div class="right">
        <strong :class="expiryColor(app.expires, now, data.policy.hours)">
          {{ humanRemaining(app.expires, now) }}
        </strong>
        <small>{{ app.expires ? "到期 " + date(app.expires) : "等待首次签名安装" }}</small>
      </div>
    </div>

    <div class="axis">
      <div class="forecast" :style="{ width: (data.policy.hours / 168) * 100 + '%' }"></div>
      <div
        class="fill"
        :class="expiryColor(app.expires, now, data.policy.hours)"
        :style="{ width: progressPct(app.expires, now) + '%' }"
      ></div>
      <div
        class="pin"
        :class="expiryColor(app.expires, now, data.policy.hours)"
        :style="{ left: progressPct(app.expires, now) + '%' }"
      ></div>
    </div>
    <div
      class="scale"
      :style="{ '--point': Math.max(22, Math.min(76, 100 - (data.policy.hours / 168) * 100)) + '%' }"
    >
      <span>签发</span>
      <span>续签窗口 ({{ data.policy.hours }}h)</span>
      <span>第 7 天</span>
    </div>

    <div v-if="app.last_error" class="alert-box warn">
      <TriangleAlert /><span>{{ app.last_error }}</span>
    </div>

    <div v-if="app.xcode_project" class="xcode-strip">
      <span class="xcode-strip-icon"><Hammer /></span>
      <div class="xcode-strip-info min0">
        <b class="mono" style="font-size: 12px">{{ projectBaseName(app.xcode_project) }}</b>
        <span class="meta-chip">{{ app.xcode_scheme }} · {{ app.xcode_config || "Release" }}</span>
        <small v-if="app.last_built" style="display: inline; font-size: 11.5px">
          上次编译 {{ date(app.last_built) }}
        </small>
      </div>
      <div class="xcode-strip-actions">
        <button
          class="primary sm"
          :disabled="busy || isAppBuilding(app.id)"
          @click="doBuildAndUpdate"
        >
          <LoaderCircle v-if="isAppBuilding(app.id)" class="spin" />
          <Hammer v-else />
          {{ isAppBuilding(app.id) ? "编译中…" : "编译更新" }}
        </button>
        <button
          class="icon-btn"
          style="width: 30px; height: 30px"
          title="编辑 Xcode 工程绑定"
          :disabled="busy"
          @click="emit('bind-xcode', app)"
        >
          <Settings2 style="width: 15px; height: 15px" />
        </button>
      </div>
    </div>

    <div class="line foot">
      <Clock3 />
      <span>
        {{
          app.enabled
            ? app.expires
              ? "预计 " + date(app.expires - data.policy.hours * 3600) + " 起自动续签"
              : "等待首次安装完成后开始计时"
            : "自动续签已暂停"
        }}
      </span>
      <div class="spacer"></div>
      <button
        v-if="showManageActions && !app.xcode_project"
        class="secondary sm"
        @click="emit('bind-xcode', app)"
        :disabled="busy"
      >
        <Link2 />绑定工程
      </button>
      <button class="secondary sm" @click="doRenewOne" :disabled="busy">
        <RefreshCw />续签
      </button>
      <button v-if="showManageActions" class="danger sm" @click="doRemove" :disabled="busy">
        <Trash2 />解绑
      </button>
      <span class="inline-check" style="margin-left: 4px; font-size: 12.5px; color: var(--mute)">
        自动续签
        <ElSwitch
          :aria-label="'自动续签 ' + app.name"
          :disabled="busy"
          :model-value="app.enabled"
          @change="toggleAuto"
        />
      </span>
    </div>
  </article>
</template>

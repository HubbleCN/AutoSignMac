<script setup lang="ts">
import { ref, computed } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import {
  ArrowUpRight,
  Ban,
  Boxes,
  Check,
  CheckCircle2,
  Clock3,
  History,
  LoaderCircle,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  TriangleAlert,
  UserCheck,
  Wifi,
} from "lucide-vue-next";
import { type ManagedAppView, renewAllApps } from "../api";
import { useDesktop } from "../composables/useDesktop";
import {
  STATES,
  date,
  isJobSpinning,
  jobTone,
} from "../utils/format";
import ManagedAppCard from "../components/ManagedAppCard.vue";
import XcodeBindDialog from "../components/XcodeBindDialog.vue";

const {
  data,
  page,
  now,
  busy,
  pending,
  onlineCount,
  expiringCount,
  expiredCount,
  identityWarnCount,
  sync,
  task,
} = useDesktop();

const xcodeBindRef = ref<InstanceType<typeof XcodeBindDialog>>();

const stats = computed(() => [
  { label: "物理设备", value: data.value.devices.length, target: 1, icon: Smartphone, tone: "" },
  { label: "当前在线", value: onlineCount.value, target: 1, icon: Wifi, tone: onlineCount.value ? "green" : "" },
  { label: "签名身份", value: data.value.identities.length, target: 2, icon: UserCheck, tone: identityWarnCount.value ? "orange" : "" },
  { label: "托管应用", value: data.value.apps.length, target: 3, icon: Boxes, tone: "" },
  { label: "即将过期", value: expiringCount.value, target: 3, icon: Clock3, tone: expiringCount.value ? "orange" : "" },
  { label: "已过期", value: expiredCount.value, target: 3, icon: TriangleAlert, tone: expiredCount.value ? "red" : "" },
]);

const onboardingSteps = computed(() => [
  {
    step: 1,
    title: "确认 Xcode 签名身份",
    desc: data.value.identities.length
      ? `已检测到 ${data.value.identities.length} 个有效身份`
      : "请在 Xcode → Settings → Accounts 登录 Apple ID",
    done: data.value.identities.length > 0,
    target: 2,
  },
  {
    step: 2,
    title: "连接并探测设备",
    desc: data.value.devices.length
      ? `已发现 ${data.value.devices.length} 台设备（${onlineCount.value} 台在线）`
      : "通过 USB 或 Wi-Fi 与此 Mac 配对 iPhone / iPad",
    done: data.value.devices.length > 0,
    target: 1,
  },
  {
    step: 3,
    title: "导入 IPA 并部署",
    desc: data.value.apps.length
      ? `已托管 ${data.value.apps.length} 个应用`
      : "拖入 .ipa 安装包或从 Xcode 工程直接部署",
    done: data.value.apps.length > 0,
    target: 3,
  },
]);
const showOnboarding = computed(() => onboardingSteps.value.some((s) => !s.done));
const onboardingDoneCount = computed(() => onboardingSteps.value.filter((s) => s.done).length);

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

function handleBindXcode(app: ManagedAppView) {
  xcodeBindRef.value?.open(app);
}
</script>

<template>
  <!-- Dashboard KPI Grid -->
  <div class="stats-grid">
    <button
      v-for="s in stats"
      :key="s.label"
      class="stat-tile"
      :class="{ 'is-warn': s.tone === 'orange', 'is-danger': s.tone === 'red' }"
      @click="page = s.target"
    >
      <div class="stat-top">
        <small>{{ s.label }}</small>
        <span class="stat-icon" :class="s.tone"><component :is="s.icon" /></span>
      </div>
      <strong>{{ s.value }}</strong>
    </button>
  </div>

  <!-- Dashboard Guided Onboarding -->
  <div v-if="showOnboarding" class="card onboarding">
    <div class="onboarding-head">
      <div>
        <h2>快速开始</h2>
        <small>按顺序确认以下 3 步即可开启 7 天无人值守无线续签</small>
      </div>
      <span class="badge blue no-dot">已完成 {{ onboardingDoneCount }} / 3</span>
    </div>
    <div class="onboarding-steps">
      <button
        v-for="st in onboardingSteps"
        :key="st.step"
        class="ob-step"
        :class="{ done: st.done }"
        @click="page = st.target"
      >
        <span class="ob-num">
          <Check v-if="st.done" />
          <template v-else>{{ st.step }}</template>
        </span>
        <div class="ob-body">
          <b>{{ st.title }}</b>
          <small>{{ st.desc }}</small>
        </div>
        <ArrowUpRight style="width: 15px; height: 15px; color: var(--mute)" />
      </button>
    </div>
  </div>

  <!-- Managed Apps Overview -->
  <section>
    <div class="line heading">
      <div class="heading-left">
        <h2>托管应用有效期</h2>
        <span v-if="data.apps.length" class="count-pill">{{ data.apps.length }}</span>
      </div>
      <div class="heading-actions">
        <button v-if="data.apps.length" class="text-btn" @click="page = 3">
          管理全部<ArrowUpRight style="width: 15px; height: 15px" />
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
        @bind-xcode="handleBindXcode"
      />
    </div>

    <div class="card empty" v-else>
      <div class="empty-icon"><Boxes /></div>
      <b>尚未部署托管应用</b>
      <p>确认「签名身份」和「设备管理」就绪后，导入 .ipa 或从 Xcode 工程直接部署即可开启 7 天自动续签。</p>
      <button class="secondary" @click="page = 3">前往应用管理</button>
    </div>
  </section>

  <!-- Devices & Recent Jobs Split -->
  <div class="split">
    <section>
      <div class="line heading">
        <div class="heading-left">
          <h2>设备概况</h2>
          <span v-if="data.devices.length" class="count-pill">{{ data.devices.length }}</span>
        </div>
        <button class="text-btn" @click="page = 1">
          管理<ArrowUpRight style="width: 15px; height: 15px" />
        </button>
      </div>

      <div v-if="data.devices.length" class="stack">
        <div v-for="dev in data.devices.slice(0, 3)" :key="dev.udid" class="card pad">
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
          </div>

          <div v-if="dev.last_error" class="alert-box warn">
            <TriangleAlert /><span>{{ dev.last_error }}</span>
          </div>
        </div>
      </div>

      <div class="card empty" v-else>
        <div class="empty-icon"><Smartphone /></div>
        <b>未发现物理 iPhone / iPad</b>
        <p>请使用 USB 将设备连接至此 Mac 并信任此电脑（开启开发者模式），之后即可无线自动续签。</p>
        <button class="secondary" @click="page = 1">前往设备管理</button>
      </div>
    </section>

    <section>
      <div class="line heading">
        <div class="heading-left">
          <h2>最近任务</h2>
          <span v-if="data.jobs.length" class="count-pill">{{ data.jobs.length }}</span>
        </div>
        <button class="text-btn" @click="page = 4">
          全部<ArrowUpRight style="width: 15px; height: 15px" />
        </button>
      </div>

      <div class="card pad">
        <div v-if="!data.jobs.length" class="empty" style="padding: 26px 12px">
          <div class="empty-icon"><History /></div>
          <b>暂无任务记录</b>
          <p>部署应用或触发自动续签后，执行状态将实时展示在这里。</p>
        </div>
        <div v-for="job in data.jobs.slice(0, 5)" :key="job.id" class="job-row">
          <div class="job-head">
            <LoaderCircle
              v-if="isJobSpinning(job.state)"
              class="blue spin"
              style="width: 16px; height: 16px"
            />
            <CheckCircle2
              v-else-if="job.state === 'verified'"
              class="green"
              style="width: 16px; height: 16px"
            />
            <Ban
              v-else-if="job.state === 'cancelled'"
              class="gray"
              style="width: 16px; height: 16px"
            />
            <TriangleAlert
              v-else
              :class="jobTone(job.state)"
              style="width: 16px; height: 16px"
            />
            <b class="min0">{{ job.name }}</b>
            <span class="badge" :class="jobTone(job.state)">
              {{ STATES[job.state] || job.state }}
            </span>
            <div class="spacer"></div>
            <small class="mono">#{{ job.id }}</small>
          </div>
          <p class="job-reason">{{ job.reason || "等待调度执行" }}</p>
          <small style="margin-top: 6px">
            {{ date(job.created) }} → {{ date(job.ended) }} · 重试 {{ job.attempts }}
            <template v-if="job.ended === null && job.next_retry > now">
              · 下次检测 {{ date(job.next_retry) }}
            </template>
            <template
              v-else-if="
                job.ended === null &&
                (job.state === 'queued' ||
                  job.state === 'offline' ||
                  job.state === 'locked' ||
                  job.state === 'retry')
              "
            >
              · 即将执行
            </template>
          </small>
        </div>
      </div>
    </section>
  </div>

  <XcodeBindDialog ref="xcodeBindRef" />
</template>

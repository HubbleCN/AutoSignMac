<script setup lang="ts">
import { ref } from "vue";
import { ElMessage, ElSwitch } from "element-plus";
import {
  DatabaseBackup,
  Download,
  Moon,
  Sun,
  UploadCloud,
  Zap,
} from "lucide-vue-next";
import { type Policy, updatePolicy } from "../api";
import { useDesktop } from "../composables/useDesktop";
import BackupDialog from "../components/BackupDialog.vue";

const { data, dark, busy, applyTheme, sync, task, scanNow } = useDesktop();

const draft = ref<Policy>();
const includeIpas = ref(false);
const backupRef = ref<InstanceType<typeof BackupDialog>>();

const policyFields = [
  ["hours", "提前续签", "当剩余有效期低于该值时自动触发续签", "小时", 1, 144],
  ["scan", "扫描间隔", "后台调度器检查应用到期状态的周期", "分钟", 5, 360],
  ["retry", "首次重试", "非离线/锁屏异常后的初始重试等待时间", "分钟", 5, 360],
  ["threshold", "暂停前连续失败次数", "达到上限后暂停自动续签等待人工介入", "次", 1, 10],
] as const;

function savePolicy() {
  if (!draft.value) return;
  task(async () => {
    await updatePolicy({ ...draft.value! });
    draft.value = undefined;
    await sync();
    ElMessage.success("已保存系统策略");
  });
}

function toggleAutostart(val: unknown) {
  task(async () => {
    const next: Policy = { ...data.value.policy, autostart: Boolean(val) };
    await updatePolicy(next);
    if (draft.value) draft.value.autostart = next.autostart;
    await sync();
    ElMessage.success(next.autostart ? "已启用开机自动启动（LaunchAgent）" : "已关闭开机自动启动");
  });
}
</script>

<template>
  <div class="stack" style="gap: 20px">
    <section>
      <div class="line heading">
        <h2>续签策略与系统集成</h2>
        <div class="heading-actions">
          <template v-if="draft">
            <button class="secondary" @click="draft = undefined">取消</button>
            <button class="primary" @click="savePolicy" :disabled="busy">保存设置</button>
          </template>
          <button v-else class="primary" @click="draft = { ...data.policy }">调整策略</button>
        </div>
      </div>
      <div class="card pad">
        <div class="policy-row">
          <div class="policy-info">
            <label>签名与安装引擎</label>
            <small>完全复用 macOS 官方工具链，零第三方 Anisette 风控</small>
          </div>
          <span class="badge blue no-dot">macOS 原生（Xcode + codesign + devicectl）</span>
        </div>

        <div
          class="policy-row"
          v-for="[field, title, desc, unit, lo, hi] in policyFields"
          :key="field"
        >
          <div class="policy-info">
            <label :for="field">{{ title }}</label>
            <small>{{ desc }}（{{ lo }}–{{ hi }} {{ unit }}）</small>
          </div>
          <div class="policy-val">
            <input
              v-if="draft"
              :id="field"
              type="number"
              :min="lo"
              :max="hi"
              style="width: 96px; margin-top: 0; height: 36px; text-align: right"
              v-model.number="draft[field]"
            />
            <b v-else>{{ data.policy[field] }}</b>
            <span class="policy-unit">{{ unit }}</span>
          </div>
        </div>

        <div class="policy-row">
          <div class="policy-info">
            <label>开机自动启动（LaunchAgent）</label>
            <small>登录 macOS 后自动在顶部菜单栏常驻，持续执行后台续签</small>
          </div>
          <ElSwitch
            :disabled="busy"
            :model-value="data.policy.autostart"
            @change="toggleAutostart"
          />
        </div>

        <div class="line foot">
          <button class="secondary sm" @click="scanNow" :disabled="busy">
            <Zap />立即扫描续签
          </button>
          <div class="spacer"></div>
          <button class="secondary sm" @click="dark = !dark; applyTheme();">
            <Sun v-if="dark" /><Moon v-else />
            {{ dark ? "切换浅色" : "切换深色" }}
          </button>
        </div>
      </div>
    </section>

    <section>
      <div class="line heading">
        <div class="heading-left">
          <DatabaseBackup style="color: var(--blue)" />
          <h2>数据库加密备份与恢复</h2>
        </div>
      </div>
      <div class="card pad">
        <p>
          备份使用你设置的口令通过 <code>scrypt + AES-256-GCM</code> 强制加密保存为 <code>.asb</code> 文件。
          恢复前系统会自动使用当前口令生成加密应急快照。
        </p>
        <div class="line foot">
          <label class="inline-check">
            <input type="checkbox" v-model="includeIpas" />
            同时打包加密 IPA 文件
          </label>
          <div class="spacer"></div>
          <button class="primary" @click="backupRef?.openExport(includeIpas)" :disabled="busy">
            <Download />导出加密备份
          </button>
          <button class="secondary" @click="backupRef?.openRestore()" :disabled="busy">
            <UploadCloud />恢复备份
          </button>
        </div>
      </div>
    </section>
  </div>

  <BackupDialog ref="backupRef" />
</template>

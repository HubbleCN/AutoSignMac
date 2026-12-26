<script setup lang="ts">
import { ref } from "vue";
import { ElDialog, ElMessage, ElMessageBox } from "element-plus";
import { Eye, EyeOff, LoaderCircle } from "lucide-vue-next";
import {
  exportBackupFile,
  pickBackupOpenFile,
  pickBackupSaveFile,
  restoreBackupFile,
} from "../api";
import { useDesktop } from "../composables/useDesktop";

const { busy, sync, task } = useDesktop();

const visible = ref(false);
const mode = ref<"export" | "restore">("export");
const includeIpas = ref(false);
const pass = ref("");
const passConfirm = ref("");
const path = ref("");
const showPass = ref(false);

function openExport(withIpas: boolean) {
  task(async () => {
    const dest = await pickBackupSaveFile();
    if (!dest) return;
    includeIpas.value = withIpas;
    path.value = dest;
    mode.value = "export";
    showPass.value = false;
    pass.value = "";
    passConfirm.value = "";
    visible.value = true;
  });
}

function openRestore() {
  task(async () => {
    const src = await pickBackupOpenFile();
    if (!src) return;
    path.value = src;
    mode.value = "restore";
    showPass.value = false;
    pass.value = "";
    passConfirm.value = "";
    visible.value = true;
  });
}

function submit() {
  task(async () => {
    if (pass.value.length < 8) {
      throw new Error("备份口令至少 8 个字符");
    }
    if (mode.value === "export") {
      if (pass.value !== passConfirm.value) {
        throw new Error("两次输入的备份口令不一致");
      }
      await exportBackupFile(path.value, pass.value, includeIpas.value);
      visible.value = false;
      pass.value = "";
      passConfirm.value = "";
      ElMessage.success("已导出加密备份文件（.asb）");
    } else {
      await ElMessageBox.confirm(
        "恢复会替换数据库和存储密钥。系统会先用本次口令备份当前数据库和加密 IPA。若密钥不同，未随备份导入的 IPA 需要重新导入。确认继续？",
        "确认恢复备份",
        { confirmButtonText: "确认恢复", cancelButtonText: "取消" },
      );
      const count = await restoreBackupFile(path.value, pass.value);
      visible.value = false;
      pass.value = "";
      await sync();
      if (count === 0) {
        ElMessage.warning("恢复完成。备份未包含 IPA，请检查版本库并重新导入缺失的安装包。");
      } else {
        ElMessage.success(`恢复完成（含 ${count} 个加密 IPA）`);
      }
    }
  });
}

defineExpose({ openExport, openRestore });
</script>

<template>
  <ElDialog
    v-model="visible"
    :title="mode === 'export' ? '导出加密备份 (.asb)' : '恢复加密备份 (.asb)'"
    width="440px"
    align-center
    destroy-on-close
  >
    <form class="dialog-form" @submit.prevent="submit">
      <div class="dialog-tip" v-if="mode === 'export'">
        目标路径：<b class="mono" style="font-size: 11.5px; word-break: break-all">{{ path }}</b>
      </div>
      <div class="dialog-tip" v-else>
        待恢复文件：<b class="mono" style="font-size: 11.5px; word-break: break-all">{{ path }}</b>
      </div>
      <label>
        备份口令（8–256 位）
        <div class="input-with-toggle">
          <input
            :type="showPass ? 'text' : 'password'"
            v-model="pass"
            autocomplete="new-password"
            placeholder="至少 8 个字符"
          />
          <button
            type="button"
            @click="showPass = !showPass"
            :aria-label="showPass ? '隐藏口令' : '显示口令'"
          >
            <EyeOff v-if="showPass" /><Eye v-else />
          </button>
        </div>
        <div v-if="pass" class="hint-line" :class="pass.length >= 8 ? 'good' : 'danger'">
          {{
            pass.length >= 8
              ? `口令长度符合要求（${pass.length} 位）`
              : `还需至少 ${8 - pass.length} 个字符`
          }}
        </div>
      </label>
      <label v-if="mode === 'export'">
        确认备份口令
        <input
          :type="showPass ? 'text' : 'password'"
          v-model="passConfirm"
          autocomplete="new-password"
          placeholder="再次输入口令"
        />
        <div
          v-if="passConfirm"
          class="hint-line"
          :class="pass === passConfirm ? 'good' : 'danger'"
        >
          {{ pass === passConfirm ? "两次输入一致" : "两次输入的口令不一致" }}
        </div>
      </label>
      <button
        type="submit"
        class="primary"
        :disabled="busy || pass.length < 8 || (mode === 'export' && pass !== passConfirm)"
      >
        <LoaderCircle v-if="busy" class="spin" />
        {{ mode === "export" ? "加密并导出" : "解密并恢复" }}
      </button>
    </form>
  </ElDialog>
</template>

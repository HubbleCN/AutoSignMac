<script setup lang="ts">
import { ElMessage, ElMessageBox } from "element-plus";
import {
  Copy,
  ExternalLink,
  FileBadge,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Trash2,
  UserCheck,
} from "lucide-vue-next";
import {
  type ProvisioningProfile,
  deleteLocalProfile,
  openXcode,
} from "../api";
import { useDesktop } from "../composables/useDesktop";
import {
  certRemainingDays,
  copyText,
  date,
  dateWithYear,
  expiryColor,
  humanRemaining,
  shortSha1,
} from "../utils/format";

const { data, now, busy, syncing, sync, task, matchProfileApp } = useDesktop();

function launchXcode() {
  task(async () => {
    await openXcode();
    ElMessage.info("正在打开 Xcode…");
  });
}

function doDeleteLocalProfile(p: ProvisioningProfile) {
  task(async () => {
    await ElMessageBox.confirm(
      `确认删除本地缓存描述文件「${p.bundle_id}」（UUID: ${p.uuid.slice(0, 12)}…）？这仅删除 Mac 上 Xcode 的缓存文件，不影响手机上已安装的应用。`,
      "删除本地描述文件",
      { confirmButtonText: "删除", cancelButtonText: "取消" },
    );
    await deleteLocalProfile(p.uuid);
    await sync(true);
    ElMessage.success(`已删除本地描述文件「${p.bundle_id}」`);
  });
}
</script>

<template>
  <div class="stack" style="gap: 20px">
    <section>
      <div class="line heading">
        <div class="heading-left">
          <h2>本机钥匙串签名身份</h2>
          <span v-if="data.identities.length" class="count-pill">{{ data.identities.length }}</span>
        </div>
        <div class="heading-actions">
          <button class="secondary" @click="sync(true)" :disabled="syncing">
            <RefreshCw :class="{ spin: syncing }" />刷新凭证
          </button>
          <button class="primary" @click="launchXcode" :disabled="busy">
            <ExternalLink />打开 Xcode
          </button>
        </div>
      </div>

      <div class="alert-box good" style="margin-top: 0; margin-bottom: 14px; align-items: center">
        <ShieldCheck style="margin-top: 0" />
        <span>
          直接复用你在 Xcode（<code>Settings → Accounts</code>）中登录的官方会话：<b>零密码存储、零远程 Anisette、绝不自动撤销现有证书。</b>
        </span>
      </div>

      <div v-if="data.identities.length === 1" class="card identity-hero">
        <div class="line" v-for="id in data.identities" :key="id.sha1" style="flex-wrap: wrap">
          <div class="device-icon online"><UserCheck /></div>
          <div class="min0" style="flex: 1">
            <b style="font-size: 15.5px">{{ id.email_hint || id.common_name }}</b>
            <small style="margin-top: 2px">
              团队：{{ id.team_name || "Personal Team" }} · <span class="mono">{{ id.team_id || "—" }}</span>
            </small>
          </div>
          <span class="badge green">有效</span>
        </div>
        <div class="identity-metrics" v-for="id in data.identities" :key="id.sha1 + '-m'">
          <div class="metric-box">
            <span class="metric-label"><KeyRound />证书名称</span>
            <div class="metric-value" :title="id.common_name">{{ id.common_name }}</div>
            <small class="metric-sub">Apple Development 开发证书</small>
          </div>
          <div class="metric-box">
            <span class="metric-label"><ShieldCheck />证书到期</span>
            <div class="metric-value tabular">
              {{ id.cert_expires ? dateWithYear(id.cert_expires) : "—" }}
            </div>
            <small class="metric-sub tabular">
              {{ id.cert_expires ? certRemainingDays(id.cert_expires, now) : "长期有效" }}
            </small>
          </div>
          <div class="metric-box">
            <span class="metric-label"><FileBadge />SHA-1 指纹</span>
            <button
              type="button"
              class="copy-pill"
              :title="'点击复制完整 SHA-1：' + id.sha1"
              @click="copyText(id.sha1, 'SHA-1 指纹')"
            >
              <span>{{ shortSha1(id.sha1) }}</span>
              <Copy />
            </button>
            <small class="metric-sub">点击复制完整指纹</small>
          </div>
        </div>
      </div>

      <div v-else-if="data.identities.length > 1" class="card-grid">
        <div v-for="id in data.identities" :key="id.sha1" class="card pad">
          <div class="line">
            <div class="device-icon online"><UserCheck /></div>
            <div class="min0" style="flex: 1">
              <b>{{ id.email_hint || id.common_name }}</b>
              <small>团队：{{ id.team_name || "Personal Team" }} ({{ id.team_id || "—" }})</small>
            </div>
            <span class="badge green">有效</span>
          </div>

          <div style="margin-top: 12px">
            <div class="kv-row">
              <span class="kv-key"><KeyRound />证书名称</span>
              <span class="kv-val min0" style="font-size: 12px">{{ id.common_name }}</span>
            </div>
            <div class="kv-row">
              <span class="kv-key"><ShieldCheck />证书到期</span>
              <span class="kv-val tabular">
                {{ id.cert_expires ? dateWithYear(id.cert_expires) : "—" }}
                <small v-if="id.cert_expires" style="display: inline; margin-left: 6px">
                  {{ certRemainingDays(id.cert_expires, now) }}
                </small>
              </span>
            </div>
            <div class="kv-row">
              <span class="kv-key"><FileBadge />SHA-1 指纹</span>
              <button
                type="button"
                class="copy-pill"
                :title="'点击复制完整 SHA-1：' + id.sha1"
                @click="copyText(id.sha1, 'SHA-1 指纹')"
              >
                <span>{{ shortSha1(id.sha1) }}</span>
                <Copy />
              </button>
            </div>
          </div>
        </div>
      </div>

      <div class="card empty" v-else>
        <div class="empty-icon"><UserCheck /></div>
        <b>未在钥匙串中找到有效 Apple Development 证书</b>
        <p>请打开 Xcode → Settings → Accounts 登录 Apple ID，并点击 Manage Certificates 创建一张 Apple Development 证书。</p>
        <button class="primary" @click="launchXcode" :disabled="busy">
          <ExternalLink />打开 Xcode
        </button>
      </div>
    </section>

    <section>
      <div class="line heading">
        <div class="heading-left">
          <h2>Xcode 本地缓存描述文件</h2>
          <span v-if="data.profiles.length" class="count-pill">{{ data.profiles.length }}</span>
        </div>
      </div>

      <div v-if="data.profiles.length" class="card profile-list">
        <div v-for="p in data.profiles" :key="p.uuid" class="profile-row">
          <img
            v-if="matchProfileApp(p.bundle_id).iconUrl"
            :src="matchProfileApp(p.bundle_id).iconUrl!"
            :alt="matchProfileApp(p.bundle_id).appName || p.bundle_id"
            class="app-icon-img sm"
          />
          <div v-else class="profile-icon-fallback"><FileBadge /></div>
          <div class="min0" style="flex: 1">
            <div class="profile-title">
              <b class="mono" style="font-size: 13px">{{ p.bundle_id }}</b>
              <span v-if="matchProfileApp(p.bundle_id).appName" class="badge no-dot blue">
                {{ matchProfileApp(p.bundle_id).appName }}
              </span>
              <span v-if="matchProfileApp(p.bundle_id).isExtension" class="badge no-dot">
                扩展
              </span>
            </div>
            <div class="profile-meta">
              <span class="meta-chip mono">团队 {{ p.team_id }}</span>
              <span class="meta-chip tabular">{{ p.devices.length }} 台设备</span>
              <button
                type="button"
                class="text-btn mono"
                style="padding: 1px 4px; font-size: 11.5px; color: var(--mute)"
                :title="'点击复制完整 UUID：' + p.uuid"
                @click="copyText(p.uuid, '描述文件 UUID')"
              >
                {{ p.uuid.slice(0, 8) }}…{{ p.uuid.slice(-4) }}
              </button>
            </div>
          </div>
          <div class="profile-right">
            <div class="profile-expiry">
              <span class="badge no-dot" :class="expiryColor(p.expires, now, data.policy.hours)">
                {{ humanRemaining(p.expires, now) }}
              </span>
              <small class="tabular">到期 {{ date(p.expires) }}</small>
            </div>
            <span class="v-divider"></span>
            <button
              class="danger sm"
              @click="doDeleteLocalProfile(p)"
              :disabled="busy"
              title="删除本地缓存"
            >
              <Trash2 />删除
            </button>
          </div>
        </div>
      </div>
      <div v-else class="card empty" style="padding: 24px">
        <p>本地暂无缓存的 <code>.mobileprovision</code> 文件，首次签名部署时会自动通过 <code>xcodebuild</code> 申请。</p>
      </div>
    </section>
  </div>
</template>

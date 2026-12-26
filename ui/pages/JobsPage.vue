<script setup lang="ts">
import { ref, computed, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import {
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock3,
  History,
  LoaderCircle,
  Play,
  Trash2,
  TriangleAlert,
  XCircle,
} from "lucide-vue-next";
import {
  type JobRow,
  cancelJob,
  clearFinishedJobs,
  resumeJob,
} from "../api";
import { useDesktop } from "../composables/useDesktop";
import {
  ACTIVE_STATES,
  ATTENTION_STATES,
  STATES,
  date,
  isJobSpinning,
  jobTone,
} from "../utils/format";

const { data, page, now, busy, sync, task } = useDesktop();

const jobFilter = ref<"all" | "active" | "done" | "attention">("all");
const expandedJobs = ref<Record<number, boolean>>({});

const visibleCount = ref(80);
watch(jobFilter, () => { visibleCount.value = 80; });

function needsAttention(job: JobRow) {
  return job.state === "failed" || (job.ended === null && ATTENTION_STATES.has(job.state));
}

const jobCounts = computed(() => ({
  all: data.value.jobs.length,
  active: data.value.jobs.filter((j) => j.ended === null && ACTIVE_STATES.has(j.state)).length,
  done: data.value.jobs.filter((j) => j.state === "verified" || j.state === "cancelled").length,
  attention: data.value.jobs.filter(needsAttention).length,
}));

const filteredJobs = computed(() => {
  const list = data.value.jobs;
  if (jobFilter.value === "active") {
    return list.filter((j) => j.ended === null && ACTIVE_STATES.has(j.state));
  }
  if (jobFilter.value === "done") {
    return list.filter((j) => j.state === "verified" || j.state === "cancelled");
  }
  if (jobFilter.value === "attention") {
    return list.filter(needsAttention);
  }
  return list;
});

const eventsByJob = computed(() => {
  const groups = new Map<number, typeof data.value.events>();
  for (const event of [...data.value.events].reverse()) {
    const group = groups.get(event.job_id);
    if (group) group.push(event);
    else groups.set(event.job_id, [event]);
  }
  return groups;
});

function jobEvents(jobId: number) {
  return eventsByJob.value.get(jobId) ?? [];
}

function isJobExpanded(job: JobRow) {
  if (job.id in expandedJobs.value) return expandedJobs.value[job.id];
  return job.ended === null || needsAttention(job);
}

function toggleJobExpand(job: JobRow) {
  expandedJobs.value[job.id] = !isJobExpanded(job);
}

function doResumeJob(job: JobRow) {
  task(async () => {
    await resumeJob(job.id);
    await sync();
    ElMessage.success("任务已恢复执行");
  });
}

function doCancelJob(job: JobRow) {
  task(async () => {
    await cancelJob(job.id);
    await sync();
    ElMessage.success("任务已取消");
  });
}

function doClearFinishedJobs() {
  const finishedCount = data.value.jobs.filter((j) => j.ended !== null).length;
  task(async () => {
    await ElMessageBox.confirm(
      `确认清空所有已结束的历史任务记录（共 ${finishedCount} 条）？此操作不影响托管应用。`,
      "清理历史任务",
      { confirmButtonText: "清空", cancelButtonText: "取消" },
    );
    const n = await clearFinishedJobs();
    await sync();
    ElMessage.success(`已清理 ${n} 条历史记录`);
  });
}
</script>

<template>
  <section>
    <div class="line heading">
      <div class="heading-left">
        <h2>任务中心</h2>
        <span v-if="data.jobs.length" class="count-pill">{{ data.jobs.length }}</span>
      </div>
    </div>

    <div v-if="data.jobs.length" class="toolbar">
      <div class="filter-tabs" role="tablist">
        <button :class="{ active: jobFilter === 'all' }" @click="jobFilter = 'all'">
          全部 <span class="filter-count">{{ jobCounts.all }}</span>
        </button>
        <button :class="{ active: jobFilter === 'active' }" @click="jobFilter = 'active'">
          进行中 <span class="filter-count">{{ jobCounts.active }}</span>
        </button>
        <button :class="{ active: jobFilter === 'done' }" @click="jobFilter = 'done'">
          已完成 <span class="filter-count">{{ jobCounts.done }}</span>
        </button>
        <button :class="{ active: jobFilter === 'attention' }" @click="jobFilter = 'attention'">
          异常/暂停 <span class="filter-count">{{ jobCounts.attention }}</span>
        </button>
      </div>
      <div class="spacer"></div>
      <button
        v-if="data.jobs.some((j) => j.ended !== null)"
        class="secondary sm"
        :disabled="busy"
        @click="doClearFinishedJobs"
      >
        <Trash2 />清理已结束
      </button>
    </div>

    <div v-if="!data.jobs.length" class="card empty">
      <div class="empty-icon"><History /></div>
      <b>暂无签名或续签记录</b>
      <p>前往「应用管理」部署 IPA 或 Xcode 工程后，每一步编译、签名、安装与核验日志都会记录在这里。</p>
      <button class="secondary" @click="page = 3">前往应用管理</button>
    </div>
    <div v-else-if="!filteredJobs.length" class="card empty">
      <p>当前筛选条件下没有任务记录。</p>
      <button class="secondary" @click="jobFilter = 'all'">查看全部任务</button>
    </div>
    <div v-else class="stack">
      <article v-for="job in filteredJobs.slice(0, visibleCount)" :key="job.id" class="card job-card">
        <div class="job-head">
          <LoaderCircle v-if="isJobSpinning(job.state)" class="blue spin" />
          <CheckCircle2 v-else-if="job.state === 'verified'" class="green" />
          <Ban v-else-if="job.state === 'cancelled'" class="gray" />
          <TriangleAlert v-else :class="jobTone(job.state)" />
          <b class="min0">{{ job.name }}</b>
          <span class="badge" :class="jobTone(job.state)">
            {{ STATES[job.state] || job.state }}
          </span>
          <div class="spacer"></div>
          <small class="mono">#{{ job.id }}</small>
        </div>
        <p class="job-reason">{{ job.reason || "等待调度执行" }}</p>
        <div class="line foot">
          <Clock3 />
          <span class="tabular">
            {{ date(job.created) }} → {{ date(job.ended) }} · 重试 {{ job.attempts }} 次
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
          </span>
          <div class="spacer"></div>
          <button
            v-if="jobEvents(job.id).length"
            class="secondary sm"
            @click="toggleJobExpand(job)"
          >
            <ChevronUp v-if="isJobExpanded(job)" />
            <ChevronDown v-else />
            {{ isJobExpanded(job) ? "收起过程" : `查看过程 (${jobEvents(job.id).length})` }}
          </button>
          <button
            v-if="job.ended === null && ['paused', 'auth', 'offline', 'locked', 'retry'].includes(job.state)"
            class="secondary sm"
            @click="doResumeJob(job)"
            :disabled="busy"
          >
            <Play />恢复重试
          </button>
          <button
            v-if="job.ended === null"
            class="danger sm"
            @click="doCancelJob(job)"
            :disabled="busy"
          >
            <XCircle />取消
          </button>
        </div>

        <div v-if="isJobExpanded(job) && jobEvents(job.id).length" class="timeline">
          <div v-for="ev in jobEvents(job.id)" :key="ev.id" class="tl-item">
            <span class="tl-dot" :class="jobTone(ev.state)"></span>
            <span class="tl-time mono" style="color: var(--mute)">{{ date(ev.ts) }}</span>
            <span class="tl-badge badge no-dot" :class="jobTone(ev.state)">
              {{ STATES[ev.state] || ev.state }}
            </span>
            <span class="tl-reason min0" style="color: var(--text-secondary)">
              {{ ev.reason || "—" }}
            </span>
          </div>
        </div>
      </article>
      <button v-if="filteredJobs.length > visibleCount" class="secondary" @click="visibleCount += 80">
        加载更多任务（剩余 {{ filteredJobs.length - visibleCount }} 条）
      </button>
    </div>
  </section>
</template>

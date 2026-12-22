<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { api, ApiError, mutate } from '../api'
import AgentEvidence from './AgentEvidence.vue'
import type { Candidate, CandidateOrigin, Reference } from './agent-contracts'

type Decision = 'USED' | 'EDITED' | 'DISMISSED'
interface Job {
  id: number; sourceVersion: number; status: string; failureCode: string | null
  outcome: { model: string; candidates: Candidate[]; conflicts: { reason: string; references: Reference[] }[] } | null
  decisions: Record<number, Decision> | null
}

const props = defineProps<{ episodeId: number; sourceVersion: number; reviewOnly?: boolean; activeOrigin?: CandidateOrigin }>()
const emit = defineEmits<{ use: [candidate: Candidate, origin: CandidateOrigin] }>()
const jobs = ref<Job[]>([])
const running = computed(() => jobs.value.some(job => ['QUEUED', 'RUNNING'].includes(job.status)))
const enabled = ref<boolean>()
const busy = ref(false)
const error = ref('')
const reasons = ref<Record<number, string>>({})
let refreshTimer: ReturnType<typeof setTimeout> | undefined
let requestVersion = 0
let selectionVersion = 0

const statusNames: Record<string, string> = { QUEUED: '已排队', RUNNING: '正在提取', READY: '可查看候选', NO_ACTION: '未提取到随访事项', CONFLICT: '资料冲突', RESOLVED: '误报已解除', FAILED: '生成失败', STALE: '资料已更新' }
const decisionNames = { USED: '原样采用', EDITED: '修改后采用', DISMISSED: '明确不采用', ACTIVE: '已填入，待保存', OPEN: '待核对' }
const failures: Record<string, string> = {
  MODEL_DISABLED: '当前环境已关闭 Agent。', MODEL_KEY_UNAVAILABLE: '本机 Agent 尚未安装密钥。', MODEL_AUTHENTICATION_FAILED: '模型凭据未通过认证。',
  MODEL_PERMISSION_DENIED: '模型调用权限不足。', MODEL_UNAVAILABLE: '当前项目无法访问配置的模型。',
  MODEL_TIMEOUT: '模型响应超时。', MODEL_SOURCE_MISMATCH: '候选内容无法定位到原文。',
  MODEL_DATE_MISMATCH: '候选日期与引用不符。', MODEL_INVALID_OUTPUT: '模型返回格式无效。',
  MODEL_NO_USABLE_OUTPUT: '模型拒答或未完成响应。', MODEL_QUOTA_OR_RATE_LIMIT: '模型请求达到配额或速率限制。',
  MODEL_INTERRUPTED: '模型生成中断。', SOURCE_TOO_LARGE: '本次授权资料文本过长。',
}

function decision(job: Job, index: number) {
  const saved = job.decisions?.[index]
  if (saved === 'USED' || saved === 'EDITED') return saved
  if (props.activeOrigin?.jobId === job.id && props.activeOrigin.candidateIndex === index) return 'ACTIVE'
  return saved ?? 'OPEN'
}

function processed(job: Job) {
  return job.outcome?.candidates.filter((_, index) => !['OPEN', 'ACTIVE'].includes(decision(job, index))).length ?? 0
}

async function refresh() {
  const episodeId = props.episodeId
  const generation = ++requestVersion
  clearTimeout(refreshTimer)
  error.value = ''
  try {
    const snapshot = await api<{ enabled: boolean; jobs: Job[] }>(`/episodes/${episodeId}/agent-jobs`)
    if (generation !== requestVersion) return
    enabled.value = snapshot.enabled
    jobs.value = props.reviewOnly ? snapshot.jobs.filter((item) => ['CONFLICT', 'RESOLVED'].includes(item.status)) : snapshot.jobs
    if (snapshot.enabled && snapshot.jobs.some((item) => ['QUEUED', 'RUNNING'].includes(item.status))) {
      refreshTimer = setTimeout(refresh, 1500)
    }
  } catch (failure) {
    if (generation !== requestVersion) return
    jobs.value = []
    error.value = (failure as Error).message
  }
}

async function update(path: string, body?: unknown) {
  const selection = selectionVersion
  busy.value = true
  error.value = ''
  try {
    await mutate(path, body)
    if (selection === selectionVersion) await refresh()
  } catch (failure) {
    if (selection !== selectionVersion) return
    if (failure instanceof ApiError && failure.status === 409) await refresh()
    if (selection === selectionVersion) error.value = (failure as Error).message
  } finally {
    if (selection === selectionVersion) busy.value = false
  }
}

watch(() => [props.episodeId, props.sourceVersion, props.reviewOnly], () => {
  selectionVersion++
  busy.value = false
  jobs.value = []
  enabled.value = undefined
  reasons.value = {}
  error.value = ''
  void refresh()
}, { immediate: true })
onBeforeUnmount(() => { selectionVersion++; requestVersion++; clearTimeout(refreshTimer) })
defineExpose({ refresh })
</script>

<template>
  <section v-if="!reviewOnly || jobs.length || error" class="agent-review" :aria-label="reviewOnly ? '资料冲突核实' : 'Agent 草稿候选'">
    <header class="review-heading">
      <h3>{{ reviewOnly ? '资料冲突核实' : 'Agent 草稿候选' }}</h3>
      <button v-if="!reviewOnly && enabled" type="button" class="extract" :disabled="busy || running"
        @click="update(`/episodes/${episodeId}/agent-jobs`)">从当前资料提取</button>
    </header>
    <div v-if="error" class="error" role="alert">
      <p>{{ error }}</p>
      <button type="button" class="secondary" :disabled="busy" @click="refresh">重新读取</button>
    </div>
    <p v-else-if="enabled === undefined" class="hint" role="status">正在读取候选…</p>
    <p v-else-if="!reviewOnly && !enabled" class="hint">当前环境已关闭 Agent，可以手工填写草稿。</p>
    <p v-else-if="!jobs.length" class="hint">提取后可逐条核对原文，也可以直接手工填写草稿。</p>
    <details v-for="(job, position) in jobs" :key="job.id" :open="position === 0"
      class="extraction" :class="{ conflict: job.status === 'CONFLICT' }">
      <summary>
        <strong>{{ statusNames[job.status] }}</strong>
        <span class="job-meta">资料版本 {{ job.sourceVersion }}<template v-if="job.outcome"> · {{ job.outcome.model }}</template></span>
      </summary>
      <p v-if="job.status === 'FAILED'" class="error">{{ failures[job.failureCode ?? ''] ?? '本次未能完成提取。' }} 可以继续手工填写草稿。</p>
      <p v-else-if="job.status === 'STALE'" class="hint">请从当前资料重新提取。</p>
      <p v-else-if="job.status === 'NO_ACTION'" class="hint">请核对资料，如有遗漏可手工补录。</p>
      <p v-else-if="job.status === 'QUEUED' || job.status === 'RUNNING'" class="hint" role="status">结果将自动更新，可先手工填写草稿。</p>
      <div v-for="(conflict, index) in job.outcome?.conflicts" :key="index" class="discrepancy">
        <h4>{{ conflict.reason }}</h4>
        <AgentEvidence :episode-id="episodeId" :references="conflict.references" conflict />
      </div>
      <template v-if="job.status === 'CONFLICT'">
        <p class="hint">请核实引用的原文。资料有误时由随访人员更正，模型误报由审核医生解除。</p>
        <form v-if="reviewOnly" class="field-grid" @submit.prevent="update('/agent-jobs/' + job.id + '/resolve-conflict', { reason: reasons[job.id] })">
          <label>误报处理依据<textarea v-model.trim="reasons[job.id]" maxlength="2000" required /></label>
          <button type="submit" :disabled="busy">解除误报</button>
        </form>
      </template>
      <template v-if="job.status === 'READY' && job.outcome">
        <div class="progress">
          <span aria-live="polite">已处理 {{ processed(job) }} / {{ job.outcome.candidates.length }}</span>
          <progress :value="processed(job)" :max="job.outcome.candidates.length" aria-label="候选处理进度" />
        </div>
        <p class="hint">逐份核对原文，遗漏事项可手工补录。</p>
        <article v-for="(candidate, index) in job.outcome.candidates" :key="index"
          :data-candidate-index="index" class="candidate" :aria-label="'候选 ' + (index + 1)">
          <header>
            <span class="kind">{{ index + 1 }} · {{ candidate.kind === 'REVISIT' ? '复诊' : '待出检查结果' }}</span>
            <span class="state" :data-state="decision(job, index)">{{ decisionNames[decision(job, index)] }}</span>
          </header>
          <h4>{{ candidate.title }}</h4>
          <p class="date" v-if="candidate.dueDate">建议日期 <time :datetime="candidate.dueDate">{{ candidate.dueDate }}</time></p>
          <p class="date missing" v-else>原文未明确日期</p>
          <p class="preserve-lines">{{ candidate.instructions }}</p>
          <AgentEvidence :episode-id="episodeId" :references="candidate.references" />
          <div v-if="!reviewOnly && ['OPEN', 'DISMISSED'].includes(decision(job, index))" class="row-actions">
            <button type="button" :disabled="busy" @click="emit('use', candidate, { jobId: job.id, candidateIndex: index })">
              {{ job.decisions?.[index] === 'DISMISSED' ? '重新填入草稿' : '填入草稿' }}
            </button>
            <button v-if="!job.decisions?.[index]" type="button" class="secondary" :disabled="busy"
              @click="update(`/episodes/${episodeId}/agent-candidate-dismissals`, { jobId: job.id, candidateIndex: index })">不采用</button>
          </div>
        </article>
      </template>
    </details>
  </section>
</template>

<style scoped>
.agent-review {
  min-width: 0; background: white; color: var(--ink); padding: clamp(.85rem, 1.5vw, 1.25rem);
  overflow-wrap: anywhere; --divider: #d2e0d9; --amber: #805311;
  border: 1px solid var(--divider); border-radius: .65rem;
}
.review-heading, .candidate header, .progress {
  display: flex; justify-content: space-between; align-items: center; gap: .5rem; flex-wrap: wrap;
}
h3, h4 { margin: 0; color: var(--forest); line-height: 1.45; text-wrap: pretty; }
h3 { font-size: 1.15rem; }
h4 { font-size: 1.08rem; }
.extract { padding-inline: .72rem; font-size: .93rem; }
.hint, .error { font-size: .94rem; margin: .65rem 0 0; }
.hint, .job-meta, .date { color: var(--muted); }
.agent-review .extraction { margin: 1rem 0 0; border-top: 1px solid var(--divider); }
summary { padding: .75rem 0; cursor: pointer; color: var(--accent); }
summary:hover { color: var(--accent-hover); }
.job-meta { margin-left: .55rem; font-size: .85rem; font-weight: 400; }
.progress { color: var(--forest); font-size: .9rem; font-weight: 600; font-variant-numeric: tabular-nums; gap: 1rem; }
progress { flex: 1; min-width: 4rem; width: 0; accent-color: var(--accent); height: .4rem; border: 0; border-radius: .2rem; overflow: hidden; }
progress::-webkit-progress-bar { background: #e4ede8; }
progress::-webkit-progress-value { background: var(--accent); }
.discrepancy + .discrepancy { margin-top: 1rem; }
.conflict summary, .conflict h4, .missing { color: var(--amber); }
.conflict textarea { min-width: 0; }
.candidate { margin-top: 1rem; padding-top: 1rem; border-top: 1px solid var(--divider); }
.candidate header { margin-bottom: .55rem; font-size: .88rem; font-weight: 600; }
.kind { color: var(--accent); }
.state { padding: .15rem .52rem; color: #11624f; background: #e4f5ee; border-radius: 3px; }
.state[data-state="OPEN"], .state[data-state="DISMISSED"] { color: var(--muted); background: #f0f3f1; }
.state[data-state="ACTIVE"] { color: white; background: var(--accent); }
.date { margin: .4rem 0 .5rem; font-size: .92rem; }
time { color: var(--forest); font-variant-numeric: tabular-nums; font-weight: 600; margin-left: .28rem; }
.candidate .row-actions { margin-top: .8rem; }
</style>

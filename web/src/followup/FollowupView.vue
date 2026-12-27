<script setup lang="ts">
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { api, mutate, type Actor } from '../api'
import { appointmentStates, noRevisitSlots, revisitQuery, type RevisitFilters, type RevisitSlotPage, type Schedule, type Slot } from '../appointments'
import RevisitSlotFilters from '../revisit/RevisitSlotFilters.vue'
import { feedbackKinds, followupStates, requestOutcomes, type CareEpisode, type Directory, type DocumentVersion, type Followup, type HandoffAssignee, type Revisit, type Source } from './domain'
import { fromShanghaiInput, shanghaiTime } from '../time'
import AgentSuggestions from './AgentSuggestions.vue'
import type { Candidate, CandidateOrigin } from './agent-contracts'
import FollowupRequests from './FollowupRequests.vue'
import FollowupHandoffs from './FollowupHandoffs.vue'
import FollowupTaskList from './FollowupTaskList.vue'
import AgentAdoptionReview from './AgentAdoptionReview.vue'
import RevisionReview from './RevisionReview.vue'
import SourceCitations from './SourceCitations.vue'
import FollowupDraftForm, { type FollowupDraft } from './FollowupDraftForm.vue'

const props = defineProps<{ actor: Actor; refreshVersion: number; taskId?: number; requestId?: number; episodeTarget?: number; revisitAppointmentId?: number; progressTarget?: boolean; handoffId?: number }>()
const emit = defineEmits<{ booked: []; changed: [] }>()
const patient = props.actor.roles.includes('PATIENT')
const followup = props.actor.roles.includes('FOLLOWUP')
const reviewer = props.actor.roles.includes('REVIEWER')
const episodes = ref<CareEpisode[]>([])
const episodeCursor = ref<number | null>(null)
const loadingEpisodes = ref(false)
const linkedEpisode = ref<CareEpisode>()
let episodeLoad = 0
const directory = ref<Directory>({ reviewers: [], owners: [], departments: [], syntheticDischarges: false, pdfEnabled: false })
const departments = ref<Schedule['departments']>([])
const episodeId = ref(0)
const documents = ref<DocumentVersion[]>([])
const sources = ref<Source[]>([])
const detail = ref<Followup>()
const editing = ref<number>()
const agentOrigin = ref<CandidateOrigin>()
const draftForm = ref<InstanceType<typeof FollowupDraftForm>>()
const agentSuggestions = ref<InstanceType<typeof AgentSuggestions>>()
const listVersion = ref(0)
const handoffAssignees = ref<HandoffAssignee[]>()
const handoffAssignee = ref<number>()
const error = ref('')
const notice = ref('')
const bookingError = ref('')
const bookingNotice = ref('')
const busy = ref(false)
const discharge = ref({ patientReference: '', patientName: '', departmentId: 0, reference: '', careDate: '' })
const doc = ref({ documentId: 0, title: '', text: '' })
const selectedFile = ref<File>()
const fileKey = ref(0)
const visits = ref<Revisit[]>([])
const slots = ref<Slot[]>([])
const nextSlot = ref<number | null>(null)
const availability = ref<RevisitSlotPage['availability']>()
interface RevisitWatch { id: number | null; status: 'WAITING' | 'NOTIFIED' | 'CANCELLED' | 'NONE' }
const slotWatch = ref<RevisitWatch>()
const filters = ref<RevisitFilters>({})
let taskLoad = 0
const revisitSlot = ref(0)
function blankDraft(reviewerId: number): FollowupDraft {
  return { reviewerId, kind: 'REVISIT', title: '', instructions: '', dueAt: '',
    revisitFrom: '', revisitTo: '', revisitDepartmentId: 0, segmentIds: [], manualReference: '' }
}
const draft = ref(blankDraft(0))
function clearDraft() {
  agentOrigin.value = undefined
  draft.value = blankDraft(draft.value.reviewerId)
}
function blankAction(name = '') {
  return { name, note: '', newOwnerId: 0, closureReason: 'UNREACHABLE', encounterId: 0 }
}
const action = ref(blankAction())

function clearTask() {
  if (editing.value) clearDraft()
  editing.value = undefined
  detail.value = undefined
  action.value = blankAction()
}
const currentDocuments = computed(() => documents.value.filter((row, index, rows) => rows.findIndex((item) => item.id === row.id) === index))
const drafting = computed(() => !!detail.value && ['DRAFT', 'IN_REVIEW', 'APPROVED'].includes(detail.value.status))
const active = computed(() => !!detail.value && ['DISPATCHED', 'PATIENT_REPLIED'].includes(detail.value.status))
const canEdit = computed(() => !!detail.value && ['DRAFT', 'APPROVED'].includes(detail.value.status) && detail.value.ownerId === props.actor.id)
const canManage = computed(() => !!detail.value && !['VERIFIED', 'CLOSED'].includes(detail.value.status) && detail.value.ownerId === props.actor.id)
const canReview = computed(() => !!detail.value && reviewer && detail.value.reviewerId === props.actor.id)
const canStartHandoff = computed(() => !!detail.value && followup && canManage.value && active.value && !detail.value.needsReview
  && props.actor.departmentIds.includes(detail.value.ownerDepartmentId))
const crossDepartmentOwner = computed(() => !!detail.value && followup && detail.value.ownerId === props.actor.id
  && detail.value.ownerDepartmentId !== detail.value.departmentId)
const crossDepartmentEditing = computed(() => !!editing.value && crossDepartmentOwner.value)
const selectedEpisode = computed(() => episodes.value.find(item => item.id === episodeId.value)
  ?? (linkedEpisode.value?.id === episodeId.value ? linkedEpisode.value : undefined))
const episodeChoices = computed(() => selectedEpisode.value && !episodes.value.includes(selectedEpisode.value)
  ? [selectedEpisode.value, ...episodes.value] : episodes.value)
const sourceVersion = computed(() => selectedEpisode.value?.sourceVersion ?? 0)
const selectedReply = computed(() => patient && props.taskId === detail.value?.id && props.requestId
  ? detail.value?.requests.find(item => item.id === props.requestId && item.category === 'REVISIT_ASSISTANCE' && item.publicReply)
  : undefined)
const changeVisit = computed(() => {
  const assistance = detail.value?.requests.find(item => item.category === 'REVISIT_ASSISTANCE' && item.status !== 'RESOLVED')
  const originalId = (props.taskId === detail.value?.id ? props.revisitAppointmentId : undefined)
    ?? selectedReply.value?.appointmentId ?? assistance?.appointmentId
  return visits.value.find(item => item.status === 'STOPPED'
    || (item.status === 'BOOKED' && Date.now() < Date.parse(item.bookingChangesCloseAt)
      && (item.needsReschedule || item.appointmentId === originalId)))
})
const hasVisit = computed(() => visits.value.some((item) =>
  ['BOOKED', 'CHECKED_IN', 'IN_CONSULT', 'COMPLETED', 'STOPPED'].includes(item.status)))
const kindLocked = computed(() => !!editing.value && hasVisit.value)
const revisitPlanning = computed(() => patient && detail.value?.kind === 'REVISIT' && active.value && (!hasVisit.value || !!changeVisit.value))
const canAsk = computed(() => patient && revisitPlanning.value && (availability.value === 'FULL' || availability.value === 'NOT_RELEASED'))

async function refresh(initial = false) {
  if (!initial) listVersion.value++
  if (!patient) {
    const [, choices, schedule] = await Promise.all([
      loadEpisodes(), api<Directory>('/care-directory'),
      followup ? api<Schedule>('/schedule') : null,
    ])
    directory.value = choices
    if (schedule) departments.value = schedule.departments
    draft.value.reviewerId ||= choices.reviewers[0]?.id ?? 0
    discharge.value.departmentId ||= choices.departments[0]?.id ?? 0
  }
}

async function loadEpisodes(afterId?: number) {
  const load = ++episodeLoad
  loadingEpisodes.value = true
  try {
    const page = await api<{ episodes: CareEpisode[]; nextCursor: number | null }>(
      '/episodes/page' + (afterId ? '?afterId=' + afterId : ''))
    if (load !== episodeLoad) return
    episodes.value = afterId ? [...episodes.value, ...page.episodes] : page.episodes
    episodeCursor.value = page.nextCursor
    if (episodeId.value && !afterId && !episodes.value.some(item => item.id === episodeId.value)) {
      const item = await api<CareEpisode>(`/episodes/${episodeId.value}`)
      if (load === episodeLoad && episodeId.value === item.id) linkedEpisode.value = item
    }
  } catch (failure) {
    if (load === episodeLoad) error.value = (failure as Error).message
  } finally {
    if (load === episodeLoad) loadingEpisodes.value = false
  }
}

async function run(write: () => Promise<unknown>, message: string) {
  error.value = ''
  notice.value = ''
  busy.value = true
  try { await write(); notice.value = message; await refresh(); emit('changed') }
  catch (failure) { error.value = (failure as Error).message }
  finally { busy.value = false }
}

async function chooseEpisode(id: number) {
  if (episodeId.value !== id) {
    clearDraft()
    notice.value = ''
    doc.value = { documentId: 0, title: '', text: '' }
    selectedFile.value = undefined
    fileKey.value++
    documents.value = []
    sources.value = []
  }
  episodeId.value = id
  if (!id) return
  try {
    const [files, snippets, record] = await Promise.all([
      api<DocumentVersion[]>(`/episodes/${id}/documents`), api<Source[]>(`/episodes/${id}/segments`),
      selectedEpisode.value ?? api<CareEpisode>(`/episodes/${id}`),
    ])
    if (episodeId.value !== id) return
    linkedEpisode.value = record
    documents.value = files
    sources.value = snippets
  } catch (failure) {
    if (episodeId.value === id) error.value = (failure as Error).message
  }
}

function selectEpisode(id: number) {
  editing.value = undefined
  return chooseEpisode(id)
}

function addEpisode() {
  return run(async () => {
    const created = await mutate<{ id: number }>('/episodes', discharge.value)
    discharge.value.patientReference = ''
    discharge.value.patientName = ''
    discharge.value.reference = ''
    await selectEpisode(created.id)
  }, '出院记录已登记。')
}

function addDocument() {
  return run(async () => {
    const path = `/episodes/${episodeId.value}/documents`
    if (selectedFile.value) {
      const body = new FormData()
      body.set('title', doc.value.title || selectedFile.value.name)
      if (doc.value.documentId) body.set('documentId', String(doc.value.documentId))
      body.set('file', selectedFile.value)
      await mutate(path, body)
    } else {
      await mutate(path, { ...doc.value, documentId: doc.value.documentId || null })
    }
    doc.value = { documentId: 0, title: '', text: '' }
    selectedFile.value = undefined
    fileKey.value++
    await chooseEpisode(episodeId.value)
    if (detail.value) detail.value = await api<Followup>(`/followups/${detail.value.id}`)
  }, '资料版本已保存。')
}

async function loadRevisitSlots(afterId?: number) {
  const id = detail.value?.id
  if (!id) return
  const query = revisitQuery(changeVisit.value?.appointmentId, filters.value, afterId)
  const page = await api<RevisitSlotPage>(`/followups/${id}/revisit-slots?${query}`)
  if (detail.value?.id !== id) return
  slots.value = afterId ? [...slots.value, ...page.slots] : page.slots
  nextSlot.value = page.nextCursor
  if (!afterId || !slots.value.length) availability.value = page.availability
  if (!afterId) revisitSlot.value = slots.value[0]?.id ?? 0
}

async function applyRevisitFilters(value: RevisitFilters) {
  filters.value = value
  bookingError.value = ''
  try { await loadRevisitSlots() }
  catch (failure) { bookingError.value = (failure as Error).message }
}

async function showTask(id: number) {
  const load = ++taskLoad
  error.value = ''
  if (detail.value?.id !== id) {
    clearTask()
    bookingError.value = ''
    bookingNotice.value = ''
    filters.value = {}
  } else {
    action.value = blankAction()
  }
  handoffAssignees.value = undefined
  availability.value = undefined
  slotWatch.value = undefined
  slots.value = []
  nextSlot.value = null
  try {
    const [current, related] = await Promise.all([
      api<Followup>(`/followups/${id}`), api<Revisit[]>(`/followups/${id}/appointments`),
    ])
    if (load !== taskLoad) return false
    detail.value = current
    visits.value = related
    if (revisitPlanning.value) {
      const [, state] = await Promise.all([loadRevisitSlots(), api<RevisitWatch>(`/followups/${id}/revisit-watch`)])
      if (load === taskLoad) slotWatch.value = state
    }
    return load === taskLoad
  } catch (failure) {
    if (load === taskLoad) {
      clearTask()
      error.value = (failure as Error).message
    }
    return false
  }
}

async function edit(item: Followup) {
  agentOrigin.value = undefined
  if (crossDepartmentOwner.value) {
    await chooseEpisode(0)
    try {
      const snippets = await api<Source[]>(`/followups/${item.id}/handoff-sources`)
      if (detail.value?.id !== item.id) return
      sources.value = snippets
    } catch (failure) {
      error.value = (failure as Error).message
      return
    }
  } else {
    await chooseEpisode(item.episodeId)
    if (detail.value?.id !== item.id || episodeId.value !== item.episodeId) return
  }
  editing.value = item.id
  const shanghaiDate = new Date(new Date(item.dueAt).getTime() + 8 * 3_600_000)
  draft.value = { reviewerId: item.reviewerId, kind: item.kind, title: item.title,
    instructions: item.instructions ?? '', dueAt: shanghaiDate.toISOString().slice(0, 16),
    revisitFrom: item.revisitFrom ?? '', revisitTo: item.revisitTo ?? '',
    revisitDepartmentId: item.revisitDepartmentId ?? 0,
    segmentIds: item.sources.map((source) => source.id).filter((id) => sources.value.some((source) => source.id === id)),
    manualReference: item.manualReference ?? '' }
  await nextTick()
  draftForm.value?.focusForm()
}

async function chooseHandoffAssignee() {
  const item = detail.value
  if (!item) return
  action.value = blankAction('HANDOFF')
  error.value = ''
  handoffAssignees.value = undefined
  handoffAssignee.value = undefined
  try {
    const choices = await api<HandoffAssignee[]>(`/followups/${item.id}/handoff-assignees`)
    if (detail.value?.id === item.id && action.value.name === 'HANDOFF') handoffAssignees.value = choices
  } catch (failure) {
    if (detail.value?.id === item.id && action.value.name === 'HANDOFF') {
      action.value.name = ''
      error.value = (failure as Error).message
    }
  }
}

function startHandoff() {
  const item = detail.value
  const choice = handoffAssignee.value === undefined ? undefined : handoffAssignees.value?.[handoffAssignee.value]
  if (!item || !choice) return
  return run(async () => {
    await mutate(`/followups/${item.id}/handoffs`, {
      version: item.version, departmentId: choice.departmentId, recipientId: choice.id,
    })
    action.value.name = ''
  }, '交接已发起。对方确认接手前，请继续跟进随访。')
}

function saveDraft() {
  return run(async () => {
    const isRevisit = draft.value.kind === 'REVISIT'
    const data = { kind: draft.value.kind, title: draft.value.title, instructions: draft.value.instructions,
      dueAt: fromShanghaiInput(draft.value.dueAt), segmentIds: draft.value.segmentIds,
      manualReference: draft.value.manualReference || null,
      revisitFrom: isRevisit ? draft.value.revisitFrom : null,
      revisitTo: isRevisit ? draft.value.revisitTo : null,
      revisitDepartmentId: isRevisit ? draft.value.revisitDepartmentId : null }
    const editingId = editing.value
    if (editingId) {
      if (detail.value?.id !== editingId) throw new Error('请重新打开要编辑的随访。')
      await mutate(`/followups/${editingId}/draft`, { version: detail.value.version, draft: data, agentOrigin: agentOrigin.value })
      if (editing.value !== editingId) return
      await showTask(editingId)
      if (editing.value !== editingId) return
      editing.value = undefined
    } else {
      const result = await mutate<{ id: number }>('/followups', { episodeId: episodeId.value, reviewerId: draft.value.reviewerId, draft: data, agentOrigin: agentOrigin.value })
      await showTask(result.id)
    }
    const usedCandidate = !!agentOrigin.value
    clearDraft()
    if (usedCandidate) await agentSuggestions.value?.refresh()
    await nextTick()
    document.getElementById('followup-target')?.focus()
  }, '草稿已保存。')
}

async function adopt(candidate: Candidate, origin: CandidateOrigin) {
  if (kindLocked.value && candidate.kind !== detail.value?.kind) {
    error.value = '该随访已关联有效的复诊预约，不能采用其他类型的候选。'
    return
  }
  const previous = draft.value
  if ((previous.title || previous.instructions || previous.segmentIds.length || previous.manualReference ||
      previous.dueAt || previous.revisitDepartmentId || previous.revisitFrom || previous.revisitTo) &&
      !window.confirm('当前草稿已有内容，填入候选将替换安排和出处。继续吗？')) return
  error.value = ''
  agentOrigin.value = origin
  const isRevisit = candidate.kind === 'REVISIT'
  draft.value = { reviewerId: previous.reviewerId, kind: candidate.kind, title: candidate.title,
    instructions: candidate.instructions,
    dueAt: !isRevisit && candidate.dueDate ? candidate.dueDate + 'T17:00' : '',
    revisitFrom: isRevisit ? candidate.dueDate ?? '' : '', revisitTo: isRevisit ? candidate.dueDate ?? '' : '',
    revisitDepartmentId: 0,
    segmentIds: [...new Set(candidate.references.map((item) => item.segmentId))], manualReference: '' }
  await nextTick()
  draftForm.value?.focusForm()
}

function apply(name: string) {
  const item = detail.value
  if (!item) return
  return run(async () => {
    await mutate(`/followups/${item.id}/actions`, { action: name, version: item.version, note: name === action.value.name ? action.value.note : null,
      newOwnerId: name === 'TRANSFER' ? action.value.newOwnerId || null : null,
      closureReason: name === 'CLOSE' ? action.value.closureReason : null,
      encounterId: name === 'VERIFY' ? action.value.encounterId || null : null })
    action.value.note = ''
    if (name === 'TRANSFER') {
      if (episodeId.value === item.episodeId) await selectEpisode(0)
      detail.value = undefined
    }
    else await showTask(item.id)
  }, '随访已更新。')
}

function bookRevisit(id: number) {
  return run(async () => {
    await mutate(`/followups/${id}/appointments`, { slotId: revisitSlot.value }, { 'Idempotency-Key': crypto.randomUUID() })
    await showTask(id)
    emit('booked')
  }, '复诊预约已关联到此随访。')
}

async function toggleSlotWatch(id: number) {
  busy.value = true
  bookingError.value = ''
  const path = `/followups/${id}/revisit-watch`
  try {
    if (slotWatch.value?.status === 'WAITING') {
      await mutate(path + '/cancel')
      slotWatch.value = { id: null, status: 'CANCELLED' }
    } else {
      slotWatch.value = await mutate<RevisitWatch>(path, { appointmentId: changeVisit.value?.appointmentId })
    }
  } catch (failure) { bookingError.value = (failure as Error).message }
  finally { busy.value = false }
}

async function confirmReschedule(id: number, originalId: number) {
  busy.value = true
  bookingError.value = ''
  bookingNotice.value = ''
  try {
    await mutate(`/appointments/${originalId}/reschedule`, { slotId: revisitSlot.value },
      { 'Idempotency-Key': crypto.randomUUID() })
    if (detail.value?.id === id) {
      await showTask(id)
      bookingNotice.value = '改约已确认，新预约已关联到此随访。'
    }
    emit('booked')
  } catch (failure) {
    if (detail.value?.id !== id) return
    const loaded = await showTask(id)
    if (detail.value?.id !== id) return
    const original = loaded ? visits.value.find(item => item.appointmentId === originalId) : undefined
    bookingError.value = (failure as Error).message + (original
      ? ` 原预约当前状态为「${appointmentStates[original.status]}」。`
      : ' 请刷新随访，核对原预约状态。')
  } finally { busy.value = false }
}

onMounted(async () => {
  try { await refresh(true) } catch (failure) { error.value = (failure as Error).message }
})
watch(sourceVersion, (current, previous) => {
  if (current !== previous && agentOrigin.value) {
    clearDraft()
    notice.value = '资料版本已变化，已清空旧候选草稿，请重新核对当前资料。'
  }
})
watch(() => props.refreshVersion, () => {
  if (detail.value) void showTask(detail.value.id)
})
watch([() => props.taskId, () => props.requestId, () => props.revisitAppointmentId, () => props.progressTarget],
  async ([id, requestId, revisitAppointmentId, progressTarget], previous) => {
  if (!id) {
    if (previous?.[0]) { ++taskLoad; clearTask(); error.value = '' }
    return
  }
  await showTask(id)
  if (props.taskId !== id) return
  await nextTick()
  const panel = (requestId && document.getElementById('followup-request-' + requestId))
    || (revisitAppointmentId && document.getElementById('revisit-booking'))
    || (progressTarget && document.getElementById('followup-result-progress'))
    || document.getElementById('followup-target')
  panel?.focus({ preventScroll: true })
  panel?.scrollIntoView({ block: 'start' })
}, { immediate: true })
watch(() => props.episodeTarget, async (id) => {
  if (!id || !followup) return
  await selectEpisode(id)
  await nextTick()
  document.getElementById('episode-work')?.scrollIntoView({ block: 'start' })
}, { immediate: true })

async function requestChanged() {
  if (detail.value) await showTask(detail.value.id)
  try { await refresh() } catch (failure) { error.value = (failure as Error).message }
  emit('changed')
}

async function openTask(id: number) {
  if (!await showTask(id)) return
  await nextTick()
  const panel = document.getElementById('followup-target')
  panel?.focus({ preventScroll: true })
  panel?.scrollIntoView({ block: 'start' })
}
</script>

<template>
  <section class="panel" aria-labelledby="followup-title">
    <div class="section-heading"><h2 id="followup-title">{{ patient ? '我的随访' : '随访工作台' }}</h2><button type="button" class="secondary" @click="requestChanged">刷新</button></div>
    <p v-if="error" role="alert" class="error">{{ error }}</p>
    <p v-if="notice" role="status">{{ notice }}</p>
    <p v-if="patient">留言由医护在工作日 09:00–17:00（北京时间）查看。紧急情况请使用当地急救服务。</p>
    <div v-if="followup" class="followup-forms">
      <details v-if="directory.syntheticDischarges">
        <summary>登记合成出院记录</summary>
        <form class="field-grid" @submit.prevent="addEpisode">
          <label>患者编号<input v-model.trim="discharge.patientReference" maxlength="100" required /></label>
          <label>患者姓名<input v-model.trim="discharge.patientName" maxlength="100" required /></label>
          <label>资料科室<select v-model.number="discharge.departmentId" required><option v-for="item in directory.departments" :key="item.id" :value="item.id">{{ item.name }}</option></select></label>
          <label>出院记录编号<input v-model.trim="discharge.reference" maxlength="100" required /></label>
          <label>出院日期<input v-model="discharge.careDate" type="date" required /></label>
          <button :disabled="busy">登记出院记录</button>
        </form>
      </details>
      <div class="row-actions">
        <label class="episode-selection">诊疗记录
          <select :value="episodeId" :disabled="busy" @change="selectEpisode(Number(($event.target as HTMLSelectElement).value))">
            <option :value="0">请选择诊疗记录</option>
            <option v-for="item in episodeChoices" :key="item.id" :value="item.id">{{ item.patient }} · {{ item.reference }}</option>
          </select>
        </label>
        <button v-if="episodeCursor" type="button" class="secondary" :disabled="loadingEpisodes"
          @click="loadEpisodes(episodeCursor)">载入更多诊疗记录</button>
      </div>
      <template v-if="episodeId || crossDepartmentEditing">
        <div v-if="selectedEpisode" class="record-context">
          <strong>{{ selectedEpisode.patient }}</strong>
          <span>{{ selectedEpisode.careDate }}</span>
          <span>{{ currentDocuments.length }} 份资料 · 资料版本 {{ sourceVersion }}</span>
          <span class="ref-label">{{ selectedEpisode.reference }}</span>
        </div>
        <template v-if="!crossDepartmentEditing">
        <details>
          <summary>导入和更正资料</summary>
          <form class="field-grid" @submit.prevent="addDocument">
            <label>资料操作<select v-model.number="doc.documentId"><option :value="0">新增资料</option><option v-for="item in currentDocuments" :key="item.id" :value="item.id">更正 {{ item.title }}</option></select></label>
            <label>资料标题<input v-model.trim="doc.title" maxlength="200" :required="!selectedFile" /></label>
            <label>{{ directory.pdfEnabled ? 'UTF-8 文本或文本 PDF' : 'UTF-8 文本' }}<input :key="fileKey" type="file"
              :accept="directory.pdfEnabled ? '.txt,.pdf' : '.txt'" @change="selectedFile = ($event.target as HTMLInputElement).files?.[0]" /></label>
            <label v-if="!selectedFile">手工录入原文<textarea v-model="doc.text" required /></label>
            <button :disabled="busy">保存资料版本</button>
          </form>
          <ul class="record-list"><li v-for="item in documents" :key="item.versionId" class="record"><span>{{ item.title }} · 版本 {{ item.versionNumber }}</span><a v-if="directory.pdfEnabled || !item.filename.toLowerCase().endsWith('.pdf')"
            :href="`/api/v1/episodes/${episodeId}/versions/${item.versionId}/download`">下载附件</a></li></ul>
        </details>
        </template>
        <div id="episode-work" :class="{ 'agent-workbench': !crossDepartmentEditing }">
          <AgentSuggestions v-if="!crossDepartmentEditing" ref="agentSuggestions" :episode-id="episodeId"
            :source-version="sourceVersion" :active-origin="agentOrigin" @use="adopt" />
          <FollowupDraftForm ref="draftForm" v-model="draft" :editing="editing" :department-id="selectedEpisode?.departmentId"
            :cross-department="crossDepartmentEditing" :kind-locked="kindLocked" :busy="busy" :origin="agentOrigin"
            :reviewers="directory.reviewers" :departments="departments" :sources="sources" @save="saveDraft" @detach="agentOrigin = undefined" />
        </div>
      </template>
    </div>
    <FollowupHandoffs v-if="followup" :actor-id="actor.id" :handoff-id="handoffId"
      :refresh-version="listVersion" @changed="requestChanged" />
    <FollowupTaskList :patient="patient" :refresh-version="listVersion" :selected-id="detail?.id" @select="openTask" />
    <p v-if="taskId && !detail && error" role="alert" class="error">{{ error }}</p>
    <article v-if="detail" id="followup-target" tabindex="-1" class="panel followup-detail">
      <RouterLink v-if="taskId" :to="{ path: '/workspace' }">返回工作区</RouterLink>
      <div v-if="!patient" class="review-context">
        <strong>{{ detail.patient }}</strong>
        <span>随访 #{{ detail.id }} · 版本 {{ detail.version }}</span>
        <span>{{ detail.reference }}</span>
      </div>
      <h3>{{ detail.title }}</h3>
      <p><strong class="task-state">{{ followupStates[detail.status] }}</strong><template v-if="!patient || detail.status !== 'CLOSED'"> · 完成期限 {{ shanghaiTime(detail.dueAt) }}</template></p>
      <p v-if="detail.needsReview">资料已更正，等待医护确认。</p>
      <p v-if="detail.revisitFrom && (!patient || (!detail.needsReview && detail.status !== 'CLOSED'))">
        复诊安排 · {{ detail.revisitDepartment }} · {{ detail.revisitFrom }}<template v-if="detail.revisitFrom !== detail.revisitTo"> 至 {{ detail.revisitTo }}</template>
      </p>
      <AgentSuggestions v-if="canReview" :episode-id="detail.episodeId"
        :source-version="episodes.find((item) => item.id === detail?.episodeId)?.sourceVersion ?? 0" review-only />
      <AgentAdoptionReview v-if="!patient && detail.agentOrigin" :origin="detail.agentOrigin" :task="detail" />
      <RevisionReview v-if="detail.previous" :current="detail" :previous="detail.previous" :visits="visits" />
      <template v-else-if="!detail.agentOrigin">
        <p v-if="detail.instructions" class="preserve-lines">{{ detail.instructions }}</p>
        <p v-if="detail.manualReference">手工依据 · {{ detail.manualReference }}</p>
        <SourceCitations :episode-id="detail.episodeId" :sources="detail.sources" :excerpt-only="crossDepartmentOwner" />
      </template>
      <ul v-if="detail.reviews.length" class="source-list"><li v-for="item in detail.reviews" :key="item.id">{{ item.decision === 'APPROVED' ? '审核通过' : '退回修改' }}{{ item.reason ? ` · ${item.reason}` : '' }}</li></ul>
      <ul v-if="detail.feedback.length" class="source-list"><li v-for="item in detail.feedback" :key="item.id">{{ feedbackKinds[item.kind] }} · {{ item.actor }} · {{ shanghaiTime(item.createdAt) }} · {{ item.detail }}<span v-if="item.sourceEncounterId"> · 接诊 #{{ item.sourceEncounterId }}</span></li></ul>
      <section v-if="visits.length || (detail.kind === 'REVISIT' && !drafting)" class="panel" aria-label="复诊预约记录">
        <div v-if="selectedReply" :id="'followup-request-' + selectedReply.id" tabindex="-1" class="revisit-reply">
          <h4>复诊协助回复</h4>
          <p v-if="selectedReply.outcome">{{ requestOutcomes[selectedReply.outcome] }}</p>
          <p class="preserve-lines">{{ selectedReply.publicReply }}</p>
          <p v-if="selectedReply.nextUpdateAt">下次更新 · {{ shanghaiTime(selectedReply.nextUpdateAt) }} · 跟进人 {{ detail.ownerName }}</p>
        </div>
        <div v-if="patient && (revisitPlanning || bookingNotice || bookingError)" id="revisit-booking" tabindex="-1" class="revisit-booking" aria-label="复诊号源" role="region">
          <p v-if="bookingNotice" role="status">{{ bookingNotice }}</p>
          <p v-if="bookingError" role="alert" class="error">{{ bookingError }}</p>
          <p v-if="changeVisit?.needsReschedule && !detail.needsReview">已有预约与更正后的复诊安排不符。可在这里选择符合新版的时段。</p>
          <template v-if="changeVisit?.status === 'BOOKED'">
            <p v-if="!bookingError">原预约保留到改约成功。</p>
            <p>退改约截止（北京时间） · {{ shanghaiTime(changeVisit.bookingChangesCloseAt) }} 前</p>
          </template>
          <RevisitSlotFilters v-if="revisitPlanning" :key="detail.id" @apply="applyRevisitFilters" />
          <form v-if="revisitPlanning && slots.length" class="field-grid"
            @submit.prevent="changeVisit ? confirmReschedule(detail.id, changeVisit.appointmentId) : bookRevisit(detail.id)">
            <label>{{ changeVisit ? '新复诊时段' : '复诊时段' }}
              <select v-model.number="revisitSlot" required>
                <option v-for="item in slots" :key="item.id" :value="item.id">{{ shanghaiTime(item.startsAt) }} · {{ item.department }} · {{ item.doctorName }}</option>
              </select>
            </label>
            <button :disabled="busy">{{ changeVisit ? '确认改约' : '预约复诊' }}</button>
          </form>
          <p v-else-if="revisitPlanning && availability">{{ noRevisitSlots[availability] }}</p>
          <button v-if="revisitPlanning && nextSlot" class="secondary" type="button"
            @click="loadRevisitSlots(nextSlot).catch(failure => bookingError = failure.message)">载入更多复诊号源</button>
          <div v-if="revisitPlanning && !slots.length && (availability || bookingError) || slotWatch?.status === 'WAITING'" class="row-actions">
            <button v-if="revisitPlanning && !slots.length" class="secondary" type="button"
              :disabled="busy" @click="bookingError = ''; showTask(detail.id)">刷新复诊号源</button>
            <span v-if="slotWatch?.status === 'WAITING'">候补提醒已订阅，出现合规号源后会收到站内消息。</span>
            <button v-if="slotWatch?.status === 'WAITING' || canAsk" class="secondary" type="button" :disabled="busy" @click="toggleSlotWatch(detail.id)">
              {{ slotWatch?.status === 'WAITING' ? '取消候补提醒' : '候补并提醒我' }}
            </button>
          </div>
        </div>
        <h4>复诊预约记录</h4>
        <p v-if="!visits.length">暂无关联预约。</p>
        <ul class="record-list">
          <li v-for="item in visits" :key="item.appointmentId" class="record" :data-revisit-appointment="item.appointmentId">
            <div><strong>{{ appointmentStates[item.status] }} · {{ shanghaiTime(item.startsAt) }}</strong><div>{{ item.department }} · {{ item.doctor }}</div><div v-if="item.completedAt">接诊完成 · {{ shanghaiTime(item.completedAt) }}</div></div>
          </li>
        </ul>
        <RouterLink v-if="patient && changeVisit" class="action-link"
          :to="{ path: '/workspace', query: { appointment: changeVisit.appointmentId } }">查看或取消原预约</RouterLink>
      </section>
      <FollowupRequests v-if="!drafting || detail.requests.length || detail.resultUpdates.length" :key="detail.id" :task="detail" :patient="patient" :active="active"
        :can-manage="canManage" :can-ask="canAsk" :demo="actor.demo" :appointment-id="changeVisit?.appointmentId" :shown-request-id="selectedReply?.status === 'RESOLVED' ? selectedReply.id : undefined" @changed="requestChanged" />

      <div class="row-actions" :class="{ 'review-actions': canReview && ['IN_REVIEW', 'APPROVED'].includes(detail.status) }">
        <button v-if="canEdit" type="button" class="secondary" @click="edit(detail)">编辑草稿</button>
        <button v-if="canEdit && detail.status === 'DRAFT'" type="button" :disabled="busy" @click="apply('SUBMIT')">提交审核</button>
        <button v-if="canReview && detail.status === 'IN_REVIEW'" type="button" :disabled="busy" @click="apply('APPROVE')">审核通过</button>
        <button v-if="canReview && detail.status === 'IN_REVIEW'" type="button" class="secondary" @click="action = blankAction('RETURN')">退回修改</button>
        <button v-if="canReview && detail.status === 'APPROVED'" type="button" :disabled="busy" @click="apply('DISPATCH')">派发随访</button>
        <button v-if="canManage && active" type="button" @click="action = blankAction('VERIFY')">核实结果</button>
        <button v-if="canManage" type="button" class="secondary" @click="action = blankAction('CONTACT')">记录人工联系</button>
        <button v-if="canManage" type="button" class="secondary" @click="action = blankAction('TRANSFER')">转派</button>
        <button v-if="canStartHandoff && action.name !== 'HANDOFF'" type="button" class="secondary" @click="chooseHandoffAssignee">发起跨科室交接</button>
        <button v-if="canManage" type="button" class="secondary" @click="action = blankAction('CLOSE')">人工结案</button>
      </div>
      <form v-if="action.name && action.name !== 'HANDOFF'" class="field-grid" @submit.prevent="apply(action.name)">
        <label v-if="action.name === 'VERIFY' && visits.some((item) => item.completedAt)">核实依据<select v-model.number="action.encounterId"><option :value="0">人工核实记录</option><option v-for="item in visits.filter((row) => row.completedAt)" :key="item.appointmentId" :value="item.encounterId">接诊 #{{ item.encounterId }} · {{ shanghaiTime(item.completedAt!) }}</option></select></label>
        <label v-if="action.name === 'TRANSFER'">接手人<select v-model.number="action.newOwnerId" required><option :value="0">选择接手人</option><option v-for="item in directory.owners.filter((item) => item.id !== actor.id)" :key="item.id" :value="item.id">{{ item.name }}</option></select></label>
        <label v-if="action.name === 'CLOSE'">结案原因<select v-model="action.closureReason"><option value="UNREACHABLE">无法联系</option><option value="REFUSED">患者拒绝</option><option value="WRONG_TASK">任务录错</option></select></label>
        <label>{{ action.name === 'VERIFY' ? '处理依据（仅医护可见）' : '处理依据' }}<textarea v-model.trim="action.note" maxlength="2000" required /></label>
        <button :disabled="busy">确认提交</button>
      </form>
      <form v-if="action.name === 'HANDOFF'" class="field-grid" @submit.prevent="startHandoff">
        <p>接手期限为 24 小时。对方确认前，随访仍由你负责。</p>
        <p v-if="!handoffAssignees">正在加载可接手人员。</p>
        <p v-else-if="!handoffAssignees.length">暂无可接手的其他科室随访人员。</p>
        <label v-else>接手科室与人员<select v-model="handoffAssignee" required>
          <option :value="undefined" disabled>请选择接手科室与人员</option>
          <option v-for="(item, index) in handoffAssignees" :key="`${item.departmentId}-${item.id}`" :value="index">{{ item.department }} · {{ item.name }}</option>
        </select></label>
        <div class="row-actions">
          <button v-if="handoffAssignees?.length" :disabled="busy || handoffAssignee === undefined">提交交接</button>
          <button type="button" class="secondary" @click="action.name = ''">取消发起</button>
        </div>
      </form>
    </article>
  </section>
</template>

<style scoped>
.followup-forms { container-type: inline-size; }
.record-context, .review-context {
  display: flex; flex-wrap: wrap; align-items: baseline; gap: .35rem 1rem;
  color: var(--muted); font-size: .9rem; font-variant-numeric: tabular-nums;
}
.record-context { margin-top: .85rem; background: #eef5f1; padding: .7rem .9rem; border-radius: .4rem; }
.review-context { margin: 0 0 .75rem; }
.record-context strong, .review-context strong { font-size: 1rem; color: var(--forest); }
.ref-label { overflow-wrap: anywhere; margin-left: auto; }
#episode-work { margin-block: 1rem 2rem; }
.agent-workbench { display: grid; gap: 1rem; grid-template-columns: minmax(0, 1fr); align-items: start; }
@container (min-width: 51rem) {
  .agent-workbench { grid-template-columns: minmax(0, 43fr) minmax(0, 57fr); }
}
@container (max-width: 35rem) {
  .ref-label { flex-basis: 100%; }
}
.followup-detail { --line: #d2e0d9; background: #f4f8f6; border: 1px solid var(--line); border-radius: .75rem; }
.task-state { color: var(--accent); }
.review-actions { justify-content: flex-end; padding-top: 1rem; border-top: 1px solid var(--line); }
.episode-selection, .episode-selection select { max-width: 100%; }
.episode-selection select { width: min(30rem, 100%); }
</style>

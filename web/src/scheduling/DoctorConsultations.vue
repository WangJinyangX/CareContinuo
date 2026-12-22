<script setup lang="ts">
import { nextTick, ref, watch } from 'vue'
import { api, mutate } from '../api'
import { appointmentStates, type Appointment } from '../appointments'
import type { Choice, Directory } from '../followup/domain'
import { shanghaiTime } from '../time'

interface Cursor { active: boolean; startsAt: string; id: number }
interface ConsultationPage { appointments: Appointment[]; nextCursor: Cursor | null }

const props = defineProps<{ appointmentId?: number; refreshVersion: number }>()
const emit = defineEmits<{ changed: [] }>()
const panel = ref<HTMLElement>()
const rows = ref<Appointment[]>([])
const cursor = ref<Cursor | null>(null)
const filter = ref('')
const loading = ref(false)
const busy = ref(false)
const error = ref('')
const message = ref('')
const editing = ref<number>()
const note = ref('')
const returnPlan = ref('')
const reason = ref('')
const staff = ref<Choice[]>([])
const owner = ref(0)
let request = 0

async function load(after?: Cursor) {
  const version = ++request
  error.value = ''
  message.value = ''
  loading.value = true
  if (!after) {
    cursor.value = null
    rows.value = []
    editing.value = undefined
  }
  try {
    if (props.appointmentId) {
      const item = await api<Appointment>(`/appointments/${props.appointmentId}`)
      if (request === version) rows.value = [item]
      return
    }
    const query = new URLSearchParams()
    if (filter.value) query.set('status', filter.value)
    if (after) {
      query.set('afterActive', String(after.active))
      query.set('afterStart', after.startsAt)
      query.set('afterId', String(after.id))
    }
    const page = await api<ConsultationPage>('/appointments/consultations?' + query)
    if (request !== version) return
    // 完成接诊后原行留在当前位置供交接，同一预约可能再次出现在后续历史记录中。
    const displayed = new Set(rows.value.map(row => row.id))
    rows.value.push(...page.appointments.filter(item => !displayed.has(item.id)))
    cursor.value = page.nextCursor
  } catch (failure) {
    if (request === version) error.value = (failure as Error).message
  } finally {
    if (request === version) loading.value = false
  }
}

async function edit(item: Appointment) {
  error.value = ''
  message.value = ''
  if (item.status === 'COMPLETED') {
    busy.value = true
    try {
      staff.value = (await api<Directory>('/care-directory')).owners
      owner.value = staff.value[0]?.id ?? 0
    } catch (failure) {
      error.value = (failure as Error).message
      return
    } finally { busy.value = false }
  }
  note.value = returnPlan.value = reason.value = ''
  editing.value = item.id
}

async function submit(item: Appointment, action: string, done: string, data?: object) {
  busy.value = true
  error.value = ''
  message.value = ''
  try {
    await mutate(`/appointments/${item.id}/${action}`, data)
    editing.value = undefined
    message.value = done
    emit('changed')
    Object.assign(item, await api<Appointment>(`/appointments/${item.id}`))
  } catch (failure) {
    error.value = (failure as Error).message
  } finally { busy.value = false }
}

watch(() => props.refreshVersion, () => load())
watch(() => props.appointmentId, async id => {
  await load()
  if (!id || id !== props.appointmentId) return
  await nextTick()
  panel.value?.focus({ preventScroll: true })
  panel.value?.scrollIntoView({ block: 'start' })
}, { immediate: true })
</script>

<template>
  <section ref="panel" class="panel" tabindex="-1" aria-labelledby="appointment-title">
    <div class="section-heading">
      <h2 id="appointment-title">接诊列表</h2>
      <RouterLink v-if="appointmentId" to="/workspace#appointment-title">查看全部预约</RouterLink>
      <div v-else class="row-actions">
        <label>接诊状态
          <select v-model="filter" :disabled="busy || loading" @change="load()">
            <option value="">全部状态</option>
            <option v-for="(label, key) in appointmentStates" :key="key" :value="key">{{ label }}</option>
          </select>
        </label>
        <button type="button" class="secondary" aria-label="刷新接诊列表" :disabled="busy || loading" @click="load()">刷新</button>
      </div>
    </div>
    <p v-if="!appointmentId && !filter" class="order-hint">已签到、接诊中优先显示 · 北京时间</p>
    <p v-if="error" role="alert" class="error">{{ error }}</p>
    <p v-if="message" role="status">{{ message }}</p>
    <p v-if="!rows.length && !error">{{ loading ? '正在读取接诊记录…' : '暂无符合条件的接诊记录。' }}</p>
    <ul class="record-list" :aria-busy="loading">
      <li v-for="item in rows" :key="item.id" class="record" :data-appointment-id="item.id"
        :class="{ active: ['CHECKED_IN', 'IN_CONSULT'].includes(item.status) }">
        <div>
          <strong>{{ item.patientName }}</strong>
          <span class="state">{{ appointmentStates[item.status] }}</span>
          <span class="number">预约 #{{ item.id }}</span>
          <div><time :datetime="item.startsAt">{{ shanghaiTime(item.startsAt) }}</time> · {{ item.department }}</div>
          <div v-if="item.status === 'STOPPED'">{{ item.stopReason }}</div>
        </div>
        <div v-if="editing !== item.id" class="row-actions">
          <button v-if="item.status === 'CHECKED_IN'" :disabled="busy" type="button"
            @click="submit(item, 'start', '已开始接诊。')">开始接诊</button>
          <button v-if="item.status === 'IN_CONSULT'" :disabled="busy" type="button" @click="edit(item)">录入接诊结果</button>
          <button v-if="item.status === 'NO_SHOW'" :disabled="busy" type="button" class="secondary" @click="edit(item)">更正签到</button>
          <button v-if="item.status === 'COMPLETED'" :disabled="busy" type="button" class="secondary" @click="edit(item)">交接门诊复诊</button>
        </div>
        <template v-else>
          <button type="button" class="secondary" :disabled="busy" @click="editing = undefined">取消编辑</button>
          <form v-if="item.status === 'IN_CONSULT'" class="field-grid"
            @submit.prevent="submit(item, 'complete', '接诊已完成。', { note, returnPlan })">
            <label>模拟接诊记录<textarea v-model.trim="note" maxlength="4000" required /></label>
            <label>复诊安排<textarea v-model.trim="returnPlan" maxlength="2000" /></label>
            <button :disabled="busy">确认完成</button>
          </form>
          <form v-if="item.status === 'NO_SHOW'" class="field-grid"
            @submit.prevent="submit(item, 'correct-attendance', '签到已更正。', { reason })">
            <label>更正原因<input v-model.trim="reason" maxlength="400" required /></label>
            <button :disabled="busy">确认更正</button>
          </form>
          <form v-if="item.status === 'COMPLETED'" class="field-grid"
            @submit.prevent="submit(item, 'return-plan', '门诊复诊安排已交接。', { ownerId: owner })">
            <label>随访接手人<select v-model.number="owner" required>
              <option v-for="person in staff" :key="person.id" :value="person.id">{{ person.name }}</option>
            </select></label>
            <button :disabled="busy || !owner">确认交接</button>
          </form>
        </template>
      </li>
    </ul>
    <button v-if="cursor" class="secondary load-more" type="button" :disabled="loading || busy"
      @click="load(cursor)">载入更多接诊记录</button>
  </section>
</template>

<style scoped>
.order-hint { color: var(--muted); font-size: .925rem; }
.record { background: transparent; border-bottom: 1px solid var(--field); }
.record.active { background: var(--accent-soft); border-inline-start: .25rem solid var(--accent); }
.state, .number { margin-inline-start: .75rem; color: var(--muted); white-space: nowrap; }
.number { font-size: .875rem; font-variant-numeric: tabular-nums; }
.active .state { color: var(--accent-hover); font-weight: 600; }
time { font-variant-numeric: tabular-nums; }
.load-more { margin-top: 1rem; }
</style>

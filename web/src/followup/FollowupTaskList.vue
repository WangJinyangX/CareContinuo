<script setup lang="ts">
import { ref, watch } from 'vue'
import { api } from '../api'
import { followupStates, type Followup } from './domain'
import { shanghaiTime } from '../time'

const props = defineProps<{ patient: boolean; refreshVersion: number; selectedId?: number }>()
const emit = defineEmits<{ select: [id: number] }>()
const tasks = ref<Followup[]>([])
const closed = ref('')
const kind = ref('')
const cursor = ref<number | null>(null)
const loading = ref(false)
const error = ref('')
let loadNumber = 0
let filters = new URLSearchParams()

async function load(afterId?: number) {
  const load = ++loadNumber
  if (!afterId) {
    filters = new URLSearchParams()
    if (closed.value) filters.set('closed', closed.value)
    if (kind.value) filters.set('kind', kind.value)
  }
  const query = new URLSearchParams(filters)
  if (afterId) query.set('afterId', String(afterId))
  loading.value = true
  error.value = ''
  try {
    const path = props.patient ? '/followups/history' : '/followups/page'
    const page = await api<{ tasks: Followup[]; nextCursor: number | null }>(path + '?' + query)
    if (load !== loadNumber) return
    tasks.value = afterId ? [...tasks.value, ...page.tasks] : page.tasks
    cursor.value = page.nextCursor
  } catch (failure) {
    if (load !== loadNumber) return
    if (!afterId) {
      tasks.value = []
      cursor.value = null
    }
    error.value = (failure as Error).message
  } finally {
    if (load === loadNumber) loading.value = false
  }
}

watch(() => props.refreshVersion, () => load(), { immediate: true })
</script>

<template>
  <form v-if="patient" class="field-grid" @submit.prevent="load()">
    <label>随访历史状态<select v-model="closed">
      <option value="">全部随访</option><option value="false">待处理</option><option value="true">已结束</option>
    </select></label>
    <label>随访历史类型<select v-model="kind">
      <option value="">全部类型</option><option value="REVISIT">复诊</option><option value="PENDING_RESULT">待出检查结果</option>
    </select></label>
    <button type="submit" :disabled="loading">筛选随访历史</button>
  </form>
  <div v-else class="section-heading">
    <h3>随访任务</h3>
    <span v-if="tasks.length" class="count">已载入 {{ tasks.length }} 条</span>
  </div>
  <p v-if="error" role="alert" class="error">{{ error }}</p>
  <p v-else-if="!tasks.length">{{ loading ? '正在加载随访任务…' : '暂无随访任务。' }}</p>
  <ul v-if="tasks.length" class="record-list" :class="{ 'staff-tasks': !patient }" aria-label="随访任务列表">
    <li v-for="item in tasks" :key="item.id" class="record" :data-followup-id="item.id" :aria-current="selectedId === item.id">
      <div>
        <strong>{{ item.title }} · {{ followupStates[item.status] }}</strong>
        <div>{{ patient ? '完成期限' : item.patient }} · {{ shanghaiTime(item.dueAt) }}</div>
      </div>
      <button type="button" class="secondary" @click="emit('select', item.id)">查看随访</button>
    </li>
  </ul>
  <button v-if="cursor" class="secondary more" type="button" :disabled="loading"
    @click="load(cursor)">{{ loading ? '正在加载…' : '载入更多随访' }}</button>
</template>

<style scoped>
.count { color: var(--muted); font-variant-numeric: tabular-nums; }
.staff-tasks { max-height: min(32rem, 55dvh); overflow-y: auto; }
.record { overflow-wrap: anywhere; font-variant-numeric: tabular-nums; }
.record[aria-current="true"] { background: var(--accent-soft); box-shadow: inset .25rem 0 var(--accent); }
.more { margin-top: .65rem; }
</style>

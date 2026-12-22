<script setup lang="ts">
import { ref } from 'vue'
import type { CandidateOrigin } from './agent-contracts'
import DepartmentTemplates from './DepartmentTemplates.vue'
import type { Choice, Source } from './domain'

export interface FollowupDraft {
  reviewerId: number; kind: string; title: string; instructions: string; dueAt: string
  revisitFrom: string; revisitTo: string; revisitDepartmentId: number; segmentIds: number[]; manualReference: string
}

const draft = defineModel<FollowupDraft>({ required: true })
defineProps<{
  origin?: CandidateOrigin; editing?: number; departmentId?: number; crossDepartment: boolean; kindLocked: boolean; busy: boolean
  reviewers: Choice[]; departments: Choice[]; sources: Source[]
}>()
const emit = defineEmits<{ save: []; detach: [] }>()
const form = ref<HTMLFormElement>()
defineExpose({
  focusForm() {
    form.value?.focus({ preventScroll: true })
    if (form.value && form.value.getBoundingClientRect().top > window.innerHeight / 2) {
      form.value.scrollIntoView({ block: 'start' })
    }
  },
})

const draftTemplates = [
  { title: '复诊安排', kind: 'REVISIT', instructions: '请按已确认的科室和日期范围预约复诊。' },
  { title: '跟进待出检查结果', kind: 'PENDING_RESULT', instructions: '医护确认进展后会在本随访更新。' },
]

function applyDraftTemplate(template: typeof draftTemplates[number]) {
  draft.value.kind = template.kind
  draft.value.title = template.title
  draft.value.instructions = template.instructions
}
</script>

<template>
  <form ref="form" tabindex="-1" class="draft-form" @submit.prevent="emit('save')">
    <div class="draft-head"><h3>{{ editing ? `更正随访草稿 ${editing}` : '新建随访草稿' }}</h3>
      <span>{{ origin ? '来自候选 ' + (origin.candidateIndex + 1) : '手工起草' }}</span>
    </div>
    <div v-if="origin" class="adopted">
      <span>核对日期和出处，保存后记录采纳。</span>
      <button class="detach" type="button" :disabled="busy" @click="emit('detach')">解除关联，保留内容</button>
    </div>
    <p v-if="crossDepartment">可以引用本随访已引用资料的最新版本。原科室继续维护诊疗资料并审核草稿。</p>
    <details v-if="!editing && !origin">
      <summary>使用随访草稿模板</summary>
      <div class="row-actions">
        <button v-for="template in draftTemplates" :key="template.kind" type="button" class="secondary"
          @click="applyDraftTemplate(template)">{{ template.title }}</button>
      </div>
    </details>
    <DepartmentTemplates v-if="departmentId && !editing && !origin" :department-id="departmentId"
      :kind="draft.kind" :initial-name="draft.title" :content="draft.instructions" allow-drafts
      @apply="template => applyDraftTemplate({ title: template.name, kind: template.kind, instructions: template.content })" />
    <p v-if="kindLocked" id="kind-locked">已有复诊预约或接诊记录，不能更改随访类型。</p>
    <div class="field-grid">
      <label v-if="!editing">审核医生<select v-model.number="draft.reviewerId" required><option v-for="item in reviewers" :key="item.id" :value="item.id">{{ item.name }}</option></select></label>
      <label>随访类型<select v-model="draft.kind" :disabled="kindLocked" :aria-describedby="kindLocked ? 'kind-locked' : undefined"><option value="REVISIT">复诊</option><option value="PENDING_RESULT">待出检查结果</option></select></label>
      <label class="title">事项标题<input v-model.trim="draft.title" maxlength="140" required /></label>
      <template v-if="draft.kind === 'REVISIT'">
        <label class="department">复诊科室<select v-model.number="draft.revisitDepartmentId" required><option :value="0" disabled>选择科室</option><option v-for="item in departments" :key="item.id" :value="item.id">{{ item.name }}</option></select></label>
        <label>复诊开始日期<input v-model="draft.revisitFrom" type="date" required /></label>
        <label>复诊结束日期<input v-model="draft.revisitTo" type="date" :min="draft.revisitFrom" required /></label>
      </template>
      <label class="deadline">完成期限（北京时间）<input v-model="draft.dueAt" type="datetime-local" required /></label>
      <label class="instructions">安排内容<textarea v-model.trim="draft.instructions" maxlength="4000" required /></label>
      <label class="reference">手工记录依据<textarea v-model.trim="draft.manualReference" maxlength="600" /></label>
    </div>
    <details v-if="sources.length"><summary>选择资料出处（已选 {{ draft.segmentIds.length }}）</summary><ul class="source-list"><li v-for="item in sources" :key="item.id"><label><input v-model="draft.segmentIds" :value="item.id" type="checkbox" /> {{ item.title }} · 版本 {{ item.versionNumber }}<span v-if="item.pageNumber"> · 第 {{ item.pageNumber }} 页</span> · 第 {{ item.lineNumber }} 行 · {{ item.excerpt }}</label></li></ul></details>
    <div class="draft-bottom">
      <span v-if="origin">已选 {{ draft.segmentIds.length }} 条出处</span>
      <button :disabled="busy">保存随访草稿</button>
    </div>
  </form>
</template>

<style scoped>
.draft-form {
  min-width: 0; margin: 0; padding: clamp(.85rem, 1.6vw, 1.35rem); background: #fff;
  border: 1px solid #cddbd3; border-radius: .7rem; container-type: inline-size;
}
.draft-head, .adopted, .draft-bottom { display: flex; flex-wrap: wrap; gap: .35rem .8rem; justify-content: space-between; align-items: center; }
.draft-head h3 { font-size: 1.18rem; margin: 0; color: var(--forest); }
.draft-head span, .draft-bottom span { color: var(--accent); font-size: .87rem; font-weight: 600; }
.adopted { color: var(--forest); background: #eaf5ee; border-radius: .35rem; padding: .35rem .75rem; font-size: .9rem; margin-top: .8rem; }
.detach { min-height: 2.4rem; padding: .25rem 0; text-decoration: underline; text-underline-offset: .22rem; color: var(--accent); background: transparent; }
.draft-form :deep(summary) { cursor: pointer; font-size: .92rem; font-weight: 550; color: var(--accent); }
.draft-form details { margin: .6rem 0; }
.field-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); margin-top: .75rem; border-block: 1px solid #dde7e1; }
.field-grid label { font-size: .9rem; font-weight: 550; color: #385246; }
.field-grid :is(input, select, textarea) { width: 100%; min-width: 0; padding: .45rem .6rem; border-color: #9aaea3; border-radius: .35rem; color: var(--ink); background: #fff; font-size: 1rem; font-weight: 400; }
.title, .deadline, .department { grid-column: 1 / -1; }
.draft-bottom { margin-top: .9rem; }
.draft-bottom button { margin-left: auto; }
@container (max-width: 24rem) {
  .field-grid { grid-template-columns: minmax(0, 1fr); }
  .draft-bottom button { width: 100%; }
}
.field-grid textarea { width: 100%; min-width: 0; min-height: 5rem; }
.instructions, .reference { grid-column: 1 / -1; }
#kind-locked { padding: .65rem .8rem; background: var(--accent-soft); color: var(--forest); }
</style>

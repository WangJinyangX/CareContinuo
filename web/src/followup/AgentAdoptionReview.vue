<script setup lang="ts">
import { computed } from 'vue'
import type { Followup } from './domain'
import SourceLocator from './SourceLocator.vue'
import { shanghaiDate, shanghaiTime } from '../time'

const props = defineProps<{ task: Followup; origin: NonNullable<Followup['agentOrigin']> }>()
const kinds: Record<string, string> = { REVISIT: '复诊', PENDING_RESULT: '待出检查结果' }
const fields = computed(() => {
  const { task, origin: { candidate } } = props
  const date = task.kind === 'REVISIT'
    ? (task.revisitFrom === task.revisitTo ? task.revisitFrom : task.revisitFrom + ' 至 ' + task.revisitTo)
    : shanghaiDate(task.dueAt)
  const cited = new Set(candidate.references.map(item => item.segmentId))
  const sourcesChanged = cited.size !== task.sources.length || task.sources.some(item => !cited.has(item.id))
  return [
    { label: '随访类型', before: kinds[candidate.kind], after: kinds[task.kind] },
    { label: '事项标题', before: candidate.title, after: task.title },
    { label: '安排内容', before: candidate.instructions, after: task.instructions },
    { label: task.kind === candidate.kind ? (task.kind === 'REVISIT' ? '复诊日期' : '完成日期') : '日期',
      before: candidate.dueDate, after: date },
    { label: '资料出处', before: cited.size + ' 条', after: task.sources.length + ' 条', changed: sourcesChanged },
  ].map(item => ({ ...item, changed: item.changed ?? item.before !== item.after }))
})
const changed = computed(() => fields.value.filter(row => row.changed))
</script>

<template>
  <section class="adoption" aria-label="Agent 采纳对照">
    <header>
      <h4>Agent 采纳对照</h4>
      <span>{{ origin.model }} · 候选 {{ origin.candidateIndex + 1 }}</span>
      <strong>{{ origin.decision === 'USED' ? '原样采用' : '修改后采用' }}</strong>
    </header>
    <p v-if="changed.length" class="summary">重点核对 <b>{{ changed.map(row => row.label).join('、') }}</b></p>
    <div class="columns">
      <section v-for="side in (['before', 'after'] as const)" :key="side" :class="side">
        <h5>{{ side === 'before' ? 'Agent 原始候选' : '本版草稿' }}</h5>
        <dl>
          <div v-for="row in fields" :key="row.label" :class="{ difference: side === 'after' && row.changed }">
            <dt>{{ row.label }}<span v-if="side === 'after' && row.changed">{{ row.before == null ? '已补充' : '已变更' }}</span></dt>
            <dd class="preserve-lines">{{ row[side] ?? '未提供' }}</dd>
          </div>
        </dl>
        <div v-if="side === 'before'">
          <div v-for="(ref, index) in origin.candidate.references" :key="index" class="evidence">
            <q>{{ ref.quote }}</q>
            <SourceLocator :episode-id="task.episodeId" :segment-id="ref.segmentId" :quote="ref.quote">定位原文 · 引文 {{ index + 1 }}</SourceLocator>
          </div>
        </div>
        <div v-else>
          <div v-for="source in task.sources" :key="source.id" class="evidence">
            <SourceLocator :episode-id="task.episodeId" :segment-id="source.id">
              定位原文 · {{ source.title }} · 版本 {{ source.versionNumber }}<span v-if="source.pageNumber"> · 第 {{ source.pageNumber }} 页</span> · 第 {{ source.lineNumber }} 行
            </SourceLocator>
            <p class="preserve-lines">{{ source.excerpt }}</p>
          </div>
          <p v-if="task.manualReference" class="evidence">手工依据 · {{ task.manualReference }}</p>
        </div>
      </section>
    </div>
    <footer>
      <strong>医护填写</strong>
      <span v-if="task.revisitDepartment">复诊科室 · {{ task.revisitDepartment }}</span>
      <span>完成期限 · {{ shanghaiTime(task.dueAt) }}（北京时间）</span>
    </footer>
  </section>
</template>

<style scoped>
.adoption {
  margin: 1.15rem 0; border: 1px solid var(--line); border-radius: .65rem;
  background: white; container-type: inline-size;
}
header, footer { display: flex; flex-wrap: wrap; gap: .45rem 1rem; align-items: center; padding: .85rem 1rem; }
header { border-bottom: 1px solid var(--line); }
h4, h5 { margin: 0; font-size: 1.06rem; line-height: 1.4; color: var(--forest); }
header span, footer { font-size: .89rem; color: var(--muted); }
header strong { margin-left: auto; color: var(--accent); font-size: .92rem; }
.summary { font-size: .94rem; background: #fff4df; color: #724406; padding: .55rem 1rem; }
.summary b { margin-left: .65rem; }
.columns { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }
.columns section { min-width: 0; padding: 1.1rem; }
.before { background: #f6f9f8; }
.after { border-left: 1px solid var(--line); }
h5 { padding-bottom: .65rem; }
dl { margin: 0; }
dl div { display: grid; grid-template-columns: 5.6rem minmax(0, 1fr); padding: .55rem 0; border-top: 1px solid #e3ebe6; }
dt { font-size: .875rem; color: var(--muted); }
dt span { display: block; font-size: .78rem; font-weight: 650; }
dd { margin: 0; font-size: .96rem; }
.difference { margin-inline: -.5rem; padding-inline: .5rem; background: #fff7e7; }
.difference dt { color: #864b03; }
.evidence { font-size: .94rem; margin-top: .5rem; padding-left: .8rem; border-left: 3px solid #87ad9c; }
.evidence q { display: block; quotes: "「" "」"; }
footer { border-top: 1px solid var(--line); background: #eff7f2; color: var(--forest); border-radius: 0 0 .65rem .65rem; }
@supports (grid-template-rows: subgrid) {
  @container (min-width: 41.01rem) {
    .columns { grid-template-rows: repeat(7, auto); }
    .columns section, dl { display: grid; grid-template-rows: subgrid; }
    .columns section { grid-row: span 7; }
    dl { grid-row: span 5; }
  }
}
@container (max-width: 41rem) {
  .columns { grid-template-columns: minmax(0, 1fr); }
  .after { border-left: 0; border-top: 1px solid var(--line); }
  .columns section { padding: .85rem; }
  header strong { margin-left: 0; }
  dl div { grid-template-columns: 4.7rem minmax(0, 1fr); }
}
</style>

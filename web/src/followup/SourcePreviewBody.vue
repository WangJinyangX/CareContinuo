<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import type { SourceContext } from './domain'

const props = defineProps<{ episodeId: number; context: SourceContext; quote?: string }>()
const source = computed(() => props.context.target)
const sourceUrl = computed(() => `/api/v1/episodes/${props.episodeId}/versions/${source.value.versionId}/download`)
const offsets = computed(() => {
  const { quote } = props
  if (!quote) return []
  const text = source.value.excerpt
  const hits: number[] = []
  for (let i = text.indexOf(quote); i >= 0; i = text.indexOf(quote, i + 1)) hits.push(i)
  return hits
})
const selected = ref(0)
const currentStart = computed(() => offsets.value[selected.value])
const lines = ref<HTMLUListElement>()
watch([() => props.episodeId, () => source.value.id, () => source.value.versionId, offsets], () => {
  selected.value = 0
}, { flush: 'sync' })
async function move(by: number) {
  selected.value += by
  await nextTick()
  lines.value?.querySelector('mark')?.scrollIntoView({ block: 'nearest' })
}
</script>

<template>
  <p>{{ source.title }} · 版本 {{ source.versionNumber }} · 资料版本编号 {{ source.versionId }}</p>
  <p><strong><template v-if="source.pageNumber">第 {{ source.pageNumber }} 页 · </template>第 {{ source.lineNumber }} 行</strong></p>
  <div class="row-actions">
    <a v-if="source.pageNumber" :href="sourceUrl + '?inline=true#page=' + source.pageNumber"
      target="_blank" rel="noopener">打开 PDF 第 {{ source.pageNumber }} 页</a>
    <a :href="sourceUrl">下载该版本原件</a>
  </div>
  <p v-if="quote && !offsets.length" role="alert" class="error">引用文字与原文不符，请核对资料版本。</p>
  <template v-else-if="quote">
    <p role="status">引文在目标行命中 {{ offsets.length }} 处<span v-if="offsets.length > 1">，当前查看第 {{ selected + 1 }} / {{ offsets.length }} 处</span>。</p>
    <template v-if="offsets.length > 1">
      <p>相同文字不一定表达同一事项。请逐处对照前后文；无法确定时交人工核实，不以定位结果代替审核。</p>
      <div class="row-actions" role="group" aria-label="逐处查看引文">
        <button type="button" class="secondary" :disabled="selected === 0" @click="move(-1)">上一处</button>
        <button type="button" class="secondary" :disabled="selected === offsets.length - 1" @click="move(1)">下一处</button>
      </div>
    </template>
  </template>
  <ul ref="lines" class="source-lines" :aria-label="source.pageNumber ? '本页原文文本' : '引用行附近原文'">
    <li v-for="line in context.lines" :key="line.id" :data-line="line.lineNumber"
      :aria-current="line.id === source.id ? 'true' : undefined"
      :tabindex="line.id === source.id ? -1 : undefined">
      <span class="source-line-number">第 {{ line.lineNumber }} 行</span>
      <span v-if="line.id !== source.id" class="preserve-lines">{{ line.excerpt }}</span>
      <mark v-else-if="!quote" class="preserve-lines">{{ line.excerpt }}</mark>
      <span v-else-if="currentStart !== undefined" class="preserve-lines">{{ line.excerpt.slice(0, currentStart) }}<mark class="quoted-text">{{ quote }}</mark>{{ line.excerpt.slice(currentStart + quote.length) }}</span>
      <span v-else class="preserve-lines">{{ line.excerpt }}</span>
    </li>
  </ul>
</template>

<style scoped>
.source-lines mark.quoted-text { background: #ffe091; color: #493404; }
</style>

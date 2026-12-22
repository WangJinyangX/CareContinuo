<script setup lang="ts">
import { nextTick, ref, watch } from 'vue'
import { api } from '../api'
import type { SourceContext } from './domain'
import SourcePreviewBody from './SourcePreviewBody.vue'

const props = defineProps<{ episodeId: number; segmentId: number; quote?: string }>()
const dialog = ref<HTMLDialogElement>()
const context = ref<SourceContext>()
const error = ref('')
let request = 0

watch(() => [props.episodeId, props.segmentId, props.quote], () => {
  request++
  dialog.value?.close()
  context.value = undefined
})

async function openSource() {
  const current = ++request
  context.value = undefined
  error.value = ''
  dialog.value?.showModal()
  try {
    const source = await api<SourceContext>(`/episodes/${props.episodeId}/segments/${props.segmentId}/context`)
    if (current !== request || !dialog.value?.open) return
    context.value = source
    await nextTick()
    if (current !== request || !dialog.value?.open) return
    const line = dialog.value.querySelector<HTMLElement>('[aria-current="true"]')
    line?.focus({ preventScroll: true })
    const target = line?.querySelector('mark') ?? line
    target?.scrollIntoView({ block: 'nearest' })
  } catch (failure) {
    if (current === request) error.value = (failure as Error).message
  }
}
</script>

<template>
  <button type="button" class="source-jump" :aria-label="quote ? '定位原文 · ' + quote : undefined"
    @click="openSource"><slot /></button>
  <dialog ref="dialog" class="source-preview" aria-label="原文定位">
    <div class="section-heading">
      <h3>原文定位</h3>
      <button class="secondary" type="button" @click="dialog?.close()">关闭</button>
    </div>
    <p v-if="error" role="alert" class="error">{{ error }}</p>
    <SourcePreviewBody v-else-if="context" :episode-id="episodeId" :context="context" :quote="quote" />
    <p v-else role="status">正在读取原文…</p>
  </dialog>
</template>

<style scoped>
button.source-jump:not(:disabled):hover { background: var(--accent-soft); color: var(--accent-hover); }
</style>

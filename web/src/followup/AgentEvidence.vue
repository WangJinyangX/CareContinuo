<script setup lang="ts">
import SourceLocator from './SourceLocator.vue'

import type { Reference } from './agent-contracts'
defineProps<{ episodeId: number; references: Reference[]; conflict?: boolean }>()
</script>

<template>
  <ol class="evidence" :class="{ conflict }" :aria-label="conflict ? '冲突原文' : '候选出处'">
    <li v-for="(item, index) in references" :key="index">
      <div class="source-header">
        <span>原文 {{ index + 1 }}</span>
        <SourceLocator :episode-id="episodeId" :segment-id="item.segmentId" :quote="item.quote">定位原文</SourceLocator>
      </div>
      <blockquote class="preserve-lines">{{ item.quote }}</blockquote>
    </li>
  </ol>
</template>

<style scoped>
.evidence { list-style: none; padding: 0; display: grid; gap: .6rem; margin: .65rem 0 0; }
li { min-width: 0; padding: 0 .8rem .72rem; border-inline-start: .2rem solid #74ad9e; background: #f2f8f6; }
.source-header { display: flex; align-items: center; justify-content: space-between; gap: .5rem; color: var(--accent); font-size: .9rem; font-weight: 600; }
blockquote { margin: 0; color: #33443e; font-size: .96rem; line-height: 1.7; }
.conflict li { border-color: #d49e42; background: #fff7e8; }
.conflict .source-header { color: #825009; }
</style>

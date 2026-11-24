import { defineStore } from 'pinia'
import { ref } from 'vue'

import { fetchHealth } from '@/api/health'

export type HealthState = 'checking' | 'ok' | 'error'

export const useHealthStore = defineStore('health', () => {
  const state = ref<HealthState>('checking')
  const version = ref<string | null>(null)

  async function check(): Promise<void> {
    state.value = 'checking'
    try {
      const result = await fetchHealth()
      version.value = result.version
      state.value = result.status === 'ok' ? 'ok' : 'error'
    } catch {
      version.value = null
      state.value = 'error'
    }
  }

  return { state, version, check }
})

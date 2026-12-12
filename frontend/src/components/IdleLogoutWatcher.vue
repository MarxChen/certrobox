<script setup lang="ts">
/**
 * Warns before the idle logout (approved 2026-12-10, IT-Q06) and offers to continue. Renders
 * nothing; mounted inside the dialog provider while someone is signed in.
 *
 * The server enforces the limit. Activity is what the server counts: requests that are not
 * background polling (client.ts reports them here). Tabs of the same browser share their
 * activity, so one tab in use keeps the others from warning.
 */
import type { DialogReactive } from 'naive-ui'
import { onBeforeUnmount, onMounted, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { api, setActivityHandler } from '@/api/client'
import {
  IDLE_CHANNEL,
  idlePhase,
  idleTimes,
  isActivityMessage,
  secondsLeft,
  writeResolutionMs,
} from '@/composables/idleLogout'
import { useConfirmDialog } from '@/composables/useConfirmDialog'
import { useAuthStore } from '@/stores/auth'

const { t } = useI18n()
const router = useRouter()
const auth = useAuthStore()
const confirm = useConfirmDialog()

const channel = 'BroadcastChannel' in window ? new BroadcastChannel(IDLE_CHANNEL) : null
let lastActivity = Date.now()
let timer: ReturnType<typeof setTimeout> | null = null
let dialog: DialogReactive | null = null
let stopped = false

function limit(): number {
  return auth.me?.session_idle_minutes ?? 30
}

function clearTimer(): void {
  if (timer !== null) clearTimeout(timer)
  timer = null
}

function closeDialog(): void {
  dialog?.destroy()
  dialog = null
}

function warningText(): string {
  return t('idle.content', { seconds: secondsLeft(Date.now(), lastActivity, limit()) })
}

function activity(at: number, share: boolean): void {
  if (stopped || at <= lastActivity) return
  lastActivity = at
  closeDialog()
  if (share) channel?.postMessage({ type: 'activity', at })
  schedule()
}

async function keepAlive(): Promise<void> {
  // An ordinary request: the server counts it as activity (and client.ts reports it here).
  await auth.refresh()
  if (auth.me === null) await router.replace({ name: 'login', query: { reason: 'session_expired' } })
}

async function signOut(): Promise<void> {
  await auth.logout()
  await router.replace({ name: 'login' })
}

function warn(): void {
  if (dialog) {
    dialog.content = warningText()
    return
  }
  dialog = confirm({
    title: t('idle.title'),
    content: warningText(),
    positiveText: t('idle.continue'),
    negativeText: t('idle.logout'),
    closable: false,
    maskClosable: false,
    closeOnEsc: false,
    onPositiveClick: async () => {
      dialog = null
      await keepAlive()
    },
    onNegativeClick: async () => {
      dialog = null
      await signOut()
    },
  })
}

/**
 * Time is up on this tab's clock: ask the server (a background request, so asking does not
 * extend the session). A 401 sends the user to the login page through the global handler.
 * If the session is still alive (its last write was later than this tab knew), ask again
 * after one write interval.
 */
async function expire(): Promise<void> {
  closeDialog()
  try {
    await api('/api/me', { background: true })
  } catch {
    return
  }
  if (!stopped) timer = setTimeout(() => void expire(), writeResolutionMs(limit()))
}

function schedule(): void {
  clearTimer()
  if (stopped) return
  const now = Date.now()
  const phase = idlePhase(now, lastActivity, limit())
  if (phase === 'expired') {
    void expire()
    return
  }
  const { warnAt, expireAt } = idleTimes(lastActivity, limit())
  if (phase === 'warning') {
    warn()
    // Refresh the countdown every second.
    timer = setTimeout(schedule, Math.min(1000, expireAt - now))
  } else {
    timer = setTimeout(schedule, warnAt - now)
  }
}

function onMessage(event: MessageEvent): void {
  if (isActivityMessage(event.data)) activity(event.data.at, false)
}

onMounted(() => {
  setActivityHandler(() => activity(Date.now(), true))
  channel?.addEventListener('message', onMessage)
  schedule()
})

// A changed limit (the account page reloads /api/me) applies from the same last activity.
watch(() => auth.me?.session_idle_minutes, schedule)

onBeforeUnmount(() => {
  stopped = true
  setActivityHandler(null)
  clearTimer()
  closeDialog()
  channel?.removeEventListener('message', onMessage)
  channel?.close()
})
</script>

<template>
  <span hidden />
</template>

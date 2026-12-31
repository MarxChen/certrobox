<script setup lang="ts">
/**
 * Notification bell in the top bar (UI v2 WP-5, docs/ui/components/NotificationBell.md):
 * push results of the last days that need a look, urgent / expired certificates and management
 * certificates a job pinned by itself (M5 WP-4t), from existing data until the M7 notification centre (V2-Q6 A). A red dot shows unread items;
 * opening the panel marks them read (stored as a personal preference, not audited).
 */
import { Bell } from '@vicons/tabler'
import { NButton, NIcon, NPopover, NText } from 'naive-ui'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { RouterLink } from 'vue-router'

import { notificationsApi } from '@/api/notifications'
import StatusBadge from '@/components/StatusBadge.vue'
import { EXPIRY_BADGE } from '@/composables/certificateList'
import { useNotificationBell } from '@/composables/notificationBell'
import { jobLevel } from '@/composables/pushJobs'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'

import ToolbarTooltip from './ToolbarTooltip.vue'

const { t } = useI18n()
const labels = useLabels()
const pushLabels = usePushLabels()
const bell = useNotificationBell(notificationsApi)
const open = ref(false)

const ariaLabel = computed(() =>
  bell.unread.value > 0
    ? `${t('notifications.label')}（${t('notifications.unread', { n: bell.unread.value })}）`
    : t('notifications.label'),
)
const days = computed(() => bell.data.value?.push_days ?? 7)
const pushMore = computed(() => {
  const group = bell.data.value?.push
  return group ? group.total - group.items.length : 0
})
const expiryMore = computed(() => {
  const group = bell.data.value?.expiry
  return group ? group.total - group.items.length : 0
})

const pinsMore = computed(() => {
  const group = bell.data.value?.pins
  return group ? group.total - group.items.length : 0
})

/** yyyy/mm/dd hh:mm, short enough for the caption line. */
function when(iso: string): string {
  const d = new Date(iso)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${labels.date(iso)} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function onShow(value: boolean): void {
  open.value = value
  if (value) void bell.opened()
}

function close(): void {
  open.value = false
}

onMounted(() => bell.start())
onBeforeUnmount(() => bell.stop())
</script>

<template>
  <toolbar-tooltip
    :label="t('notifications.label')"
    :disabled="open"
  >
    <n-popover
      trigger="click"
      placement="bottom-end"
      :show="open"
      :show-arrow="false"
      raw
      class="crx-bell-panel"
      @update:show="onShow"
    >
      <template #trigger>
        <!-- Whitelisted outline-less top-bar button (pages.spec.ts BUTTON_EXCEPTIONS). -->
        <n-button
          quaternary
          circle
          class="crx-toolbar-button crx-bell"
          :aria-label="ariaLabel"
          aria-haspopup="dialog"
          :aria-expanded="open"
        >
          <template #icon>
            <n-icon :component="Bell" />
          </template>
          <span
            v-if="bell.unread.value > 0"
            class="crx-bell__dot"
            data-testid="bell-dot"
            aria-hidden="true"
          />
        </n-button>
      </template>
      <div
        class="crx-bell__body"
        role="dialog"
        :aria-label="t('notifications.title')"
      >
        <n-text
          v-if="bell.failed.value && !bell.data.value"
          type="error"
          class="crx-bell__note"
        >
          {{ t('notifications.failed') }}
        </n-text>
        <template v-else-if="bell.data.value">
          <section class="crx-bell__group">
            <h3 class="crx-bell__heading">
              {{ t('notifications.push', { days }) }}
            </h3>
            <n-text
              v-if="bell.data.value.push.items.length === 0"
              depth="3"
              class="crx-bell__note"
            >
              {{ t('notifications.pushEmpty', { days }) }}
            </n-text>
            <router-link
              v-for="job in bell.data.value.push.items"
              :key="job.id"
              :to="{ name: 'push-job-detail', params: { id: job.id } }"
              class="crx-bell__item"
              @click="close"
            >
              <span class="crx-bell__badge">
                <status-badge
                  :status="jobLevel(job)"
                  :label="pushLabels.result(job)"
                />
              </span>
              <span class="crx-bell__main">
                <span class="crx-bell__title">{{
                  t('notifications.pushTitle', {
                    target: job.target_name,
                    service: pushLabels.placed(job),
                  })
                }}</span>
                <span class="crx-bell__sub">{{ when(job.finished_at ?? job.created_at)
                }}{{ job.certificate_name ? ` · ${job.certificate_name}` : '' }}</span>
              </span>
            </router-link>
            <router-link
              :to="{ name: 'push-jobs' }"
              class="crx-bell__more"
              @click="close"
            >
              {{ pushMore > 0 ? `${t('notifications.more', { n: pushMore })} · ` : ''
              }}{{ t('notifications.toPushJobs') }}
            </router-link>
          </section>
          <section class="crx-bell__group">
            <h3 class="crx-bell__heading">
              {{ t('notifications.expiry') }}
            </h3>
            <n-text
              v-if="bell.data.value.expiry.items.length === 0"
              depth="3"
              class="crx-bell__note"
            >
              {{ t('notifications.expiryEmpty') }}
            </n-text>
            <router-link
              v-for="cert in bell.data.value.expiry.items"
              :key="cert.certificate_id"
              :to="{ name: 'certificate-detail', params: { id: cert.certificate_id } }"
              class="crx-bell__item"
              @click="close"
            >
              <span class="crx-bell__badge">
                <status-badge
                  :status="EXPIRY_BADGE[cert.expiry_status]"
                  :label="t(`certs.status.${cert.expiry_status}`)"
                />
              </span>
              <span class="crx-bell__main">
                <span class="crx-bell__title">{{ cert.name }}</span>
                <span class="crx-bell__sub">{{
                  cert.expiry_status === 'expired'
                    ? t('notifications.expiredSince', { date: labels.date(cert.not_after) })
                    : t('notifications.urgentLeft', { n: cert.days_remaining ?? 0 })
                }}</span>
              </span>
            </router-link>
            <router-link
              :to="{ name: 'certificates' }"
              class="crx-bell__more"
              @click="close"
            >
              {{ expiryMore > 0 ? `${t('notifications.more', { n: expiryMore })} · ` : ''
              }}{{ t('notifications.toCertificates') }}
            </router-link>
          </section>
          <!-- M5 WP-4t (T-11): rare, so the group shows only when there is something. -->
          <section
            v-if="bell.data.value.pins.items.length > 0"
            class="crx-bell__group"
          >
            <h3 class="crx-bell__heading">
              {{ t('notifications.pins', { days }) }}
            </h3>
            <router-link
              v-for="target in bell.data.value.pins.items"
              :key="target.target_id"
              :to="{ name: 'target-detail', params: { id: target.target_id } }"
              class="crx-bell__item"
              @click="close"
            >
              <span class="crx-bell__badge">
                <status-badge
                  status="urgent"
                  :label="t('notifications.pinsBadge')"
                />
              </span>
              <span class="crx-bell__main">
                <span class="crx-bell__title">{{ target.name }}</span>
                <span class="crx-bell__sub">{{ when(target.changed_at) }} · {{ pushLabels.kind(target.kind) }}</span>
              </span>
            </router-link>
            <n-text
              v-if="pinsMore > 0"
              depth="3"
              class="crx-bell__note"
            >
              {{ t('notifications.more', { n: pinsMore }) }}
            </n-text>
          </section>
        </template>
      </div>
    </n-popover>
  </toolbar-tooltip>
</template>

<style scoped>
.crx-bell {
  position: relative;
}

.crx-bell__dot {
  position: absolute;
  top: 4px;
  right: 4px;
  width: 8px;
  height: 8px;
  border-radius: var(--radius-pill);
  background: var(--status-critical);
  box-shadow: 0 0 0 2px var(--bg-100);
}
</style>

<style>
/* The panel is teleported out of the component, so it is styled globally. */
.crx-bell-panel {
  width: 360px;
  max-width: calc(100vw - 2 * var(--page-gutter));
  background: var(--bg-100);
  border-radius: var(--radius-overlay);
  box-shadow: var(--elevation-overlay);
  border: 1px solid var(--input-border);
  overflow: hidden;
}

.crx-bell__body {
  max-height: min(75vh, 620px);
  overflow-y: auto;
  padding: var(--space-2) 0;
}

/*
 * Each group is a two-column grid: the badge column takes the widest badge in the group
 * (long labels such as 失敗，設備未變更 included), so the titles line up without overlapping.
 * Rows use subgrid to share the columns; headings, notes and links span both.
 */
.crx-bell__group {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  column-gap: var(--space-3);
}

.crx-bell__heading,
.crx-bell__note,
.crx-bell__more {
  grid-column: 1 / -1;
}

.crx-bell__group + .crx-bell__group {
  border-top: 1px solid var(--input-border);
  margin-top: var(--space-2);
  padding-top: var(--space-2);
}

.crx-bell__heading {
  margin: 0;
  padding: var(--space-2) var(--space-4) var(--space-1);
  font-size: var(--type-caption-size);
  font-weight: 600;
  color: var(--ink-muted);
}

.crx-bell__note {
  display: block;
  padding: var(--space-2) var(--space-4);
}

.crx-bell__item {
  grid-column: 1 / -1;
  display: grid;
  grid-template-columns: subgrid;
  align-items: center;
  padding: var(--space-2) var(--space-4);
  color: var(--ink);
  text-decoration: none;
}

.crx-bell__item:hover,
.crx-bell__item:focus-visible {
  background: var(--bg-200);
  outline: none;
}

.crx-bell__badge {
  display: flex;
  white-space: nowrap;
}

.crx-bell__main {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.crx-bell__title,
.crx-bell__sub {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}

.crx-bell__sub {
  font-size: var(--type-caption-size);
  color: var(--ink-muted);
}

.crx-bell__more {
  display: block;
  padding: var(--space-2) var(--space-4);
  font-size: var(--type-caption-size);
  color: var(--accent);
  text-decoration: none;
}

.crx-bell__more:hover,
.crx-bell__more:focus-visible {
  text-decoration: underline;
}
</style>

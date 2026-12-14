<script setup lang="ts">
/**
 * Global search in the top bar (UI v2 WP-5, docs/ui/components/GlobalSearch.md): a capsule
 * input ("/" focuses it), results grouped by certificates, push targets and (platform
 * accounts) customers and Sites. Up / down move, Enter opens, Esc closes. Scope is enforced by
 * GET /api/search; reads are not audited.
 */
import { Search } from '@vicons/tabler'
import { NIcon, NInput, NPopover, NText } from 'naive-ui'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'

import { searchApi } from '@/api/search'
import StatusBadge from '@/components/StatusBadge.vue'
import { EXPIRY_BADGE } from '@/composables/certificateList'
import {
  isTypingTarget,
  searchable,
  useGlobalSearch,
  type SearchEntry,
} from '@/composables/globalSearch'
import { reloadView } from '@/composables/viewReload'

const { t } = useI18n()
const router = useRouter()
const route = useRoute()
const search = useGlobalSearch((q) => searchApi.search(q))

const input = ref<InstanceType<typeof NInput> | null>(null)
const focused = ref(false)
const show = computed(() => focused.value && search.text.value.trim().length > 0)
const listId = 'crx-global-search-list'

const activeId = computed(() => {
  const entry = search.current()
  return entry ? optionId(entry) : undefined
})

// On the <input> itself (a combobox owning the result list), not on Naive UI's wrapper.
const inputProps = computed(() => ({
  autocomplete: 'off',
  spellcheck: false,
  role: 'combobox',
  'aria-label': `${t('search.label')}（${t('search.shortcut')}）`,
  'aria-autocomplete': 'list' as const,
  'aria-expanded': show.value,
  'aria-controls': listId,
  'aria-activedescendant': activeId.value,
}))

function optionId(entry: SearchEntry): string {
  return `crx-search-${entry.key.replaceAll(':', '-')}`
}

function isFirstOfGroup(index: number): boolean {
  const entries = search.entries.value
  return index === 0 || entries[index - 1]?.group !== entries[index]?.group
}

async function open(entry: SearchEntry): Promise<void> {
  const target = router.resolve(entry.to)
  close()
  await router.push(target)
  // The page is keyed by path: opening "view all" of the list already shown must reload it.
  if (target.path === route.path) reloadView()
}

function close(): void {
  search.clear()
  focused.value = false
  input.value?.blur()
}

function onKeydown(event: KeyboardEvent): void {
  switch (event.key) {
    case 'ArrowDown':
      event.preventDefault()
      search.move(1)
      break
    case 'ArrowUp':
      event.preventDefault()
      search.move(-1)
      break
    case 'Enter': {
      const entry = search.current() ?? search.entries.value[0]
      if (entry) {
        event.preventDefault()
        void open(entry)
      }
      break
    }
    case 'Escape':
      event.preventDefault()
      close()
      break
  }
}

function onShortcut(event: KeyboardEvent): void {
  if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) return
  if (isTypingTarget(event.target)) return
  event.preventDefault()
  input.value?.focus()
}

function onBlur(): void {
  // Let a click on a result land before the panel closes.
  setTimeout(() => {
    focused.value = false
  }, 150)
}

onMounted(() => window.addEventListener('keydown', onShortcut))
onBeforeUnmount(() => window.removeEventListener('keydown', onShortcut))
</script>

<template>
  <n-popover
    :show="show"
    trigger="manual"
    placement="bottom-end"
    :show-arrow="false"
    class="crx-search-panel"
    raw
  >
    <template #trigger>
      <div
        class="crx-search"
        role="search"
      >
        <n-input
          ref="input"
          :value="search.text.value"
          round
          size="small"
          :placeholder="t('search.placeholder')"
          :input-props="inputProps"
          class="crx-search__input"
          @update:value="search.input"
          @focus="focused = true"
          @blur="onBlur"
          @keydown="onKeydown"
        >
          <template #prefix>
            <n-icon
              :component="Search"
              aria-hidden="true"
            />
          </template>
          <template #suffix>
            <kbd
              v-if="!search.text.value"
              class="crx-search__key"
              aria-hidden="true"
            >/</kbd>
          </template>
        </n-input>
      </div>
    </template>
    <div class="crx-search__body">
      <n-text
        v-if="searchable(search.text.value) === null"
        depth="3"
        class="crx-search__note"
      >
        {{ t('search.hint') }}
      </n-text>
      <n-text
        v-else-if="search.failed.value"
        type="error"
        class="crx-search__note"
      >
        {{ t('search.failed') }}
      </n-text>
      <n-text
        v-else-if="search.loading.value && !search.result.value"
        depth="3"
        class="crx-search__note"
      >
        {{ t('search.loading') }}
      </n-text>
      <n-text
        v-else-if="search.entries.value.length === 0 && search.result.value"
        depth="3"
        class="crx-search__note"
      >
        {{ t('search.empty', { q: search.result.value.q }) }}
      </n-text>
      <ul
        v-else
        :id="listId"
        role="listbox"
        class="crx-search__list"
        :aria-label="t('search.label')"
      >
        <template
          v-for="(entry, index) in search.entries.value"
          :key="entry.key"
        >
          <li
            v-if="isFirstOfGroup(index)"
            role="presentation"
            class="crx-search__group"
          >
            {{ t(`search.groups.${entry.group}`) }}
          </li>
          <li
            :id="optionId(entry)"
            role="option"
            :aria-selected="search.active.value === index"
            class="crx-search__item"
            :class="{
              'crx-search__item--active': search.active.value === index,
              'crx-search__item--all': entry.title === null,
            }"
            @mousedown.prevent="open(entry)"
            @mouseenter="search.active.value = index"
          >
            <template v-if="entry.title !== null">
              <span class="crx-search__main">
                <span class="crx-search__title">{{ entry.title }}</span>
                <span
                  v-if="entry.subtitle"
                  class="crx-search__sub"
                >{{ entry.subtitle }}</span>
              </span>
              <status-badge
                v-if="entry.status"
                :status="EXPIRY_BADGE[entry.status]"
                :label="t(`certs.status.${entry.status}`)"
              />
              <span
                v-else-if="entry.orgKind"
                class="crx-search__kind"
              >{{ t(`search.orgKinds.${entry.orgKind}`) }}</span>
            </template>
            <template v-else>
              {{ t('search.viewAll', { n: entry.total }) }}
            </template>
          </li>
        </template>
      </ul>
    </div>
  </n-popover>
</template>

<style scoped>
.crx-search {
  width: 300px;
}

.crx-search__input {
  --n-color: var(--bg-200) !important;
  --n-color-focus: var(--bg-200) !important;
  --n-border: 1px solid transparent !important;
}

.crx-search__key {
  font: inherit;
  font-size: var(--type-caption-size);
  color: var(--ink-muted);
  border: 1px solid var(--input-border);
  border-radius: var(--radius-sm);
  padding: 0 6px;
  line-height: 18px;
}

/*
 * A narrow top bar (App.vue's crx-header container, not the window: the side menu takes room
 * too): the input stays a small capsule until it is focused.
 */
@container crx-header (max-width: 780px) {
  .crx-search {
    width: 40px;
    transition: width 0.15s ease;
  }

  /* Focused, it covers the top bar (the header is sticky, so it is the containing block). */
  .crx-search:focus-within {
    position: absolute;
    inset: 0 var(--space-4);
    width: auto;
    display: flex;
    align-items: center;
    z-index: 1;
    background: var(--bg-100);
  }

  .crx-search:focus-within .crx-search__input {
    width: 100%;
  }

  .crx-search__key {
    display: none;
  }
}
</style>

<style>
/* The panel is teleported out of the component, so it is styled globally. */
.crx-search-panel {
  width: 420px;
  max-width: calc(100vw - 2 * var(--page-gutter));
  background: var(--bg-100);
  border-radius: var(--radius-overlay);
  box-shadow: var(--elevation-overlay);
  border: 1px solid var(--input-border);
  overflow: hidden;
}

.crx-search__body {
  max-height: min(70vh, 560px);
  overflow-y: auto;
  padding: var(--space-2) 0;
}

.crx-search__note {
  display: block;
  padding: var(--space-2) var(--space-4);
}

.crx-search__list {
  list-style: none;
  margin: 0;
  padding: 0;
}

.crx-search__group {
  padding: var(--space-2) var(--space-4) var(--space-1);
  font-size: var(--type-caption-size);
  color: var(--ink-muted);
}

.crx-search__item {
  display: flex;
  align-items: center;
  gap: var(--space-3);
  padding: var(--space-2) var(--space-4);
  cursor: pointer;
}

.crx-search__item--active {
  background: var(--bg-200);
}

.crx-search__item--all {
  color: var(--accent);
  font-size: var(--type-caption-size);
}

.crx-search__main {
  display: flex;
  flex-direction: column;
  min-width: 0;
  flex: 1;
}

.crx-search__title,
.crx-search__sub {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}

.crx-search__sub {
  font-size: var(--type-caption-size);
  color: var(--ink-muted);
}

.crx-search__kind {
  font-size: var(--type-caption-size);
  color: var(--ink-muted);
}
</style>

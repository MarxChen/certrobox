import { computed, ref } from 'vue'

import type { TrustedIPInput, TrustedIPList } from '@/api/auth'
import { ApiError } from '@/api/client'

/** Where a trusted IP list is read from and saved to (own list or another account's). */
export interface TrustedIpSource {
  load: () => Promise<TrustedIPList>
  save: (entries: TrustedIPInput[], confirmLockout: boolean) => Promise<TrustedIPList>
}

export interface EditableRow {
  network: string
  note: string
}

/**
 * - `saved`: stored;
 * - `locked_out`: stored after the user confirmed it excludes their current address;
 * - `cancelled`: the user declined that confirmation;
 * - `failed`: see `error`.
 */
export type SaveOutcome = 'saved' | 'locked_out' | 'cancelled' | 'failed'

/**
 * State and save flow of the trusted IP editor, independent of any UI library.
 * `confirmLockout` asks the user whether to save a list that excludes their current address
 * (the API only asks for that when an account edits its own list).
 */
export function useTrustedIpEditor(
  source: TrustedIpSource,
  confirmLockout: (clientIp: string | null) => Promise<boolean>,
) {
  const list = ref<TrustedIPList | null>(null)
  const rows = ref<EditableRow[]>([])
  const error = ref<unknown>(null)
  const busy = ref(false)

  function apply(next: TrustedIPList): void {
    list.value = next
    rows.value = next.entries.map((e) => ({ network: e.network, note: e.note ?? '' }))
  }

  async function reload(): Promise<void> {
    error.value = null
    try {
      apply(await source.load())
    } catch (e) {
      error.value = e
    }
  }

  const canAdd = computed(
    () => list.value !== null && list.value.can_edit && rows.value.length < list.value.max_entries,
  )

  function addRow(network = ''): void {
    if (canAdd.value) rows.value.push({ network, note: '' })
  }

  function removeRow(index: number): void {
    rows.value.splice(index, 1)
  }

  function payload(): TrustedIPInput[] {
    return rows.value
      .filter((r) => r.network.trim() !== '')
      .map((r) => ({ network: r.network.trim(), note: r.note.trim() || null }))
  }

  async function save(): Promise<SaveOutcome> {
    busy.value = true
    error.value = null
    const entries = payload()
    try {
      apply(await source.save(entries, false))
      return 'saved'
    } catch (e) {
      if (!(e instanceof ApiError && e.code === 'lockout_confirmation_required')) {
        error.value = e
        return 'failed'
      }
    } finally {
      busy.value = false
    }
    if (!(await confirmLockout(list.value?.client_ip ?? null))) return 'cancelled'
    busy.value = true
    try {
      apply(await source.save(entries, true))
      return 'locked_out'
    } catch (e) {
      error.value = e
      return 'failed'
    } finally {
      busy.value = false
    }
  }

  return { list, rows, error, busy, canAdd, reload, addRow, removeRow, payload, save }
}

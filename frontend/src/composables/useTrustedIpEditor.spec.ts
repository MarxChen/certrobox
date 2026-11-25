import { describe, expect, it, vi } from 'vitest'

import type { TrustedIPInput, TrustedIPList } from '@/api/auth'
import { ApiError } from '@/api/client'

import { useTrustedIpEditor, type TrustedIpSource } from './useTrustedIpEditor'

function listOf(networks: string[], overrides: Partial<TrustedIPList> = {}): TrustedIPList {
  return {
    entries: networks.map((network, i) => ({
      id: `id-${i}`,
      network,
      note: null,
      created_at: '2026-11-26T00:00:00Z',
    })),
    max_entries: 3,
    can_edit: true,
    client_ip: '203.0.113.20',
    ...overrides,
  }
}

function source(save: TrustedIpSource['save'], initial = listOf(['10.0.0.0/8'])): TrustedIpSource {
  return { load: vi.fn().mockResolvedValue(initial), save }
}

const echo = (entries: TrustedIPInput[]) => listOf(entries.map((e) => e.network))
const lockout = new ApiError(409, 'lockout_confirmation_required')

describe('useTrustedIpEditor', () => {
  it('loads rows and trims the payload, skipping blank rows', async () => {
    const save = vi.fn((entries: TrustedIPInput[]) => Promise.resolve(echo(entries)))
    const editor = useTrustedIpEditor(source(save), vi.fn())
    await editor.reload()
    editor.addRow('  192.0.2.0/24 ')
    editor.addRow()
    editor.rows.value[1].note = '  office  '

    expect(await editor.save()).toBe('saved')
    expect(save).toHaveBeenCalledWith(
      [
        { network: '10.0.0.0/8', note: null },
        { network: '192.0.2.0/24', note: 'office' },
      ],
      false,
    )
  })

  it('stops adding rows at the limit or when the list is read-only', async () => {
    const editor = useTrustedIpEditor(source(vi.fn()), vi.fn())
    await editor.reload()
    editor.addRow('a')
    editor.addRow('b')
    editor.addRow('c')
    expect(editor.rows.value).toHaveLength(3)

    const readOnly = useTrustedIpEditor(
      source(vi.fn(), listOf([], { can_edit: false })),
      vi.fn(),
    )
    await readOnly.reload()
    readOnly.addRow('a')
    expect(readOnly.rows.value).toHaveLength(0)
  })

  it('asks before saving a list that excludes the current address', async () => {
    const save = vi
      .fn<TrustedIpSource['save']>()
      .mockRejectedValueOnce(lockout)
      .mockImplementation((entries) => Promise.resolve(echo(entries)))
    const confirm = vi.fn().mockResolvedValue(true)
    const editor = useTrustedIpEditor(source(save), confirm)
    await editor.reload()

    expect(await editor.save()).toBe('locked_out')
    expect(confirm).toHaveBeenCalledWith('203.0.113.20')
    expect(save.mock.calls.map((c) => c[1])).toEqual([false, true])
    expect(editor.busy.value).toBe(false)
  })

  it('does not save when the confirmation is declined', async () => {
    const save = vi.fn<TrustedIpSource['save']>().mockRejectedValue(lockout)
    const editor = useTrustedIpEditor(source(save), vi.fn().mockResolvedValue(false))
    await editor.reload()

    expect(await editor.save()).toBe('cancelled')
    expect(save).toHaveBeenCalledOnce()
    expect(editor.error.value).toBeNull()
  })

  it('reports other errors without asking', async () => {
    const failure = new ApiError(422, 'invalid_network')
    const confirm = vi.fn()
    const editor = useTrustedIpEditor(
      source(vi.fn<TrustedIpSource['save']>().mockRejectedValue(failure)),
      confirm,
    )
    await editor.reload()

    expect(await editor.save()).toBe('failed')
    expect(editor.error.value).toBe(failure)
    expect(confirm).not.toHaveBeenCalled()
  })
})

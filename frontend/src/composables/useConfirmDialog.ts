/**
 * Confirmation dialogs in the shared button style (docs/decisions.md「全站按鈕樣式」): the
 * confirming button is solid (primary, or status-critical for destructive actions), the
 * cancelling one is the outlined accent button (ActionButton's look). Every confirmation goes
 * through here; pages.spec.ts checks that nothing else calls the dialog API directly.
 */

import { useDialog, type ButtonProps, type DialogOptions } from 'naive-ui'

import { usePreferencesStore } from '@/stores/preferences'
import { themeTokens } from '@/theme/tokens'

export interface ConfirmOptions extends Omit<
  DialogOptions,
  'positiveButtonProps' | 'negativeButtonProps' | 'type'
> {
  /** Destructive action (delete, remove): the confirming button is status-critical. */
  danger?: boolean
}

export function useConfirmDialog(): (options: ConfirmOptions) => void {
  const dialog = useDialog()
  const prefs = usePreferencesStore()
  return ({ danger = false, ...options }) => {
    // Naive UI derives hover / pressed shades from a real color value, not a CSS variable.
    const accent = themeTokens[prefs.resolvedTheme].accent
    // The dialog merges these props onto its button (mergeProps), so the class applies too.
    const cancel: ButtonProps & { class: string } = {
      ghost: true,
      color: accent,
      class: 'crx-action-button',
    }
    dialog.warning({
      ...options,
      positiveButtonProps: { type: danger ? 'error' : 'primary' },
      negativeButtonProps: cancel,
    })
  }
}

import { useI18n } from 'vue-i18n'

/** Translated labels for codes coming from the API; unknown codes are shown as-is. */
export function useLabels() {
  const i18n = useI18n()

  function lookup(key: string, fallback: string): string {
    return i18n.te(key) ? i18n.t(key) : fallback
  }

  return {
    role: (role: string) => lookup(`roles.${role}`, role),
    siteKind: (kind: string) => lookup(`sites.kinds.${kind}`, kind),
    /** "user.create" -> audit.actions.user_create */
    action: (action: string) => lookup(`audit.actions.${action.replaceAll('.', '_')}`, action),
    /** "user." -> audit.categories.user */
    category: (prefix: string) =>
      lookup(`audit.categories.${prefix.replace(/\.$/, '')}`, prefix),
    /**
     * Date only (certificate issue and expiry dates), always yyyy/mm/dd in local time
     * (owner request 2026-12-07: no "年月日").
     */
    date: (iso: string | null | undefined): string => {
      if (!iso) return i18n.t('common.none')
      const d = new Date(iso)
      if (Number.isNaN(d.getTime())) return iso
      const pad = (n: number) => String(n).padStart(2, '0')
      return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())}`
    },
    dateTime: (iso: string | null | undefined): string => {
      if (!iso) return i18n.t('common.none')
      return new Intl.DateTimeFormat(i18n.locale.value, {
        dateStyle: 'short',
        timeStyle: 'medium',
      }).format(new Date(iso))
    },
  }
}

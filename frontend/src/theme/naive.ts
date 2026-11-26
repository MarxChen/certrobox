/**
 * Naive UI theme overrides built from the design tokens (docs/ui/README.md, "實作").
 *
 * Naive UI derives colors at runtime, so it needs concrete values rather than CSS variables;
 * both come from the same generated tokens. Table row height (density) is set in app.css.
 */

import type { GlobalThemeOverrides } from 'naive-ui'

import { sharedTokens, themeTokens, type ThemeName } from './tokens'

export function buildThemeOverrides(theme: ThemeName): GlobalThemeOverrides {
  const c = themeTokens[theme]
  const s = sharedTokens
  const accentBorder = `1px solid ${c.accent}`

  return {
    common: {
      primaryColor: c.primary,
      primaryColorHover: c['primary-hover'],
      primaryColorPressed: c['primary-pressed'],
      primaryColorSuppl: c['primary-hover'],
      infoColor: c['status-running'],
      infoColorHover: c['status-running'],
      infoColorPressed: c['status-running'],
      infoColorSuppl: c['status-running'],
      successColor: c['status-valid'],
      successColorHover: c['status-valid'],
      successColorPressed: c['status-valid'],
      successColorSuppl: c['status-valid'],
      warningColor: c['status-urgent'],
      warningColorHover: c['status-urgent'],
      warningColorPressed: c['status-urgent'],
      warningColorSuppl: c['status-urgent'],
      errorColor: c['status-critical'],
      errorColorHover: c['status-critical'],
      errorColorPressed: c['status-critical'],
      errorColorSuppl: c['status-critical'],

      bodyColor: c['bg-000'],
      cardColor: c['bg-100'],
      modalColor: c['bg-100'],
      popoverColor: c['bg-100'],
      tableColor: c['bg-100'],
      inputColor: c['bg-100'],
      tableHeaderColor: c['bg-200'],
      hoverColor: c['bg-200'],
      pressedColor: c['bg-300'],
      tagColor: c['bg-300'],
      borderColor: c.hairline,
      dividerColor: c.hairline,

      textColorBase: c.ink,
      textColor1: c.ink,
      textColor2: c['ink-muted'],
      textColor3: c['ink-faint'],
      placeholderColor: c['ink-faint'],

      fontFamily: s['font-sans'],
      fontFamilyMono: s['font-mono'],
      fontWeightStrong: '600',
      borderRadius: s['radius-md'],
      borderRadiusSmall: s['radius-sm'],
      heightMedium: s['control-height'],
      boxShadow1: c['glow-brand'],
      boxShadow2: c['elevation-overlay'],
      boxShadow3: c['elevation-overlay'],
    },
    Card: {
      color: c['bg-100'],
      colorModal: c['bg-100'],
      borderColor: c.hairline,
      borderRadius: s['radius-lg'],
      boxShadow: c['glow-brand'],
      titleFontSizeMedium: '18px',
      titleFontWeight: '600',
    },
    Dialog: { borderRadius: s['radius-lg'] },
    Drawer: { color: c['bg-100'] },
    DataTable: {
      thColor: c['bg-200'],
      thColorHover: c['bg-300'],
      tdColor: c['bg-100'],
      tdColorHover: c['bg-200'],
      borderColor: c.hairline,
      thTextColor: c['ink-muted'],
      tdTextColor: c.ink,
      thFontWeight: '600',
      borderRadius: s['radius-lg'],
      fontSizeSmall: '13px',
      lineHeight: '18px',
      thPaddingSmall: `0 ${s['space-2']}`,
      tdPaddingSmall: `4px ${s['space-2']}`,
    },
    Menu: {
      itemTextColor: c['ink-muted'],
      itemIconColor: c['ink-muted'],
      itemTextColorHover: c.ink,
      itemIconColorHover: c.ink,
      itemColorHover: c['bg-200'],
      itemColorActive: c['bg-200'],
      itemColorActiveHover: c['bg-200'],
      itemColorActiveCollapsed: c['bg-200'],
      itemTextColorActive: c.ink,
      itemTextColorActiveHover: c.ink,
      itemIconColorActive: c.accent,
      itemIconColorActiveHover: c.accent,
      itemIconColorCollapsed: c['ink-muted'],
      itemHeight: '36px',
    },
    Tabs: {
      tabTextColorActiveLine: c.accent,
      tabTextColorHoverLine: c.accent,
      barColor: c.accent,
    },
    Input: {
      borderHover: accentBorder,
      borderFocus: accentBorder,
      boxShadowFocus: c['glow-focus'],
      caretColor: c.accent,
    },
    InternalSelection: {
      borderHover: accentBorder,
      borderFocus: accentBorder,
      borderActive: accentBorder,
      boxShadowFocus: c['glow-focus'],
      boxShadowActive: c['glow-focus'],
      caretColor: c.accent,
    },
    Tag: { borderRadius: s['radius-sm'] },
    // The page background (bg-000 plus a soft brand glow) is painted by .app-shell.
    Layout: {
      color: 'transparent',
      headerColor: 'transparent',
      siderColor: 'transparent',
      headerBorderColor: c['glass-border'],
      siderBorderColor: c['glass-border'],
    },
  }
}

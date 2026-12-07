/**
 * Naive UI theme overrides built from the design tokens (docs/ui/README.md, "實作").
 *
 * Naive UI derives colors at runtime, so it needs concrete values rather than CSS variables;
 * both come from the same generated tokens. Table row height (density) is set in app.css.
 */

import type { GlobalThemeOverrides } from 'naive-ui'

import { sharedTokens, themeTokens, typeTokens, type ThemeName } from './tokens'

/** Shadow color beside pinned table columns. */
function pinShadow(theme: ThemeName): string {
  return theme === 'dark' ? 'rgba(0, 0, 0, 0.7)' : 'rgba(27, 21, 51, 0.2)'
}

/**
 * GitHub-style green for the dark theme (owner decision 2026-12-08 00:11): white text on the
 * fill, the border for green text and frames. Overrides the DS v1.3 dark status-valid until
 * the DS source is updated; styles/app.css sets the same values for the CSS variables.
 */
export const DARK_GREEN = { fill: '#238636', border: '#2ea043', text: '#ffffff' } as const

/**
 * Dark theme orange and red (owner requests 2026-12-08 00:16 and 01:08): the red is GitHub's,
 * the orange the one the owner sampled (#fe5327). Text and frames in the color, badges on a
 * 15% tint as before. Overrides the DS v1.3 dark status-urgent / status-critical;
 * styles/app.css sets the same values.
 */
export const DARK_ORANGE = { color: '#fe5327', bg: 'rgba(254, 83, 39, 0.15)' } as const
export const DARK_RED = { color: '#f85149', bg: 'rgba(248, 81, 73, 0.15)' } as const

export function buildThemeOverrides(theme: ThemeName): GlobalThemeOverrides {
  const c =
    theme === 'dark'
      ? {
          ...themeTokens.dark,
          'status-valid': DARK_GREEN.border,
          'status-valid-bg': DARK_GREEN.fill,
          'status-urgent': DARK_ORANGE.color,
          'status-urgent-bg': DARK_ORANGE.bg,
          'status-critical': DARK_RED.color,
          'status-critical-bg': DARK_RED.bg,
        }
      : themeTokens[theme]
  const s = sharedTokens
  const ty = typeTokens
  const accentBorder = `1px solid ${c.accent}`
  // Every input-like control shows a neutral frame (≥ 3:1), darker on hover, accent on focus.
  const inputBorder = `1px solid ${c['input-border']}`
  const inputBorderHover = `1px solid ${c['input-border-hover']}`
  // The dark hairline hardly shows on bg-100: dark tables use the input frame color, 1px like
  // the filter fields (owner request 2026-12-07 23:57). Light keeps the hairline.
  const tableBorder = theme === 'dark' ? c['input-border'] : c.hairline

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
      // Medium controls, menus and body text use `body`; small and tiny step down by 1px each.
      fontSize: ty.body.size,
      fontSizeMedium: ty.body.size,
      fontSizeSmall: ty.table.size,
      fontSizeTiny: ty.code.size,
      fontSizeMini: '12px',
      fontSizeLarge: '16px',
      fontSizeHuge: '17px',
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
      titleFontSizeMedium: ty.title.size,
      titleFontWeight: String(ty.title.weight),
    },
    Button: {
      fontSizeMedium: ty.button.size,
      fontSizeSmall: ty.button.size,
      fontSizeTiny: ty.badge.size,
      fontWeight: String(ty.button.weight),
      // White text on the purple fill in both themes (≥ 4.5:1 in every state).
      textColorPrimary: c['on-primary'],
      textColorHoverPrimary: c['on-primary'],
      textColorPressedPrimary: c['on-primary'],
      textColorFocusPrimary: c['on-primary'],
      colorFocusPrimary: c['primary-hover'],
      // Disabled primary: solid muted fill with readable text (opacity reset in app.css).
      colorDisabledPrimary: c['primary-disabled'],
      textColorDisabledPrimary: c['on-primary-disabled'],
      borderDisabledPrimary: `1px solid ${c['primary-disabled']}`,
      // Quaternary is only allowed for the three top-bar icon buttons (crx-toolbar-button):
      // a bg-300 fill on hover / press shows they can be pressed.
      colorQuaternaryHover: c['bg-300'],
      colorQuaternaryPressed: c['bg-300'],
    },
    Dialog: { borderRadius: s['radius-lg'] },
    Drawer: { color: c['bg-100'] },
    DataTable: {
      thColor: c['bg-200'],
      thColorHover: c['bg-300'],
      tdColor: c['bg-100'],
      tdColorHover: c['bg-200'],
      // Pinned columns (solid td / th colors above): a hairline at their inner edge plus a
      // shadow while the other columns scroll under them; darker on the dark theme to show.
      boxShadowAfter: `inset 1px 0 0 ${tableBorder}, inset 12px 0 8px -12px ${pinShadow(theme)}`,
      boxShadowBefore: `inset -1px 0 0 ${tableBorder}, inset -12px 0 8px -12px ${pinShadow(theme)}`,
      borderColor: tableBorder,
      thTextColor: c['ink-muted'],
      tdTextColor: c.ink,
      thFontWeight: '600',
      borderRadius: s['radius-lg'],
      // 14 / 20 fits the 32px compact row: 4px padding top and bottom + 1px hairline.
      fontSizeSmall: ty.table.size,
      lineHeight: ty.table.line,
      thPaddingSmall: `0 ${s['space-2']}`,
      tdPaddingSmall: `4px ${s['space-2']}`,
    },
    // Side menu: the current path (the selected item, and the group holding it) is accent in
    // every state; only the selected item has a fill. Hover on other items stays bg-200.
    Menu: {
      itemTextColor: c['ink-muted'],
      itemIconColor: c['ink-muted'],
      itemTextColorHover: c.ink,
      itemIconColorHover: c.ink,
      itemColorHover: c['bg-200'],
      itemColorActive: c['nav-selected-bg'],
      itemColorActiveHover: c['nav-selected-bg'],
      itemColorActiveCollapsed: c['nav-selected-bg'],
      itemTextColorActive: c.accent,
      itemTextColorActiveHover: c.accent,
      itemTextColorChildActive: c.accent,
      itemTextColorChildActiveHover: c.accent,
      itemIconColorActive: c.accent,
      itemIconColorActiveHover: c.accent,
      itemIconColorChildActive: c.accent,
      itemIconColorChildActiveHover: c.accent,
      // Every collapsed icon; the current one is accent through App.vue.
      itemIconColorCollapsed: c['ink-muted'],
      arrowColorActive: c.accent,
      arrowColorActiveHover: c.accent,
      arrowColorChildActive: c.accent,
      arrowColorChildActiveHover: c.accent,
      itemHeight: '36px',
      peers: {
        // The hover popup of a group while the menu is collapsed.
        Dropdown: {
          optionColorHover: c['bg-200'],
          optionColorActive: c['nav-selected-bg'],
          optionTextColorActive: c.accent,
          optionTextColorChildActive: c.accent,
        },
      },
    },
    Tabs: {
      tabTextColorActiveLine: c.accent,
      tabTextColorHoverLine: c.accent,
      barColor: c.accent,
    },
    // Input also styles the text fields inside DatePicker and InputNumber.
    Input: {
      border: inputBorder,
      borderHover: inputBorderHover,
      borderFocus: accentBorder,
      boxShadowFocus: c['glow-focus'],
      caretColor: c.accent,
    },
    InternalSelection: {
      border: inputBorder,
      borderHover: inputBorderHover,
      borderFocus: accentBorder,
      borderActive: accentBorder,
      boxShadowFocus: c['glow-focus'],
      boxShadowActive: c['glow-focus'],
      caretColor: c.accent,
    },
    // Selected states drawn on a primary fill use on-primary for text and marks, like the
    // primary button; Naive UI defaults to the (dark) base / surface color in the dark theme.
    Checkbox: {
      border: inputBorder,
      borderFocus: accentBorder,
      boxShadowFocus: c['glow-focus'],
      checkMarkColor: c['on-primary'],
    },
    Radio: {
      boxShadow: `inset 0 0 0 1px ${c['input-border']}`,
      boxShadowHover: `inset 0 0 0 1px ${c['input-border-hover']}`,
      boxShadowFocus: `inset 0 0 0 1px ${c.accent}, ${c['glow-focus']}`,
      buttonBorderColor: c['input-border'],
      buttonBorderColorHover: c['input-border-hover'],
      buttonBoxShadowFocus: `inset 0 0 0 1px ${c.accent}, ${c['glow-focus']}`,
      // Only the dark theme fills the checked button; light keeps a white fill with primary text.
      ...(theme === 'dark'
        ? { buttonColorActive: c.primary, buttonTextColorActive: c['on-primary'] }
        : {}),
    },
    DatePicker: { itemTextColorActive: c['on-primary'] },
    Steps: { indicatorTextColorProcess: c['on-primary'] },
    Tag: { borderRadius: s['radius-sm'], textColorChecked: c['on-primary'] },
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

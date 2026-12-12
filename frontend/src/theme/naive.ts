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

export function buildThemeOverrides(theme: ThemeName): GlobalThemeOverrides {
  // DS v2 carries the owner's dark status colors (GitHub green badge, V2-Q3), so no theme
  // needs local overrides any more.
  const c = themeTokens[theme]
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
      // Danger buttons and form errors (DS v2 `danger`); critical status badges keep their
      // own status-critical colors through StatusBadge.
      errorColor: c.danger,
      errorColorHover: c.danger,
      errorColorPressed: c.danger,
      errorColorSuppl: c.danger,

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
      boxShadow1: c['shadow-card'],
      boxShadow2: c['elevation-overlay'],
      boxShadow3: c['elevation-overlay'],
    },
    Card: {
      color: c['bg-100'],
      colorModal: c['bg-100'],
      // DS v2 Card: light cards have no frame (soft shadow on the cool page); the dark
      // shadow-card already draws a 1px hairline ring.
      borderColor: 'transparent',
      borderRadius: s['radius-lg'],
      boxShadow: c['shadow-card'],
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
    // Side menu (DS v2 AppShell.md): on the dark side bar in both themes. Items are sidebar-ink
    // (hover: sidebar-hover fill); the selected item is a pill in nav-selected-bg with
    // nav-selected-ink, and the group holding it stays sidebar-ink, in bold through Naive UI's
    // child-active state. App.vue mutes the sub-items and frames the pill.
    Menu: {
      borderRadius: s['radius-pill'],
      itemTextColor: c['sidebar-ink'],
      itemIconColor: c['sidebar-ink'],
      itemTextColorHover: c['sidebar-ink'],
      itemIconColorHover: c['sidebar-ink'],
      itemColorHover: c['sidebar-hover'],
      itemColorActive: c['nav-selected-bg'],
      itemColorActiveHover: c['nav-selected-bg'],
      itemColorActiveCollapsed: c['nav-selected-bg'],
      itemTextColorActive: c['nav-selected-ink'],
      itemTextColorActiveHover: c['nav-selected-ink'],
      itemTextColorChildActive: c['sidebar-ink'],
      itemTextColorChildActiveHover: c['sidebar-ink'],
      itemIconColorActive: c['nav-selected-ink'],
      itemIconColorActiveHover: c['nav-selected-ink'],
      itemIconColorChildActive: c['sidebar-ink'],
      itemIconColorChildActiveHover: c['sidebar-ink'],
      // Every collapsed icon; the current one is nav-selected-ink through App.vue.
      itemIconColorCollapsed: c['sidebar-ink'],
      arrowColor: c['sidebar-muted'],
      arrowColorHover: c['sidebar-ink'],
      arrowColorActive: c['nav-selected-ink'],
      arrowColorActiveHover: c['nav-selected-ink'],
      arrowColorChildActive: c['sidebar-ink'],
      arrowColorChildActiveHover: c['sidebar-ink'],
      itemHeight: '40px',
      fontSize: ty.body.size,
      peers: {
        // The hover popup of a group while the menu is collapsed: a normal surface (bg-100),
        // so the open page is marked in accent on a bg-300 fill.
        Dropdown: {
          optionColorHover: c['bg-200'],
          optionColorActive: c['bg-300'],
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
  }
}

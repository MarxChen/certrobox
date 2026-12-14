// @vitest-environment node
/**
 * Page frame (docs/decisions.md「整頁版面與側欄」, DS v2 AppShell.md): the shell is at least the
 * window's height, so the background reaches the bottom of short pages; the floating side menu
 * (full height) and the floating top bar are sticky.
 *
 * happy-dom does not apply SFC styles, so the rules are read from the component sources (like
 * AppBreadcrumb.spec.ts). The mounted structure is checked in views/pages.spec.ts.
 */

import { readFileSync } from 'node:fs'

import { describe, expect, it } from 'vitest'

import appSource from './App.vue?raw'
import userMenuSource from './components/AppUserMenu.vue?raw'
import cardHeaderSource from './components/CardHeader.vue?raw'
import searchSource from './components/GlobalSearch.vue?raw'
import pageHeaderSource from './components/PageHeader.vue?raw'
import loginSource from './views/LoginView.vue?raw'

// CSS is not served raw under Vitest; read the file itself (as AppBreadcrumb.spec.ts does).
const appCss = readFileSync(new URL('./styles/app.css', import.meta.url), 'utf8')

/** The declarations of the rule whose selector is exactly `selector`, in the `<style>` blocks. */
function declarations(source: string, selector: string): string[] {
  const styles = [...source.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)].map((m) => m[1]).join('\n')
  const css = styles.replace(/\/\*[\s\S]*?\*\//g, '')
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  // The whole selector of the rule, not one of a list (".a,\n.b {").
  const rule = new RegExp(`(?:^|\\})\\s*${escaped}\\s*\\{([^}]*)\\}`).exec(css)
  expect(rule, `${selector} rule`).not.toBeNull()
  return (rule?.[1] ?? '')
    .split(';')
    .map((d) => d.trim().replace(/\s+/g, ' '))
    .filter(Boolean)
}

describe('side menu', () => {
  const css = appSource.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\s+/g, ' ')

  it('marks the selected item with a framed pill, without the v1 "[ ]" or tree lines', () => {
    expect(css).toContain(
      '.app-sider .n-menu .n-menu-item-content--selected::before, ' +
        '.app-sider .n-menu.n-menu--collapsed .n-menu-item-content--selected::before, ' +
        '.app-sider .n-menu.n-menu--collapsed .n-menu-item-content--child-active::before ' +
        '{ left: 8px; right: 8px; box-shadow: inset 0 0 0 1px var(--nav-selected-border); }',
    )
    // The v1 brackets and tree lines are gone.
    expect(css).not.toMatch(/--nav-branch-x|--nav-item-gap|inset 2px 0 0 var\(--accent\)/)
    expect(appSource).not.toMatch(/[├└│─]/)
  })

  it('collapsed: the group holding the open page carries the pill and its icon color', () => {
    const collapsed = '.app-sider .n-menu.n-menu--collapsed'
    expect(css).toContain(
      `${collapsed} .n-menu-item-content.n-menu-item-content--child-active::before { background-color: var(--nav-selected-bg); }`,
    )
    expect(css).toContain(
      `${collapsed} .n-menu-item-content--selected .n-menu-item-content__icon, ` +
        `${collapsed} .n-menu-item-content--child-active .n-menu-item-content__icon { color: var(--nav-selected-ink); }`,
    )
  })

  it('sub-items are 34px rows in the muted side bar color', () => {
    expect(declarations(appSource, '.app-sider .n-submenu-children .n-menu-item')).toEqual([
      'height: 34px',
    ])
    expect(css).toMatch(
      /\.app-sider \.n-submenu-children \.n-menu-item-content:not\(\.n-menu-item-content--selected\) \.n-menu-item-content-header \{ color: var\(--sidebar-muted\); \}/,
    )
  })

  it('is dark in both themes, rounded, and only the menu scrolls (the footer stays)', () => {
    const sider = declarations(appSource, '.app-sider')
    expect(sider).toContain('background: var(--sidebar-bg)')
    expect(sider).toContain('border-radius: var(--radius-xl)')
    expect(sider).toContain('width: var(--sidebar-width)')
    expect(declarations(appSource, '.app-sider--collapsed')).toEqual([
      'width: var(--sidebar-collapsed-width)',
    ])
    expect(declarations(appSource, '.app-sider__menu')).toEqual([
      'flex: 1',
      'min-height: 0',
      'overflow: hidden auto',
    ])
  })
})

describe('page frame', () => {
  it('the app shell is at least the window height, with the page gutter around its parts', () => {
    const shell = declarations(appSource, '.app-shell')
    expect(shell).toContain('min-height: 100vh')
    expect(shell).toContain('display: flex')
    expect(shell).toContain('padding: var(--page-gutter)')
    expect(shell).toContain('gap: var(--page-gutter)')
    expect(shell).toContain('background: var(--bg-000)')
    // The column beside the side menu fills the rest; the content area the rest of that.
    const body = declarations(appSource, '.app-body')
    expect(body).toContain('flex: 1')
    expect(body).toContain('flex-direction: column')
    expect(declarations(appSource, '.app-main')).toContain('flex: 1')
  })

  it('the top bar is a floating card that sticks below the gutter', () => {
    const header = declarations(appSource, '.app-header')
    expect(header).toContain('position: sticky')
    expect(header).toContain('top: var(--page-gutter)')
    expect(header).toContain('height: var(--header-height)')
    expect(header).toContain('border-radius: var(--radius-xl)')
    expect(header).toContain('background: var(--bg-100)')
    // The second shadow paints the gutter above it, so scrolled content never shows there.
    expect(header.find((d) => d.startsWith('box-shadow:'))).toBe(
      'box-shadow: var(--shadow-card), 0 calc(-1 * var(--page-gutter)) 0 var(--page-gutter) var(--bg-000)',
    )
  })

  it('the side menu sticks at the full window height minus the gutters', () => {
    const sider = declarations(appSource, '.app-sider')
    expect(sider).toContain('position: sticky')
    expect(sider).toContain('top: var(--page-gutter)')
    expect(sider).toContain('height: calc(100vh - 2 * var(--page-gutter))')
    // Sticky needs the side menu not to stretch to the content's height.
    expect(declarations(appSource, '.app-shell')).toContain('align-items: flex-start')
  })

  it('no glass or brand glow is left on the frame', () => {
    expect(appSource).not.toMatch(/glass|backdrop-filter|radial-gradient|--brand-violet/)
  })

  it('the top bar fits its own width: tagline, search, name and word mark give way in turn', () => {
    const flat = (source: string) => source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\s+/g, ' ')
    // The top bar is the container: with the side menu open it is much narrower than the window.
    expect(declarations(appSource, '.app-header')).toContain('container: crx-header / inline-size')
    // The tagline stays on one line, and is dropped rather than squeezed (owner 2026-12-14).
    expect(declarations(appSource, '.app-tagline')).toContain('white-space: nowrap')
    expect(flat(appSource)).toContain(
      '@container crx-header (max-width: 920px) { .app-tagline { display: none; } }',
    )
    expect(flat(searchSource)).toMatch(
      /@container crx-header \(max-width: 780px\) \{ \.crx-search \{ width: 40px;/,
    )
    expect(flat(userMenuSource)).toMatch(
      /@container crx-header \(max-width: 600px\) \{[^@]*\.user-menu__name \{ display: none; \}/,
    )
    expect(flat(appSource)).toContain(
      '@container crx-header (max-width: 600px) { .app-brand .brand__text { display: none; } }',
    )
    // The name stays in the button's accessible name.
    expect(userMenuSource).toContain(':aria-label="`${t(\'nav.userMenu\')}: ${name}`"')
    expect(flat(appSource)).toContain(
      '@media (max-width: 480px) { .app-brand .brand__text { display: none; } }',
    )
    // With the wordmark hidden, the home link still has a name.
    expect(appSource).toContain(':aria-label="t(\'app.name\')"')
  })

  it('table tools start at the left and headers are not uppercased (WP-3)', () => {
    const sheet = `<style>${appCss}</style>`
    const tools = declarations(sheet, '.crx-table-tools')
    expect(tools).toContain('justify-content: flex-start')
    const th = declarations(sheet, '.n-data-table .n-data-table-th')
    expect(th.join(';')).not.toMatch(/text-transform|letter-spacing/)
    // The page title comes from components.css (display); app.css no longer overrides it.
    expect(appCss).not.toMatch(/\.crx-page-title\s*\{/)
    // A toolbar left empty by permissions takes no space under the title.
    expect(declarations(sheet, '.crx-toolbar:empty')).toContain('display: none')
  })

  it('page and card actions follow their title on one row, from a fixed start (owner 2026-12-13)', () => {
    expect(declarations(pageHeaderSource, '.page-header')).toEqual(
      expect.arrayContaining(['display: flex', 'flex-wrap: wrap', 'align-items: center']),
    )
    // One anchor for both, so page and card buttons line up.
    expect(appCss).toMatch(/--crx-action-start:\s*\d+px/)
    expect(declarations(pageHeaderSource, '.page-header .crx-page-title')).toContain(
      'min-width: calc(var(--crx-action-start) - var(--space-5))',
    )
    expect(declarations(cardHeaderSource, '.card-header')).toEqual(
      expect.arrayContaining(['display: flex', 'flex-wrap: wrap', 'align-items: center']),
    )
    expect(declarations(cardHeaderSource, '.card-header__title')).toContain(
      'min-width: calc(var(--crx-action-start) - 2 * var(--space-5))',
    )
  })

  it('the login page (no top bar) fills the window by itself', () => {
    expect(declarations(loginSource, '.login-page')).toContain('min-height: 100vh')
    // The card sits near the top, not in the vertical middle (owner's request 2026-12-13).
    expect(declarations(loginSource, '.login-page')).toContain('justify-content: flex-start')
  })

  it('no height: 100% chain is left (it stopped the background at the first screen)', () => {
    expect(declarations(appSource, '.app-shell')).not.toContain('height: 100%')
    expect(appSource).not.toMatch(/<n-layout\b/)
  })
})

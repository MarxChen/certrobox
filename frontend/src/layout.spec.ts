/**
 * Page frame (docs/decisions.md「整頁版面與側欄」): the shell is at least the window's height,
 * so the background reaches the bottom of short pages; the top bar and the side menu are sticky
 * and the side menu has the full height below the top bar.
 *
 * happy-dom does not apply SFC styles, so the rules are read from the component sources (like
 * AppBreadcrumb.spec.ts). The mounted structure is checked in views/pages.spec.ts.
 */

import { describe, expect, it } from 'vitest'

import appSource from './App.vue?raw'
import loginSource from './views/LoginView.vue?raw'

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
  const CHILD = '.app-sider .n-submenu-children .n-menu-item'

  it('draws the tree lines with pseudo-elements, "├" and "└" for the last sub-item', () => {
    const trunk = declarations(appSource, `${CHILD}::before`)
    expect(trunk).toEqual(['top: calc(-1 * var(--nav-item-gap))', 'bottom: 0', 'width: 1px'])
    // The last trunk ends at the bottom edge of the 1px branch (top: 50%).
    expect(declarations(appSource, `${CHILD}:last-child::before`)).toEqual([
      'bottom: calc(50% - 1px)',
    ])
    expect(declarations(appSource, `${CHILD}::after`)).toEqual([
      'top: 50%',
      'width: 14px',
      'height: 1px',
    ])
    // No line characters in the labels.
    expect(appSource.replace(/\/\*[\s\S]*?\*\//g, '')).not.toMatch(/[├└│─]/)
  })

  it('collapsed: the current icon is accent on nav-selected-bg', () => {
    const css = appSource.replace(/\s+/g, ' ')
    const collapsed = '.app-sider .n-menu.n-menu--collapsed'
    expect(css).toContain(
      `${collapsed} .n-menu-item-content--selected .n-menu-item-content__icon, ` +
        `${collapsed} .n-menu-item-content--child-active .n-menu-item-content__icon { color: var(--accent); }`,
    )
    expect(css).toContain(
      `${collapsed} .n-menu-item-content.n-menu-item-content--child-active::before { background-color: var(--nav-selected-bg); }`,
    )
  })
})

describe('page frame', () => {
  it('the app shell is at least the window height', () => {
    const shell = declarations(appSource, '.app-shell')
    expect(shell).toContain('min-height: 100vh')
    expect(shell).toContain('display: flex')
    expect(shell).toContain('flex-direction: column')
    expect(shell).toContain('--crx-header-height: 56px')
    // The body fills the rest, and the content area the rest of that.
    expect(declarations(appSource, '.app-body')).toContain('flex: 1')
    expect(declarations(appSource, '.app-main')).toContain('flex: 1')
  })

  it('the top bar sticks to the top', () => {
    const header = declarations(appSource, '.app-header')
    expect(header).toContain('position: sticky')
    expect(header).toContain('top: 0')
    expect(header).toContain('height: var(--crx-header-height)')
  })

  it('the side menu sticks below the top bar at full height and scrolls on its own', () => {
    const sider = declarations(appSource, '.app-sider')
    expect(sider).toContain('position: sticky')
    expect(sider).toContain('top: var(--crx-header-height)')
    expect(sider).toContain('height: calc(100vh - var(--crx-header-height))')
    expect(sider).toContain('overflow: hidden auto')
    // Sticky needs the side menu not to stretch to the content's height.
    expect(declarations(appSource, '.app-body')).toContain('align-items: flex-start')
  })

  it('the login page (no top bar) fills the window by itself', () => {
    expect(declarations(loginSource, '.login-page')).toContain('min-height: 100vh')
  })

  it('no height: 100% chain is left (it stopped the background at the first screen)', () => {
    expect(declarations(appSource, '.app-shell')).not.toContain('height: 100%')
    expect(appSource).not.toMatch(/<n-layout\b/)
  })
})

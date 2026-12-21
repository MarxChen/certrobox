import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'

import { siderCollapsed, useCanvasFocusStore } from './canvasFocus'

describe('topology enlarged view (M5 WP-2d follow-up)', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('starts off and toggles on and off', () => {
    const focus = useCanvasFocusStore()
    expect(focus.active).toBe(false)
    focus.toggle()
    expect(focus.active).toBe(true)
    focus.toggle()
    expect(focus.active).toBe(false)
    focus.enter()
    focus.exit()
    expect(focus.active).toBe(false)
  })

  it('narrows the side menu while on and gives it back as it was', () => {
    // Expanded menu: icons only during the view, expanded again afterwards.
    expect(siderCollapsed(false, true)).toBe(true)
    expect(siderCollapsed(false, false)).toBe(false)
    // A menu the account keeps collapsed stays collapsed either way.
    expect(siderCollapsed(true, true)).toBe(true)
    expect(siderCollapsed(true, false)).toBe(true)
  })
})

/**
 * The side menu: the top-level pages, in order, and groups that expand into sub-items. Labels
 * come from each route's `meta.title` (a group has its own title).
 *
 * Every other page names its parent in `meta.parent` (see breadcrumbs.ts), so a nested page
 * highlights the menu item it sits under without being listed here. A group is not a page: its
 * name heads the breadcrumb of the pages under it ("使用者 › 本機帳號 › …") without a link.
 */

import {
  Affiliate,
  BuildingSkyscraper,
  Certificate,
  Home,
  ListDetails,
  Scan,
  Send,
  Settings,
  UserCircle,
  Users,
} from '@vicons/tabler'
import type { Component } from 'vue'

import type { Permission } from '@/auth/permissions'

export interface MenuItem {
  /** Route name. */
  name: string
  icon: Component
  /** Held anywhere (the route's own `meta.permission` still guards the page). */
  permission?: Permission
}

/** A sub-item of a group: a page, without an icon of its own. */
export interface MenuChild {
  name: string
  permission?: Permission
}

export interface MenuGroup {
  /** Menu key; not a route. */
  key: string
  /** i18n key of the group's label. */
  title: string
  icon: Component
  children: readonly MenuChild[]
}

export type MenuEntry = MenuItem | MenuGroup

export function isGroup(entry: MenuEntry): entry is MenuGroup {
  return 'children' in entry
}

export const MENU: readonly MenuEntry[] = [
  { name: 'home', icon: Home },
  { name: 'certificates', icon: Certificate, permission: 'cert.read' },
  // UI v2 V2-Q1 B: the certificate topology (design v5 憑證關聯圖), right after certificates.
  { name: 'topology', icon: Affiliate, permission: 'cert.read' },
  // Push (M4 W4-a): the targets certificates go to, and the push records.
  {
    key: 'push-group',
    title: 'nav.push',
    icon: Send,
    children: [
      { name: 'targets', permission: 'cert.read' },
      { name: 'push-jobs', permission: 'cert.read' },
    ],
  },
  // Inspection (M3-Q24): the trust stores sit here because only the inspection uses them.
  {
    key: 'inspection-group',
    title: 'nav.inspection',
    icon: Scan,
    children: [
      { name: 'inspection-new', permission: 'inspect.run' },
      { name: 'inspections', permission: 'inspect.read' },
      { name: 'replacement-policies', permission: 'inspect.read' },
      { name: 'trust-stores', permission: 'cert.read' },
    ],
  },
  { name: 'tenants', icon: BuildingSkyscraper, permission: 'tenant.read' },
  {
    key: 'users-group',
    title: 'nav.users',
    icon: Users,
    children: [
      { name: 'users', permission: 'user.read' },
      { name: 'user-sources', permission: 'idp.manage' },
      { name: 'password-policies', permission: 'password_policy.manage' },
    ],
  },
  { name: 'audit', icon: ListDetails, permission: 'audit.read' },
  { name: 'settings', icon: Settings, permission: 'settings.manage' },
  { name: 'account', icon: UserCircle },
]

export const MENU_GROUPS: readonly MenuGroup[] = MENU.filter(isGroup)

/** Route names of every menu page, top-level items and group sub-items alike. */
export const MENU_NAMES: ReadonlySet<string> = new Set(
  MENU.flatMap((entry) => (isGroup(entry) ? entry.children.map((c) => c.name) : [entry.name])),
)

/** The group a menu page sits in, if any. */
export function groupOf(name: string): MenuGroup | undefined {
  return MENU_GROUPS.find((group) => group.children.some((child) => child.name === name))
}

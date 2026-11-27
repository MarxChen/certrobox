/**
 * The side menu: the top-level pages, in order. Labels come from each route's `meta.title`.
 *
 * Every other page names its parent in `meta.parent` (see breadcrumbs.ts), so a nested page
 * highlights the menu item it sits under without being listed here.
 */

import {
  BuildingSkyscraper,
  Home,
  ListDetails,
  Settings,
  ShieldLock,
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

export const MENU: readonly MenuItem[] = [
  { name: 'home', icon: Home },
  { name: 'tenants', icon: BuildingSkyscraper, permission: 'tenant.read' },
  { name: 'users', icon: Users, permission: 'user.read' },
  { name: 'password-policies', icon: ShieldLock, permission: 'password_policy.manage' },
  { name: 'audit', icon: ListDetails, permission: 'audit.read' },
  { name: 'settings', icon: Settings, permission: 'settings.manage' },
  { name: 'account', icon: UserCircle },
]

export const MENU_NAMES: ReadonlySet<string> = new Set(MENU.map((item) => item.name))

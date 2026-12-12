import { api } from './client'

/** Trust stores evaluated by the inspection (M3-Q02 P1). */
export type TrustPlatform = 'microsoft' | 'apple' | 'chrome' | 'mozilla' | 'android'
export const TRUST_PLATFORMS: readonly TrustPlatform[] = [
  'microsoft',
  'apple',
  'chrome',
  'mozilla',
  'android',
]

export type TrustStoreSource = 'online' | 'upload'
export type TrustRefreshResult = 'created' | 'unchanged' | 'failed'

export interface ActiveVersion {
  id: string
  created_at: string
  source: TrustStoreSource
  root_count: number
}

export interface TrustStorePlatform {
  platform: TrustPlatform
  source_url: string
  active: ActiveVersion | null
  version_count: number
  refresh_requested_at: string | null
  /** An update was asked for and the worker has not answered yet. */
  refresh_pending: boolean
  last_checked_at: string | null
  last_result: TrustRefreshResult | null
  last_error_code: string | null
}

export interface TrustStores {
  auto_update: boolean
  max_bytes: number
  upload_max_bytes: number
  /** Update, upload and switch versions (system administrators). */
  can_manage: boolean
  platforms: TrustStorePlatform[]
}

export interface TrustStoreVersion {
  id: string
  platform: TrustPlatform
  created_at: string
  source: TrustStoreSource
  /** The download URL, or "upload". */
  source_ref: string
  root_count: number
  skipped_count: number
  invalid_count: number
  is_active: boolean
  /** Null for scheduled updates (the system). */
  created_by: string | null
}

export interface TrustRoot {
  sha256: string
  subject: string
  issuer: string
  not_before: string
  not_after: string
  /** The source's own status and constraint columns, as published. */
  attrs: Record<string, string>
}

export interface TrustStoreImport {
  result: TrustRefreshResult
  version_id: string | null
  root_count: number
  skipped_count: number
  invalid_count: number
}

const BASE = '/api/trust-stores'

export const trustStoresApi = {
  /** `background`: the page polling a pending refresh (does not extend the idle logout). */
  list: (background = false) => api<TrustStores>(BASE, { background }),
  versions: (platform: TrustPlatform, background = false) =>
    api<TrustStoreVersion[]>(`${BASE}/${platform}/versions`, { background }),
  roots: (platform: TrustPlatform, versionId: string) =>
    api<TrustRoot[]>(`${BASE}/${platform}/versions/${encodeURIComponent(versionId)}/roots`),
  refresh: (platform: TrustPlatform) =>
    api<{ queued: boolean }>(`${BASE}/${platform}/refresh`, { method: 'POST' }),
  /** `content`: the file, base64-encoded. */
  upload: (platform: TrustPlatform, content: string) =>
    api<TrustStoreImport>(`${BASE}/${platform}/upload`, { method: 'POST', body: { content } }),
  activate: (platform: TrustPlatform, versionId: string) =>
    api<TrustStoreVersion>(
      `${BASE}/${platform}/versions/${encodeURIComponent(versionId)}/activate`,
      { method: 'POST' },
    ),
}

export function isTrustPlatform(value: string): value is TrustPlatform {
  return (TRUST_PLATFORMS as readonly string[]).includes(value)
}

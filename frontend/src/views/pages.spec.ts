/**
 * Smoke test: every routed page mounts without throwing, and renders something.
 *
 * Pages are mounted through a RouterView (so lazy components and route props resolve as in
 * the app), inside the Naive UI providers, with the API mocked at `fetch`. Every route of the
 * real router is covered automatically, so new pages are included without editing this file.
 * A page that calls an endpoint this mock does not know fails the test: add the endpoint to
 * `respond` below. Errors are caught through Vue's errorHandler, which also receives errors
 * from setup, render, and async lifecycle hooks such as onMounted loaders.
 */

import { NConfigProvider, NDialogProvider, NMessageProvider } from 'naive-ui'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createApp, h, type App as VueApp } from 'vue'
import { RouterView, createMemoryHistory, createRouter, type Router } from 'vue-router'

import type { Me } from '@/api/auth'
import type { EffectivePasswordPolicy, PasswordPolicy } from '@/api/passwordPolicies'
import type { Permission } from '@/auth/permissions'
import App from '@/App.vue'
import { i18n } from '@/i18n'
import { router as appRouter } from '@/router'
import { hasCycle, trailOf } from '@/router/breadcrumbs'
import { MENU, MENU_GROUPS, MENU_NAMES } from '@/router/menu'
import { useAuthStore } from '@/stores/auth'
import { usePreferencesStore } from '@/stores/preferences'

const ALL_PERMISSIONS: Permission[] = [
  'tenant.create',
  'tenant.delete',
  'tenant.read',
  'tenant.update',
  'site.create',
  'site.delete',
  'site.read',
  'site.update',
  'user.read',
  'user.manage',
  'trusted_ip.manage',
  'password_policy.manage',
  'idp.manage',
  'audit.read',
  'settings.manage',
  'cert.read',
  'cert.write',
  'cert.key_download',
  'push.execute',
  'target.manage',
  'inspect.run',
  'inspect.read',
  'policy.manage',
]

const NOW = '2026-11-27T00:00:00+00:00'
const TENANT = {
  id: 't1',
  name: 'Acme',
  contact: null,
  expiry_threshold_days: 30,
  expiry_urgent_days: 7,
  created_at: NOW,
}
const SITE = {
  id: 's1',
  tenant_id: 't1',
  name: 'DC1',
  kind: 'datacenter',
  description: null,
  created_at: NOW,
}
const USER = {
  id: 'u2',
  tenant_id: 't1',
  account_type: 'local',
  username: 'bob',
  email: null,
  display_name: 'Bob',
  is_active: true,
  totp_enabled: false,
  must_change_password: false,
  can_edit_own_trusted_ips: false,
  locked_until: null,
  last_login_at: null,
  password_policy_id: null,
  password_changed_at: NOW,
  created_at: NOW,
}
const ROLE = { id: 'r1', role: 'readonly', tenant_id: 't1', site_id: null, created_at: NOW }
const RULES = {
  min_length: 12,
  min_upper: 0,
  min_lower: 0,
  min_digit: 1,
  min_symbol: 0,
  max_age_days: 90,
  expiry_reminder_days: 7,
  history_count: 3,
  lockout_max_failures: 5,
  lockout_minutes: 15,
  check_common_passwords: true,
  check_username: true,
  require_totp: false,
}
const POLICY: PasswordPolicy = {
  ...RULES,
  id: 'p1',
  tenant_id: null,
  name: 'predefined-pwd-rule',
  description: '依據 NIST SP 800-63B',
  is_default: true,
  created_at: NOW,
  updated_at: NOW,
  user_count: 0,
  looser_than_system_default: [],
}
const TENANT_POLICY: PasswordPolicy = {
  ...POLICY,
  id: 'p2',
  tenant_id: 't1',
  name: 'Acme',
  description: null,
  is_default: false,
  looser_than_system_default: ['min_length'],
}
const EFFECTIVE: EffectivePasswordPolicy = {
  applies: true,
  policy: TENANT_POLICY,
  source: 'tenant_default',
  rules: RULES,
  password_changed_at: NOW,
  password_expires_at: '2027-02-25T00:00:00+00:00',
  password_expiry_reminder: false,
}
const AUDIT = {
  id: 1,
  ts: NOW,
  tenant_id: 't1',
  site_id: null,
  actor_user_id: 'u1',
  actor_label: 'root',
  source_ip: '198.51.100.1',
  action: 'user.create',
  object_type: 'user',
  object_id: 'u2',
  result: 'success',
  reason: null,
  trace_id: 'abc',
  details: { username: 'bob' },
  prev_hash: '0'.repeat(64),
  hash: 'f'.repeat(64),
  tenant_name: 'Acme',
  site_name: null,
  target_name: 'PVE249',
  certificate_name: 'www.example.com',
}
const TRUSTED_IPS = { entries: [], max_entries: 10, can_edit: true, client_ip: '198.51.100.1' }
const CERT_VERSION = {
  id: 'v1',
  version_no: 1,
  is_current: true,
  fingerprint_sha256: 'a'.repeat(64),
  subject_dn: 'CN=www.example.com',
  issuer_dn: 'CN=Test CA',
  serial_number: '1a2b',
  not_before: NOW,
  not_after: '2027-11-27T00:00:00+00:00',
  san: [{ type: 'dns', value: 'www.example.com' }],
  chain_length: 1,
  source: 'upload',
  key_reused: false,
  created_at: NOW,
}
const CERTIFICATE = {
  id: 'c1',
  tenant_id: 't1',
  name: 'www',
  tags: ['web'],
  site_ids: ['s1'],
  expiry_notify_days: null,
  current_version: CERT_VERSION,
  created_at: NOW,
  updated_at: NOW,
  days_remaining: 365,
  expiry_status: 'valid',
  threshold_days: 30,
  urgent_days: 7,
  version_count: 1,
  pending_csr: false,
}
const CHAIN_ENTRY = {
  kind: 'leaf',
  subject_dn: 'CN=www.example.com',
  issuer_dn: 'CN=Test CA',
  self_signed: false,
  fingerprint_sha256: 'a'.repeat(64),
  serial_number: '1a2b',
  not_before: NOW,
  not_after: '2027-11-27T00:00:00+00:00',
}
const IMPORT_OPTIONS = {
  private_key_upload_enabled: true,
  max_bytes: 1048576,
  max_files: 10,
  max_certs: 20,
  password_max_length: 256,
}
const DOWNLOAD_OPTIONS = {
  private_key_download_enabled: true,
  pfx_password_min_length: 12,
  pfx_password_max_length: 128,
  pfx_algorithms: ['aes256', '3des'],
  reason_max_length: 500,
  reauth_max_age_minutes: 5,
}
const CSR = {
  id: 'csr1',
  certificate_id: 'c1',
  algorithm: 'rsa2048',
  subject_dn: 'CN=www.example.com',
  san: [{ type: 'dns', value: 'www.example.com' }],
  public_key_sha256: 'b'.repeat(64),
  status: 'pending',
  version_id: null,
  created_by: 'u1',
  created_at: NOW,
  closed_at: null,
}
const IDP = {
  id: 'idp1',
  tenant_id: 't1',
  tenant_name: 'Acme',
  type: 'oidc',
  name: 'Acme Google',
  enabled: true,
  configured: true,
  missing: [],
  config: {
    issuer: 'https://accounts.google.com',
    client_id: 'cid',
    scopes: ['openid', 'email', 'profile'],
    token_auth_method: 'client_secret_basic',
    name_claim: 'name',
    hosted_domain: null,
  },
  secrets_set: ['client_secret'],
  domains: ['acme.test'],
  auto_create: false,
  default_role: 'readonly',
  role_mappings: [],
  require_totp: false,
  cert_not_after: null,
  created_at: NOW,
  updated_at: NOW,
  redirect_urls: {
    entity_id: null,
    acs_url: null,
    metadata_url: null,
    redirect_uri: 'https://localhost:8443/api/auth/sso/oidc/idp1/callback',
  },
  login_url: 'https://localhost:8443/api/auth/sso/idp1/start',
  sp_cert: null,
  idp_certs: [],
  discovery: { fetched_at: NOW, expires_at: NOW },
}

const TRUST_STORES = {
  auto_update: true,
  max_bytes: 8 * 1024 * 1024,
  upload_max_bytes: 7 * 1024 * 1024,
  can_manage: true,
  platforms: [
    {
      platform: 'mozilla',
      source_url:
        'https://ccadb.my.salesforce-sites.com/ccadb/Report?Name=MozillaTLSServerAuthenticationCSV',
      active: { id: 'tv1', created_at: NOW, source: 'online', root_count: 1 },
      version_count: 2,
      refresh_requested_at: null,
      refresh_pending: false,
      last_checked_at: NOW,
      last_result: 'failed',
      last_error_code: 'egress_timeout',
    },
    {
      platform: 'android',
      source_url: 'https://android.googlesource.com/x.tar.gz',
      active: null,
      version_count: 0,
      refresh_requested_at: null,
      refresh_pending: false,
      last_checked_at: null,
      last_result: null,
      last_error_code: null,
    },
  ],
}

const TRUST_VERSIONS = [
  {
    id: 'tv1',
    platform: 'mozilla',
    created_at: NOW,
    source: 'online',
    source_ref: TRUST_STORES.platforms[0]?.source_url,
    root_count: 1,
    skipped_count: 3,
    invalid_count: 0,
    is_active: true,
    created_by: null,
  },
  {
    id: 'tv0',
    platform: 'mozilla',
    created_at: NOW,
    source: 'upload',
    source_ref: 'upload',
    root_count: 1,
    skipped_count: 0,
    invalid_count: 0,
    is_active: false,
    created_by: 'root',
  },
]

const TRUST_ROOTS = [
  {
    sha256: 'a'.repeat(64),
    subject: 'CN=Test Root',
    issuer: 'CN=Test Root',
    not_before: NOW,
    not_after: NOW,
    attrs: { 'Mozilla Status': 'Included', 'Distrust for TLS After Date': '2026.04.15' },
  },
]

const POLICY_CERT = {
  sha256: 'c'.repeat(64),
  subject: 'CN=New Issuing CA,O=Test',
  issuer: 'CN=Test Root CA',
  not_before: NOW,
  not_after: '2030-01-01T00:00:00+00:00',
  pem: '-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----',
}
const REPLACEMENT_POLICY = {
  id: 'p1',
  tenant_id: null,
  name: 'TWCA 2026',
  description: null,
  enabled: true,
  new_intermediates: [POLICY_CERT],
  old_intermediates: [],
  expected_chain: null,
  issued_after: null,
  created_by: 'u1',
  created_at: NOW,
  updated_at: NOW,
}

const INSPECTION_OPTIONS = {
  wildcard_subdomains: ['www', 'mail'],
  max_lines: 20,
  max_targets: 50,
  max_outstanding: 100,
  file_max_bytes: 1048576,
  file_max_files: 10,
  file_max_certs: 20,
  private_key_upload_enabled: true,
}

const INSPECTION = {
  id: 'i1',
  batch_id: 'b1',
  kind: 'online',
  target: 'www.example.com',
  certificate_id: null,
  version_id: null,
  tenant_id: 't1',
  site_id: null,
  status: 'done',
  verdict: 'warning',
  error_code: null,
  key_pair_result: null,
  leaf_name: 'www.example.com',
  created_by: 'u1',
  created_at: NOW,
  started_at: NOW,
  finished_at: NOW,
}

const LEAF_SHA = 'a'.repeat(64)
const INTER_SHA = 'b'.repeat(64)
const ROOT_SHA = 'c'.repeat(64)

function reportCert(sha256: string, subject: string, issuer: string) {
  return {
    sha256,
    der_b64: 'MIIB',
    subject,
    issuer,
    serial: '1A2B',
    not_before: NOW,
    not_after: '2027-11-27T00:00:00+00:00',
    key: 'RSA 2048',
    signature_hash: 'sha256',
    is_ca: sha256 !== LEAF_SHA,
    self_signed: sha256 === ROOT_SHA,
    san_dns: sha256 === LEAF_SHA ? ['www.example.com'] : [],
    san_ip: [],
  }
}

function reportAddress(ip: string) {
  return {
    ip,
    probe_result: 'ok',
    tls_version: 'TLSv1.3',
    protocols: { tls1_0: 'unsupported', tls1_1: 'unsupported', tls1_2: 'supported', tls1_3: 'supported' },
    verdict: 'warning',
    certificates: [
      reportCert(LEAF_SHA, 'CN=www.example.com', 'CN=Test CA'),
      reportCert(INTER_SHA, 'CN=Test CA', 'CN=Test Root'),
      reportCert(ROOT_SHA, 'CN=Test Root', 'CN=Test Root'),
    ],
    sent: [
      { position: 1, expected_position: 2, sha256: INTER_SHA, role: 'intermediate' },
      { position: 2, expected_position: 1, sha256: LEAF_SHA, role: 'leaf' },
    ],
    expected_chain: [
      { sha256: LEAF_SHA, role: 'leaf', source: 'sent' },
      { sha256: INTER_SHA, role: 'intermediate', source: 'sent' },
      { sha256: ROOT_SHA, role: 'root', source: 'trust_store' },
    ],
    platforms: [
      {
        platform: 'mozilla',
        result: 'trusted',
        path: [LEAF_SHA, INTER_SHA, ROOT_SHA],
        reasons: [],
        store_version_id: 'tv1',
        constraints: {},
        unparsed: [],
      },
      {
        platform: 'android',
        result: 'untrusted',
        path: [],
        reasons: [{ code: 'no_trusted_root', sha256: null }],
        store_version_id: null,
        constraints: {},
        unparsed: [],
      },
    ],
    revocation: [
      { sha256: LEAF_SHA, status: 'good', method: 'ocsp', reason: null, revoked_at: null },
      { sha256: INTER_SHA, status: 'unknown', method: null, reason: 'revocation_no_url', revoked_at: null },
    ],
    server: { type: 'nginx', evidence: 'server' },
    findings: [
      { code: 'order_wrong', severity: 'warning', sha256: null, detail: { sent: ['2', '1'] } },
      {
        code: 'revocation_unknown',
        severity: 'warning',
        sha256: INTER_SHA,
        detail: { reason: 'revocation_no_url' },
      },
    ],
    policies: [{ policy_id: 'p1', name: 'TWCA 2026', status: 'not_done', reasons: ['policy_chain_has_errors'] }],
  }
}

const INSPECTION_DETAIL = {
  ...INSPECTION,
  report: {
    host: 'www.example.com',
    port: 443,
    sni: 'www.example.com',
    checked_at: NOW,
    verdict: 'warning',
    addresses: [reportAddress('192.0.2.10'), reportAddress('192.0.2.11')],
    findings: [],
  },
}

const DEVICE_KIND = {
  kind: 'proxmox',
  default_port: 8006,
  services: ['management'],
  params: {
    properties: { node: { type: 'string', title: 'Node', pattern: '^[A-Za-z0-9-]+$' } },
    required: ['node'],
  },
  credential: {
    properties: {
      token_id: { type: 'string', title: 'Token Id' },
      token_secret: { type: 'string', title: 'Token Secret', format: 'password', writeOnly: true },
    },
    required: ['token_id', 'token_secret'],
  },
  management_service: 'management',
  removable_services: ['management'],
}

// Locked, so the lock banner and its button render too.
const TARGET = {
  id: 'tg1',
  tenant_id: 't1',
  site_id: 's1',
  name: 'PVE249',
  kind: 'proxmox',
  host: 'pve249.example',
  port: 8006,
  ip: '10.16.0.249',
  params: { node: 'PVE249' },
  credential_set: true,
  credential_set_at: NOW,
  credential_public: { token_id: 'crx@pve!certrobox' },
  tls_pins: ['a'.repeat(64)],
  tls_pin_info: [
    {
      fingerprint: 'a'.repeat(64),
      subject: 'CN=pve249.example',
      issuer: 'CN=Lab CA',
      not_after: NOW,
      expiry_status: 'expired',
      source: 'fetch',
    },
  ],
  ssh_host_key_set: false,
  locked_at: NOW,
  lock_code: 'rollback_failed',
  lock_job_id: 'j1',
  binding_count: 1,
  created_at: NOW,
  updated_at: NOW,
}

const BINDING = {
  id: 'b1',
  tenant_id: 't1',
  target_id: 'tg1',
  target_name: 'PVE249',
  target_kind: 'proxmox',
  site_id: 's1',
  service: 'management',
  certificate_id: 'c1',
  certificate_name: 'www',
  confirm: null,
  current_version_id: 'v1',
  observed_fingerprint: 'a'.repeat(64),
  observed_at: NOW,
  check_address: 'pve249.example@10.16.0.249:8006',
  check_state: 'match',
  check_result: 'ok',
  checked_at: NOW,
  agent_id: null,
  created_at: NOW,
  updated_at: NOW,
}

// Finished with rollback_failed, so the detail page shows its lock banner too.
const PUSH_JOB = {
  id: 'j1',
  tenant_id: 't1',
  site_id: 's1',
  job_type: 'push',
  status: 'done',
  outcome: 'rollback_failed',
  code: 'device_rejected',
  trigger: 'manual',
  target_id: 'tg1',
  target_name: 'PVE249',
  target_kind: 'proxmox',
  service: 'management',
  binding_id: 'b1',
  certificate_id: 'c1',
  certificate_name: 'www',
  version_id: 'v1',
  version_no: 1,
  requested_by: 'u1',
  retry_of: null,
  attempt: 1,
  accept_no_rollback: false,
  pre_fingerprint: 'a'.repeat(64),
  post_fingerprint: null,
  next_retry_at: null,
  created_at: NOW,
  started_at: NOW,
  finished_at: NOW,
}

const NOTIFICATIONS_EMPTY = {
  push: { items: [], total: 0, unread: 0 },
  expiry: { items: [], total: 0, unread: 0 },
  pins: { items: [], total: 0, unread: 0 },
  seen_at: null,
  limit: 10,
  push_days: 7,
}

const NOTIFICATIONS = {
  push: { items: [PUSH_JOB], total: 3, unread: 1 },
  expiry: {
    items: [
      {
        certificate_id: 'c1',
        name: 'www',
        expiry_status: 'urgent',
        days_remaining: 3,
        not_after: NOW,
        since: NOW,
      },
    ],
    total: 1,
    unread: 0,
  },
  pins: {
    items: [{ target_id: 't1', name: 'FADC-804', kind: 'fortiadc', changed_at: NOW }],
    total: 1,
    unread: 1,
  },
  seen_at: null,
  limit: 10,
  push_days: 7,
}

const SEARCH_RESULT = {
  q: 'www',
  limit: 5,
  certificates: {
    items: [
      {
        id: 'c1',
        name: 'www',
        tenant_id: 't1',
        tenant_name: 'Acme',
        subject_dn: 'CN=www.example.com',
        expiry_status: 'valid',
        days_remaining: 80,
      },
    ],
    total: 7,
  },
  targets: {
    items: [
      {
        id: 'tg1',
        name: 'PVE249',
        kind: 'proxmox',
        host: '10.16.0.249',
        port: 8006,
        tenant_id: 't1',
        tenant_name: 'Acme',
        site_id: 's1',
        site_name: 'DC1',
      },
    ],
    total: 1,
  },
  organizations: { items: [], total: 0 },
}

const PUSH_JOB_DETAIL = {
  ...PUSH_JOB,
  steps: [
    { seq: 1, step: 'precheck', started_at: NOW, finished_at: NOW, ok: true, code: null, detail: null },
    {
      seq: 2,
      step: 'bind',
      started_at: NOW,
      finished_at: NOW,
      ok: false,
      code: 'device_rejected',
      detail: null,
    },
  ],
  result: { warnings: ['chain_incomplete'] },
}

function me(overrides: Partial<Me> = {}): Me {
  return {
    id: 'u1',
    username: 'root',
    display_name: null,
    email: null,
    tenant_id: null,
    totp_enabled: false,
    must_change_password: false,
    can_edit_own_trusted_ips: true,
    roles: [
      { role: 'system_admin', tenant_id: null, site_id: null, permissions: ALL_PERMISSIONS },
    ],
    permissions: ALL_PERMISSIONS,
    restriction: null,
    client_ip: '198.51.100.1',
    preferences: { theme: 'system', table_density: 'compact', sidebar_collapsed: false, tables: {} },
    password_expires_at: null,
    password_expiry_reminder: false,
    totp_required: false,
    account_type: 'local',
    session_idle_minutes: 30,
    session_idle_source: 'platform',
    session_idle_platform_minutes: 30,
    ...overrides,
  }
}

/** Mocked API: [method, path pattern, body]. */
function respond(currentMe: Me): [string, RegExp, unknown][] {
  return [
    ['GET', /^\/health$/, { status: 'ok', version: '0.0.0' }],
    ['GET', /^\/api\/auth\/options$/, { sso_enabled: false }],
    ['GET', /^\/api\/me$/, currentMe],
    ['GET', /^\/api\/me\/password-policy$/, EFFECTIVE],
    ['GET', /^\/api\/me\/trusted-ips$/, TRUSTED_IPS],
    [
      'POST',
      /^\/api\/me\/totp\/setup$/,
      {
        secret: 'JBSWY3DPEHPK3PXP',
        otpauth_uri: 'otpauth://totp/CertRoboX:root?secret=JBSWY3DPEHPK3PXP',
      },
    ],
    ['GET', /^\/api\/tenants$/, [TENANT]],
    ['GET', /^\/api\/tenants\/[^/]+$/, TENANT],
    ['GET', /^\/api\/sites$/, [SITE]],
    ['GET', /^\/api\/users$/, [{ ...USER, roles: [ROLE] }]],
    ['GET', /^\/api\/users\/[^/]+$/, USER],
    ['GET', /^\/api\/users\/[^/]+\/roles$/, [ROLE]],
    ['GET', /^\/api\/users\/[^/]+\/password-policy$/, EFFECTIVE],
    ['GET', /^\/api\/users\/[^/]+\/trusted-ips$/, TRUSTED_IPS],
    ['GET', /^\/api\/users\/[^/]+\/identities$/, []],
    ['GET', /^\/api\/identity-providers$/, [IDP]],
    ['GET', /^\/api\/identity-providers\/[^/]+$/, IDP],
    ['GET', /^\/api\/password-policies$/, [POLICY, TENANT_POLICY]],
    ['GET', /^\/api\/password-policies\/[^/]+$/, POLICY],
    ['GET', /^\/api\/audit-logs$/, { items: [AUDIT], next_before_id: null }],
    ['GET', /^\/api\/certificates$/, { items: [CERTIFICATE], total: 1 }],
    [
      'GET',
      /^\/api\/certificates\/summary$/,
      { expired: 0, urgent: 0, soon: 0, valid: 1, no_version: 0, total: 1 },
    ],
    [
      'GET',
      /^\/api\/certificates\/issuers$/,
      [{ issuer_dn: 'CN=Test CA', self_signed: false, count: 1 }],
    ],
    ['GET', /^\/api\/certificates\/import-options$/, IMPORT_OPTIONS],
    ['GET', /^\/api\/certificates\/download-options$/, DOWNLOAD_OPTIONS],
    ['GET', /^\/api\/certificates\/[^/]+$/, CERTIFICATE],
    ['GET', /^\/api\/certificates\/[^/]+\/csrs$/, [CSR]],
    ['GET', /^\/api\/certificates\/[^/]+\/versions$/, [CERT_VERSION]],
    ['GET', /^\/api\/certificates\/[^/]+\/bindings$/, [BINDING]],
    ['GET', /^\/api\/device-kinds$/, [DEVICE_KIND]],
    ['GET', /^\/api\/targets$/, [TARGET]],
    ['GET', /^\/api\/targets\/[^/]+$/, TARGET],
    ['GET', /^\/api\/targets\/[^/]+\/bindings$/, [BINDING]],
    [
      'GET',
      /^\/api\/topology\/overview$/,
      {
        bindings: [{ ...BINDING, last_job: null }],
        certificates: [CERTIFICATE],
        targets: [TARGET],
        sites: [{ id: 's1', name: 'DC1' }],
        total: 1,
        limit: 200,
      },
    ],
    ['GET', /^\/api\/push-jobs$/, { items: [PUSH_JOB], total: 1 }],
    ['GET', /^\/api\/push-jobs\/[^/]+$/, PUSH_JOB_DETAIL],
    ['GET', /^\/api\/certificates\/[^/]+\/versions\/[^/]+\/chain$/, [CHAIN_ENTRY]],
    [
      'GET',
      /^\/api\/audit-logs\/scopes$/,
      { platform: true, tenants: [{ id: 't1', name: 'Acme' }], sites: [SITE] },
    ],
    [
      'GET',
      /^\/api\/settings$/,
      {
        trusted_ip_max_per_user: 10,
        require_admin_totp: false,
        require_admin_trusted_ip: false,
        audit_log_read_access: true,
        truststore_auto_update: true,
        truststore_max_bytes: 8 * 1024 * 1024,
        public_email_domains: ['gmail.com', 'outlook.com'],
        inspection_wildcard_subdomains: ['www', 'mail'],
        push_retry_minutes: 60,
        push_cleanup_days: 30,
      },
    ],
    ['GET', /^\/api\/replacement-policies$/, [REPLACEMENT_POLICY]],
    ['GET', /^\/api\/trust-stores$/, TRUST_STORES],
    ['GET', /^\/api\/trust-stores\/[^/]+\/versions$/, TRUST_VERSIONS],
    ['GET', /^\/api\/trust-stores\/[^/]+\/versions\/[^/]+\/roots$/, TRUST_ROOTS],
    ['GET', /^\/api\/inspections\/options$/, INSPECTION_OPTIONS],
    ['GET', /^\/api\/inspections$/, { items: [INSPECTION], total: 1 }],
    ['GET', /^\/api\/inspections\/[^/]+$/, INSPECTION_DETAIL],
    ['GET', /^\/api\/notifications$/, NOTIFICATIONS_EMPTY],
    ['POST', /^\/api\/notifications\/seen$/, { seen_at: '2026-12-14T01:00:00Z' }],
    ['GET', /^\/api\/search$/, SEARCH_RESULT],
  ]
}

let unknownCalls: string[] = []
let errors: unknown[] = []
let mounted: VueApp[] = []

/** `overrides` are matched before the default table. */
function mockApi(currentMe: Me, overrides: [string, RegExp, unknown][] = []): void {
  const table = [...overrides, ...respond(currentMe)]
  vi.stubGlobal(
    'fetch',
    vi.fn((input: string, init?: RequestInit) => {
      const method = (init?.method ?? 'GET').toUpperCase()
      const path = input.split('?')[0] ?? input
      const hit = table.find(([m, pattern]) => m === method && pattern.test(path))
      if (!hit) {
        unknownCalls.push(`${method} ${path}`)
        return Promise.resolve(
          new Response('{"detail":"not_found"}', {
            status: 404,
            headers: { 'Content-Type': 'application/json' },
          }),
        )
      }
      return Promise.resolve(
        new Response(JSON.stringify(hit[2]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
    }),
  )
}

function newRouter(): Router {
  return createRouter({ history: createMemoryHistory(), routes: appRouter.options.routes })
}

/** Mount `root` with Pinia, i18n, the router and the Naive UI providers; returns its element. */
function mount(root: () => ReturnType<typeof h>, router: Router, currentMe: Me): HTMLElement {
  const pinia = createPinia()
  setActivePinia(pinia)
  useAuthStore().me = currentMe
  const app = createApp({
    render: () =>
      h(NConfigProvider, null, () =>
        h(NMessageProvider, null, () => h(NDialogProvider, null, () => root())),
      ),
  })
  app.config.errorHandler = (error) => {
    errors.push(error)
  }
  app.use(pinia).use(i18n).use(router)
  const el = document.createElement('div')
  document.body.appendChild(el)
  app.mount(el)
  mounted.push(app)
  return el
}

/** Let onMounted loaders and their re-renders finish. */
async function settle(): Promise<void> {
  for (let i = 0; i < 10; i += 1) await new Promise((resolve) => setTimeout(resolve, 0))
}

/**
 * The full-site button rule (docs/decisions.md「全站按鈕樣式」): every rendered button is a
 * solid primary button, an outlined ActionButton, or one of the whitelisted top-bar buttons.
 */
function expectButtonsFollowRule(el: Element, where: string): void {
  const OUTLINE_LESS = ['ghost', 'secondary', 'tertiary', 'quaternary', 'text', 'dashed']
  // Buttons Naive UI draws inside its own controls (InputNumber's +/-, picker panels) are not
  // written by us; the static scan covers every button we write.
  const NAIVE_INTERNAL = '.n-input-number, .n-date-panel, .n-time-picker-panel'
  for (const button of el.querySelectorAll('button.n-button')) {
    if (button.closest(NAIVE_INTERNAL)) continue
    const classes = button.classList
    const label = `${where}: "${button.textContent?.trim() ?? ''}" ${button.className}`
    if (classes.contains('crx-toolbar-button')) continue
    if (classes.contains('crx-action-button')) {
      expect(classes.contains('n-button--ghost'), label).toBe(true)
      expect(classes.contains('n-button--text'), label).toBe(false)
      continue
    }
    expect(classes.contains('n-button--primary-type'), label).toBe(true)
    for (const kind of OUTLINE_LESS) expect(classes.contains(`n-button--${kind}`), label).toBe(false)
  }
}

/** A concrete URL for a route record, with every `:param` filled in. */
function concretePath(path: string): string {
  return path.replace(/:[A-Za-z]+/g, 'x1')
}

const pageRoutes = newRouter()
  .getRoutes()
  .filter((r) => r.components?.default && !r.path.includes('(.*)'))

beforeEach(() => {
  unknownCalls = []
  errors = []
  mounted = []
  window.localStorage.clear()
})

afterEach(() => {
  for (const app of mounted) app.unmount()
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
})

describe('every routed page mounts', () => {
  it('covers the routes of the app router', () => {
    // Guards against the filter above silently dropping pages.
    expect(pageRoutes.map((r) => r.name)).toEqual(
      expect.arrayContaining([
        'home',
        'account',
        'users',
        'user-detail',
        'password-policies',
        'audit',
      ]),
    )
  })

  it.each(pageRoutes.map((r) => [String(r.name), r.path]))(
    '%s (%s) renders without errors',
    async (_name, path) => {
      const currentMe = me()
      mockApi(currentMe)
      const router = newRouter()
      await router.push(concretePath(path))
      await router.isReady()
      const el = mount(() => h(RouterView), router, currentMe)
      await settle()
      expect(errors).toEqual([])
      expect(unknownCalls).toEqual([])
      expect(el.textContent?.trim().length ?? 0).toBeGreaterThan(0)
      expectButtonsFollowRule(el, path)
      // Every table has column settings (its preferences key is rendered on the table).
      for (const table of el.querySelectorAll('.n-data-table')) {
        expect(table.getAttribute('data-table-key'), path).toMatch(/^[a-z][a-z0-9_]*$/)
      }
    },
  )
})

describe('every table has column settings', () => {
  // Static: also covers tables on tabs or behind dialogs that a plain mount does not render.
  const sources = import.meta.glob<string>('/src/**/*.vue', {
    query: '?raw',
    import: 'default',
    eager: true,
  })

  it('every <n-data-table> renders its tableKey', () => {
    const tables = Object.entries(sources).flatMap(([file, text]) =>
      // The opening tag; attribute values may contain ">" (arrow functions).
      [...text.matchAll(/<n-data-table\b(?:[^>"]|"[^"]*")*>/g)].map((m) => [file, m[0]] as const),
    )
    expect(tables.length).toBeGreaterThanOrEqual(6)
    for (const [file, tag] of tables) {
      expect(tag, file).toMatch(/:data-table-key="\w+\.tableKey"/)
      expect(tag, file).toMatch(/:columns="\w+\.tableColumns\.value"/)
    }
  })

  it('table keys are unique, and only the audit log has an export (CSV) column', () => {
    const keys = Object.values(sources).flatMap((text) =>
      [...text.matchAll(/useTableColumns(?:<[^>]*>)?\(\s*'([^']+)'/g)].map((m) => m[1]),
    )
    expect(keys.sort()).toEqual(
      [
        'audit_log',
        'cert_versions',
        'certificate_audit',
        'certificate_bindings',
        'certificate_csrs',
        'certificates',
        'identity_providers',
        'inspection_addresses',
        'inspection_sent',
        'inspections',
        'password_policies',
        'push_jobs',
        'replacement_policies',
        'target_bindings',
        'target_inventory_direct',
        'target_inventory_policies',
        'target_inventory_servers',
        'target_inventory_snis',
        'target_inventory_vdoms',
        'target_pins',
        'targets',
        'tenant_sites',
        'tenants',
        'topology_bindings',
        'trust_roots',
        'trust_store_versions',
        'trust_stores',
        'user_identities',
        'user_roles',
        'users',
      ].sort(),
    )
    const withExport = Object.entries(sources)
      .filter(([, text]) => text.includes('defaultExport'))
      .map(([file]) => file)
    expect(withExport).toEqual(['/src/views/admin/AuditLogView.vue'])
  })
})

describe('buttons', () => {
  // Static: also covers buttons behind tabs, dialogs and v-if that a plain mount does not render.
  const vueSources = import.meta.glob<string>('/src/**/*.vue', {
    query: '?raw',
    import: 'default',
    eager: true,
  })
  const tsSources = import.meta.glob<string>(['/src/**/*.ts', '!/src/**/*.spec.ts'], {
    query: '?raw',
    import: 'default',
    eager: true,
  })

  /**
   * The only outline-less buttons: icon buttons on the glass top bar, whose shape alone says
   * what they are. Each shows bg-300 on hover, the focus ring and a tooltip. No exception may
   * be added outside the top bar.
   */
  const BUTTON_EXCEPTIONS: { file: string; count: number; reason: string }[] = [
    { file: '/src/components/SiderToggle.vue', count: 1, reason: '頂欄最左側的側欄收合（漢堡）圖示' },
    {
      file: '/src/components/ThemeSwitcher.vue',
      count: 1,
      reason: '頂欄的主題切換圖示（登入頁右上角也用同一個元件）',
    },
    { file: '/src/components/AppUserMenu.vue', count: 1, reason: '頂欄的使用者選單' },
    {
      file: '/src/components/NotificationBell.vue',
      count: 1,
      reason: '頂欄的通知鈴（DS v2 AppShell.md、NotificationBell.md；UI v2 W5-Q6）',
    },
  ]

  /** Opening `<n-button …>` tags; attribute values may contain ">" (arrow functions). */
  function buttonTags(text: string): string[] {
    return [...text.matchAll(/<n-button\b(?:[^>"]|"[^"]*")*>/g)].map((m) => m[0])
  }

  it('every <n-button> is a solid primary button, or ActionButton itself', () => {
    const OUTLINE_LESS = /\s(?:ghost|secondary|tertiary|quaternary|text|dashed)\b(?!-)/
    let total = 0
    for (const [file, text] of Object.entries(vueSources)) {
      const exception = BUTTON_EXCEPTIONS.find((e) => e.file === file)
      for (const tag of buttonTags(text)) {
        total += 1
        if (file === '/src/components/ActionButton.vue') continue
        if (exception) {
          expect(tag, file).toMatch(/class="crx-toolbar-button\b/)
          continue
        }
        expect(tag, `${file}: ${tag}`).toMatch(/\stype="primary"/)
        expect(tag, `${file}: ${tag}`).not.toMatch(OUTLINE_LESS)
        expect(tag, `${file}: ${tag}`).not.toMatch(/:type=/)
      }
    }
    expect(total).toBeGreaterThan(20)
  })

  it('exceptions are exactly the listed top-bar buttons, each with a reason', () => {
    for (const exception of BUTTON_EXCEPTIONS) {
      expect(exception.reason.length, exception.file).toBeGreaterThan(0)
      const text = vueSources[exception.file]
      expect(text, exception.file).toBeTypeOf('string')
      expect(buttonTags(text ?? '').length, exception.file).toBe(exception.count)
      // The button explains itself: a tooltip around it.
      expect(text, exception.file).toMatch(/<toolbar-tooltip\b/)
    }
    // crx-toolbar-button appears nowhere else.
    const users = Object.entries(vueSources)
      .filter(([, text]) => /class="crx-toolbar-button\b/.test(text))
      .map(([file]) => file)
      .sort()
    expect(users).toEqual(BUTTON_EXCEPTIONS.map((e) => e.file).sort())
  })

  it('no button is built in TypeScript, and confirmations go through useConfirmDialog', () => {
    for (const [file, text] of Object.entries({ ...vueSources, ...tsSources })) {
      expect(text, file).not.toMatch(/\bh\(\s*NButton\b/)
      if (file === '/src/composables/useConfirmDialog.ts') continue
      expect(text, file).not.toMatch(/\bdialog\.(?:warning|error|info|success|create)\(/)
      expect(text, file).not.toMatch(/\buseDialog\(/)
    }
  })
})

describe('pinned columns', () => {
  async function headerClasses(path: string, key: string): Promise<string[][]> {
    const currentMe = me()
    mockApi(currentMe)
    const router = newRouter()
    await router.push(path)
    await router.isReady()
    const el = mount(() => h(RouterView), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    const table = el.querySelector(`.n-data-table[data-table-key="${key}"]`)
    expect(table, key).not.toBeNull()
    return [...(table?.querySelectorAll('thead th') ?? [])].map((th) => [...th.classList])
  }

  it.each([
    ['/admin/users', 'users', true],
    ['/admin/password-policies', 'password_policies', true],
    ['/admin/tenants', 'tenants', false],
    ['/admin/tenants/t1', 'tenant_sites', true],
    ['/admin/users/u2?tab=roles', 'user_roles', true],
    ['/admin/users/sources', 'identity_providers', true],
  ])('%s: first column fixed left, actions fixed right', async (path, key, hasActions) => {
    const th = await headerClasses(path, key)
    expect(th[0]).toContain('n-data-table-th--fixed-left')
    const last = th[th.length - 1] ?? []
    expect(last.includes('n-data-table-th--fixed-right')).toBe(hasActions)
    // Only the ends stick.
    for (const classes of th.slice(1, -1)) {
      expect(classes.some((c) => c.startsWith('n-data-table-th--fixed'))).toBe(false)
    }
  })
})

/** Pages outside the hierarchy: no menu item, no parent. */
const STANDALONE = new Set(['login', 'login-sso', 'forbidden'])

describe('breadcrumb meta', () => {
  const records = newRouter().getRoutes()

  it('every page has a title that is a known i18n key', () => {
    for (const r of pageRoutes) {
      const title = r.meta.title
      expect(title, String(r.name)).toBeTypeOf('string')
      expect(i18n.global.te(title ?? ''), `${String(r.name)}: ${title}`).toBe(true)
    }
  })

  it('every menu item is a route', () => {
    const names = new Set(pageRoutes.map((r) => String(r.name)))
    for (const name of MENU_NAMES) expect(names.has(name), name).toBe(true)
    // Groups are not routes, and every group title is translated.
    for (const group of MENU_GROUPS) {
      expect(names.has(group.key), group.key).toBe(false)
      expect(i18n.global.te(group.title), group.key).toBe(true)
    }
  })

  it('the 使用者 group holds local accounts, external sources and password rules, in order', () => {
    const group = MENU_GROUPS.find((g) => g.key === 'users-group')
    expect(group?.children.map((c) => c.name)).toEqual([
      'users',
      'user-sources',
      'password-policies',
    ])
    expect(MENU.some((entry) => 'name' in entry && entry.name === 'password-policies')).toBe(false)
  })

  it('every page below the top level names a parent that leads back to the menu', () => {
    for (const r of pageRoutes) {
      const name = String(r.name)
      if (MENU_NAMES.has(name) || STANDALONE.has(name)) {
        expect(r.meta.parent, name).toBeUndefined()
        continue
      }
      expect(r.meta.parent, name).toBeTypeOf('string')
      expect(hasCycle(records, name), name).toBe(false)
      const trail = trailOf(records, name)
      expect(trail.length, name).toBeGreaterThan(1)
      expect(MENU_NAMES.has(String(trail[0]?.name)), name).toBe(true)
    }
  })
})

describe('breadcrumb', () => {
  function crumbTexts(nav: Element): string[] {
    return [...nav.querySelectorAll('li')].map((li) => li.textContent?.trim() ?? '')
  }

  it('top-level pages show one level, the page itself, with its menu icon', async () => {
    const currentMe = me()
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/admin/tenants')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    const nav = el.querySelector('nav.crumbs')
    expect(nav && crumbTexts(nav)).toEqual(['組織與 Site'])
    expect(nav?.querySelector('[aria-current="page"]')?.textContent?.trim()).toBe('組織與 Site')
    expect(nav?.querySelectorAll('a')).toHaveLength(0)
    expect(nav?.querySelector('.crumbs__icon svg')).not.toBeNull()
    expect(nav?.querySelector('.crumbs__sep')).toBeNull()
  })

  it('only the first level carries the menu icon (the group, for pages in a group)', async () => {
    const currentMe = me()
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/admin/users/u2')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    const icons = [...el.querySelectorAll('nav.crumbs li')].map(
      (li) => li.querySelector('.crumbs__icon') !== null,
    )
    expect(icons).toEqual([true, false, false])
  })

  it.each([
    ['/admin/users', ['使用者', '本機帳號']],
    ['/admin/users/sources', ['使用者', '外部帳號來源']],
    ['/admin/password-policies', ['使用者', '密碼規則']],
  ])('%s: pages in the 使用者 group start with it, as plain text', async (path, texts) => {
    const currentMe = me()
    mockApi(currentMe)
    const router = newRouter()
    await router.push(path)
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    const nav = el.querySelector('nav.crumbs')
    expect(nav && crumbTexts(nav)).toEqual(texts)
    // The group is not a page: no link, and not the current level.
    expect(nav?.querySelectorAll('a')).toHaveLength(0)
    const first = nav?.querySelector('li .crumbs__block')
    expect(first?.classList.contains('crumbs__block--link')).toBe(false)
    expect(first?.classList.contains('crumbs__block--current')).toBe(false)
    // The group is open, and the page's sub-item is the selected one.
    expect(el.querySelector('.n-menu-item-content--selected')?.textContent?.trim()).toBe(
      texts[1],
    )
    expect(el.querySelector('.n-menu-item-content--child-active')?.textContent).toContain('使用者')
    // No tabs above the page any more.
    expect(el.querySelector('.n-tabs')).toBeNull()
  })

  it('links back to the list as it was left; the current page is not a link', async () => {
    const currentMe = me()
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/admin/users?q=bob&page=2')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    await router.push('/admin/users/u2')
    await settle()
    expect(errors).toEqual([])

    const nav = el.querySelector('nav.crumbs')
    expect(nav).not.toBeNull()
    if (!nav) return
    expect(crumbTexts(nav)).toEqual(['使用者', '本機帳號', 'Bob (bob)'])
    const links = [...nav.querySelectorAll('a')]
    expect(links.map((a) => a.getAttribute('href'))).toEqual(['/admin/users?q=bob&page=2'])
    const current = nav.querySelector('[aria-current="page"]')
    expect(current?.textContent?.trim()).toBe('Bob (bob)')
    expect(current?.closest('a')).toBeNull()
    // Arrow blocks: no text separators; one block per level, the current one in accent.
    expect(nav.textContent).not.toContain('›')
    expect(nav.querySelectorAll('ol > li > .crumbs__block')).toHaveLength(3)
    expect(current?.classList.contains('crumbs__block--current')).toBe(true)
    expect(links[0]?.classList.contains('crumbs__block--link')).toBe(true)
    // Long names truncate with a tooltip (n-ellipsis).
    expect(current?.querySelector('.n-ellipsis')).not.toBeNull()

    // The side menu keeps the parent's sub-item selected, inside the open group.
    expect(el.querySelector('.n-menu-item-content--selected')?.textContent?.trim()).toBe(
      '本機帳號',
    )
  })

  it('external account sources sit under 使用者, and come back with their filter', async () => {
    const currentMe = me()
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/admin/users/sources?level=t1')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    await router.push('/admin/users/sources/idp1')
    await settle()
    expect(errors).toEqual([])
    const nav = el.querySelector('nav.crumbs')
    expect(nav && crumbTexts(nav)).toEqual(['使用者', '外部帳號來源', 'Acme Google'])
    const hrefs = [...(nav?.querySelectorAll('a') ?? [])].map((a) => a.getAttribute('href'))
    expect(hrefs).toEqual(['/admin/users/sources?level=t1'])
    // The 使用者 group is open with 外部帳號來源 selected.
    expect(el.querySelector('.n-menu-item-content--selected')?.textContent?.trim()).toBe(
      '外部帳號來源',
    )
    expect(el.querySelector('.n-submenu-children')?.textContent).toContain('本機帳號')
    // What to give the IdP, and the secret only as set / not set.
    const values = [...el.querySelectorAll<HTMLInputElement>('input[readonly]')].map((i) => i.value)
    expect(values).toContain('https://localhost:8443/api/auth/sso/oidc/idp1/callback')
    expect(el.querySelector('[data-testid="secret-status"]')?.textContent).toContain('已設定')
  })

  it('hides the sources sub-item from roles without idp.manage', async () => {
    const perms: Permission[] = ['tenant.read', 'user.read', 'user.manage']
    const currentMe = me({
      tenant_id: 't1',
      roles: [{ role: 'tenant_admin', tenant_id: 't1', site_id: null, permissions: perms }],
      permissions: perms,
    })
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/admin/users')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    const items = [...el.querySelectorAll('.n-submenu-children .n-menu-item')].map((i) =>
      i.textContent?.trim(),
    )
    expect(items).toEqual(['本機帳號'])
  })

  it('collapsed to icons, the group carries the selection of its open page', async () => {
    const currentMe = me({
      preferences: { theme: 'system', table_density: 'compact', sidebar_collapsed: true, tables: {} },
    })
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/admin/password-policies')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    expect(el.querySelector('.n-menu--collapsed')).not.toBeNull()
    // Sub-items live in the hover popup; the group shows as the active entry.
    expect(el.querySelector('.n-submenu-children')).toBeNull()
    const group = el.querySelector('.n-menu--collapsed .n-menu-item-content--child-active')
    expect(group).not.toBeNull()

    // The popup: outside the side menu (no tree lines there), with the open page marked. The
    // structure is what App.vue's .app-sider-popup rule selects.
    group?.closest('.n-submenu')?.dispatchEvent(new MouseEvent('mouseenter'))
    await vi.waitFor(() => {
      expect(document.querySelector('.app-sider-popup.n-dropdown-menu')).not.toBeNull()
    })
    const popup = document.querySelector('.app-sider-popup.n-dropdown-menu')
    expect(popup?.closest('.app-sider')).toBeNull()
    const active = popup?.querySelectorAll(
      '.n-dropdown-option .n-dropdown-option-body.n-dropdown-option-body--active',
    )
    expect([...(active ?? [])].map((o) => o.textContent?.trim())).toEqual(['密碼規則'])
  })

  it('the open group lists its sub-items in the structure App.vue styles', async () => {
    const currentMe = me()
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/admin/users')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    // App.vue's sub-item rules select .app-sider .n-submenu-children .n-menu-item(-content).
    const items = [...el.querySelectorAll('.app-sider .n-submenu-children .n-menu-item')]
    expect(items.map((i) => i.textContent?.trim())).toEqual(['本機帳號', '外部帳號來源', '密碼規則'])
    const selected = el.querySelectorAll(
      '.app-sider .n-submenu-children .n-menu-item-content.n-menu-item-content--selected',
    )
    expect([...selected].map((s) => s.textContent?.trim())).toEqual(['本機帳號'])
    // The section heading sits above the menu.
    expect(el.querySelector('.app-sider .app-sider__section')?.textContent?.trim()).toBe('功能導覽')
  })

  it('names the customer on its detail page', async () => {
    const currentMe = me()
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/admin/tenants/t1')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    const nav = el.querySelector('nav.crumbs')
    expect(nav && crumbTexts(nav)).toEqual(['組織與 Site', 'Acme'])
    expect(nav?.querySelector('a')?.getAttribute('href')).toBe('/admin/tenants')
  })
})

describe('password rules page', () => {
  it('names are table links and descriptions have their own muted column', async () => {
    const currentMe = me()
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/admin/password-policies')
    await router.isReady()
    const el = mount(() => h(RouterView), router, currentMe)
    await settle()
    expect(errors).toEqual([])

    // Same link style as the usernames in the user list (TableLink).
    const links = [...el.querySelectorAll<HTMLButtonElement>('button.crx-link')]
    expect(links.map((b) => b.textContent)).toEqual(['predefined-pwd-rule', 'Acme'])

    const headers = [...el.querySelectorAll('th')].map((th) => th.textContent?.trim())
    expect(headers.slice(0, 2)).toEqual(['名稱', '說明'])
    const descriptions = [...el.querySelectorAll('tbody tr')].map(
      (tr) => tr.querySelectorAll('td')[1]?.querySelector('.crx-muted')?.textContent,
    )
    expect(descriptions).toEqual(['依據 NIST SP 800-63B', '—'])

    // "Against system default": "—" unless looser, then the warning badge.
    const floorIndex = headers.indexOf('與系統預設比較')
    const floor = [...el.querySelectorAll('tbody tr')].map(
      (tr) => tr.querySelectorAll('td')[floorIndex]?.textContent?.trim(),
    )
    expect(floor).toEqual(['—', '比系統預設寬鬆'])

    // Row actions share one style: tiny outlined, accent, or status-critical for delete.
    const actions = [...el.querySelectorAll<HTMLButtonElement>('button.crx-table-action')]
    expect(actions.map((b) => b.textContent?.trim())).toEqual(
      expect.arrayContaining(['設為預設', '複製', '刪除']),
    )
    for (const b of actions) {
      expect(b.classList.contains('n-button--tiny-type')).toBe(true)
      expect(b.classList.contains('n-button--ghost')).toBe(true)
      expect(b.classList.contains('crx-table-action--danger')).toBe(b.textContent?.trim() === '刪除')
    }

    // One line per row: every cell either truncates (tooltip) or never wraps.
    for (const td of el.querySelectorAll('tbody td')) {
      const oneLine =
        td.classList.contains('crx-nowrap') || td.querySelector('.n-ellipsis') !== null
      expect(oneLine, td.textContent ?? '').toBe(true)
    }

    // The name opens the edit drawer.
    links[1]?.click()
    await settle()
    expect(document.body.querySelector('.n-drawer')?.textContent).toContain('Acme')
  })
})

describe('users page', () => {
  it('row actions use the shared style and rows stay on one line', async () => {
    const currentMe = me()
    // A locked account offers "unlock" next to "copy".
    const locked = { ...USER, roles: [ROLE], locked_until: '2099-01-01T00:00:00+00:00' }
    mockApi(currentMe, [['GET', /^\/api\/users$/, [locked]]])
    const router = newRouter()
    await router.push('/admin/users')
    await router.isReady()
    const el = mount(() => h(RouterView), router, currentMe)
    await settle()
    expect(errors).toEqual([])

    const actions = [...el.querySelectorAll<HTMLButtonElement>('button.crx-table-action')]
    expect(actions.map((b) => b.textContent?.trim())).toEqual(['複製', '解鎖'])
    for (const b of actions) expect(b.classList.contains('crx-table-action--danger')).toBe(false)
    for (const td of el.querySelectorAll('tbody td')) {
      const oneLine =
        td.classList.contains('crx-nowrap') || td.querySelector('.n-ellipsis') !== null
      expect(oneLine, td.textContent ?? '').toBe(true)
    }
  })
})

describe('page toolbars (UI v2 WP-3)', () => {
  const vueSources = import.meta.glob<string>('/src/**/*.vue', {
    query: '?raw',
    import: 'default',
    eager: true,
  })

  async function open(path: string): Promise<HTMLElement> {
    const currentMe = me()
    mockApi(currentMe)
    const router = newRouter()
    await router.push(path)
    await router.isReady()
    const el = mount(() => h(RouterView), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    return el
  }

  it('no card keeps actions in its header corner (only the card inside the pin dialog)', () => {
    const users = Object.entries(vueSources)
      .filter(([, text]) => /#header-extra/.test(text))
      .map(([file]) => file)
    expect(users).toEqual(['/src/components/push/TargetPinsCard.vue'])
  })

  it.each([
    ['/certificates', '憑證'],
    ['/admin/tenants', '組織'],
    ['/push/targets', '推送目標'],
  ])('%s: the title is above the card and the actions start at the left', async (path, title) => {
    const el = await open(path)
    expect(el.querySelector('h1.crx-page-title')?.textContent?.trim()).toBe(title)
    const toolbar = el.querySelector('[data-testid="page-toolbar"]')
    expect(toolbar?.classList.contains('crx-toolbar')).toBe(true)
    expect(toolbar?.querySelector('button')).not.toBeNull()
    // The card carries no title of its own any more.
    expect(el.querySelector('.n-card-header__main')).toBeNull()
  })

  it.each([
    ['/admin/tenants/t1', ['編輯', '刪除']],
    ['/certificates/c1', ['編輯']],
  ])(
    '%s: card actions sit right after the card title, not in the far corner',
    async (path, labels) => {
      const el = await open(path)
      const head = el.querySelector('.n-card-header__main')
      const tools = head?.querySelector('[data-testid="card-toolbar"]')
      expect(tools?.classList.contains('crx-toolbar')).toBe(true)
      expect([...(tools?.querySelectorAll('button') ?? [])].map((b) => b.textContent?.trim())).toEqual(
        labels,
      )
      expect(head?.querySelector('.card-header__title')?.textContent?.trim()).not.toBe('')
      expect(el.querySelector('.n-card-header__extra button')).toBeNull()
    },
  )

  it.each([
    ['/certificates', '搜尋', 'cert-filters'],
    ['/admin/users', '搜尋', 'user-filters'],
    ['/inspections', '搜尋', 'inspection-filters'],
    ['/admin/audit', '套用', null],
  ])(
    '%s: search and clear sit with 欄位 above the table',
    async (path, searchLabel, formId) => {
      const el = await open(path)
      const tools = el.querySelector('[data-testid="table-tools"]')
      const labels = [...(tools?.querySelectorAll('button') ?? [])].map((b) => b.textContent?.trim())
      expect(labels.slice(0, 3)).toEqual([searchLabel, '清除', '欄位'])
      // No search / clear left in the filter form itself.
      const form = el.querySelector('form.filters, form')
      expect([...(form?.querySelectorAll('button') ?? [])].map((b) => b.textContent?.trim())).not.toContain(
        searchLabel,
      )
      if (formId) {
        // The button still submits the filter form (Enter in a field searches too).
        const button = tools?.querySelector('button')
        expect(button?.getAttribute('type')).toBe('submit')
        expect(button?.getAttribute('form')).toBe(formId)
        expect(el.querySelector(`form#${formId}`)).not.toBeNull()
      }
    },
  )

  it('page forms keep their buttons at the left (only dialog footers stay at the right)', () => {
    for (const file of [
      '/src/views/inspection/InspectionNewView.vue',
      '/src/views/certificates/CertificateCreateView.vue',
      '/src/views/admin/IdentitySourceDetailView.vue',
    ]) {
      expect(vueSources[file], file).not.toMatch(/justify="(end|space-between)"/)
    }
  })

  it('certificate list: KPI tiles from the summary, a tile toggles its status filter', async () => {
    const el = await open('/certificates')
    const tiles = [...el.querySelectorAll<HTMLButtonElement>('[data-testid="cert-kpis"] button')]
    expect(tiles.map((b) => b.dataset.status)).toEqual(['all', 'soon', 'urgent', 'expired'])
    expect(tiles.map((b) => b.querySelector('.crx-kpi__value')?.textContent?.trim())).toEqual([
      '1',
      '0',
      '0',
      '0',
    ])
    expect(tiles.map((b) => b.getAttribute('aria-pressed'))).toEqual([
      'true',
      'false',
      'false',
      'false',
    ])
    // The old status chips are gone; 有效 / 待簽回 are in the status drop-down.
    expect(el.querySelector('.statuses')).toBeNull()
    expect(el.querySelector('[data-testid="status-filter"]')).not.toBeNull()

    const calls = vi.mocked(fetch).mock.calls as unknown as [string, RequestInit | undefined][]
    const before = calls.length
    tiles[2]?.click()
    await settle()
    const listed = calls.slice(before).map(([url]) => url)
    expect(listed.some((url) => /^\/api\/certificates\?.*status=urgent/.test(url))).toBe(true)
    expect(tiles[2]?.getAttribute('aria-pressed')).toBe('true')
    expect(tiles[0]?.getAttribute('aria-pressed')).toBe('false')

    // Clicking it again clears the filter.
    tiles[2]?.click()
    await settle()
    expect(tiles[2]?.getAttribute('aria-pressed')).toBe('false')
    expect(tiles[0]?.getAttribute('aria-pressed')).toBe('true')
  })

  it('certificate list: status right after the name, the fingerprint hidden by default', async () => {
    const el = await open('/certificates')
    const table = el.querySelector('.n-data-table[data-table-key="certificates"]')
    const heads = [...(table?.querySelectorAll('thead th') ?? [])].map((th) =>
      th.textContent?.trim(),
    )
    expect(heads.slice(0, 3)).toEqual(['名稱', '狀態', '組織'])
    expect(heads).not.toContain('SHA-256 指紋')
  })

  it('row buttons: ink for ordinary actions, danger for destructive ones (Button.md)', () => {
    const table = vueSources['/src/components/TableActionButton.vue'] ?? ''
    expect(table).toMatch(/\stone="ink"/)
    const action = vueSources['/src/components/ActionButton.vue'] ?? ''
    expect(action).toContain('if (props.danger) return c.danger')
    expect(action).toContain("props.tone === 'ink' ? c.ink : c.accent")
  })
})

describe('system settings page', () => {
  it('edits the public mail domains one per line, sending only a real change', async () => {
    const currentMe = me()
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/admin/settings')
    await router.isReady()
    const el = mount(() => h(RouterView), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    const area = el.querySelector<HTMLTextAreaElement>('[data-testid="public-email-domains"] textarea')
    expect(area?.value).toBe('gmail.com\noutlook.com')
    const save = [...el.querySelectorAll<HTMLButtonElement>('button')].find(
      (b) => b.textContent?.trim() === '儲存',
    )
    // Same list, other order and case: nothing to save.
    if (area) {
      area.value = 'Outlook.com\n\n@gmail.com'
      area.dispatchEvent(new Event('input'))
    }
    await settle()
    expect(save?.disabled).toBe(true)
    if (area) {
      area.value = 'gmail.com\noutlook.com\nicloud.com'
      area.dispatchEvent(new Event('input'))
    }
    await settle()
    expect(save?.disabled).toBe(false)
    const calls = vi.mocked(fetch).mock.calls as unknown as [string, RequestInit | undefined][]
    save?.click()
    await settle()
    const patch = calls.find(([url, init]) => url === '/api/settings' && init?.method === 'PATCH')
    expect(JSON.parse(patch?.[1]?.body as string)).toEqual({
      public_email_domains: ['gmail.com', 'icloud.com', 'outlook.com'],
    })
  })

  it('edits the wildcard subdomains in order, and refuses an empty list', async () => {
    const currentMe = me()
    mockApi(currentMe, [['PATCH', /^\/api\/settings$/, {}]])
    const router = newRouter()
    await router.push('/admin/settings')
    await router.isReady()
    const el = mount(() => h(RouterView), router, currentMe)
    await settle()
    const area = el.querySelector<HTMLTextAreaElement>('[data-testid="wildcard-subdomains"] textarea')
    expect(area?.value).toBe('www\nmail')
    const save = [...el.querySelectorAll<HTMLButtonElement>('button')].find(
      (b) => b.textContent?.trim() === '儲存',
    )
    const type = async (value: string): Promise<void> => {
      if (area) {
        area.value = value
        area.dispatchEvent(new Event('input'))
      }
      await settle()
    }
    await type('')
    expect(save?.disabled).toBe(true)
    await type('WWW\nmail')
    expect(save?.disabled).toBe(true)
    await type('mail\nwww\nvpn\nmail')
    expect(save?.disabled).toBe(false)
    const calls = vi.mocked(fetch).mock.calls as unknown as [string, RequestInit | undefined][]
    save?.click()
    await settle()
    const patch = calls.find(([url, init]) => url === '/api/settings' && init?.method === 'PATCH')
    expect(JSON.parse(patch?.[1]?.body as string)).toEqual({
      inspection_wildcard_subdomains: ['mail', 'www', 'vpn'],
    })
  })

  it('edits the push retry delay and cleanup days (M5 WP-2d, F-5)', async () => {
    const currentMe = me()
    mockApi(currentMe, [['PATCH', /^\/api\/settings$/, {}]])
    const router = newRouter()
    await router.push('/admin/settings')
    await router.isReady()
    const el = mount(() => h(RouterView), router, currentMe)
    await settle()
    const field = (id: string) =>
      el.querySelector<HTMLInputElement>(`[data-testid="${id}"] input`)
    expect(field('push-retry-minutes')?.value).toBe('60')
    expect(field('push-cleanup-days')?.value).toBe('30')
    expect(el.textContent).toContain('推送後延後清理（天）')
    expect(el.textContent).toContain('1–365 天')
    const input = field('push-cleanup-days')
    if (input) {
      input.value = '1'
      input.dispatchEvent(new Event('input'))
      input.dispatchEvent(new Event('blur'))
    }
    await settle()
    const save = [...el.querySelectorAll<HTMLButtonElement>('button')].find(
      (b) => b.textContent?.trim() === '儲存',
    )
    const calls = vi.mocked(fetch).mock.calls as unknown as [string, RequestInit | undefined][]
    save?.click()
    await settle()
    const patch = calls.find(([url, init]) => url === '/api/settings' && init?.method === 'PATCH')
    expect(JSON.parse(patch?.[1]?.body as string)).toEqual({ push_cleanup_days: 1 })
  })
})

describe('trust store pages', () => {
  async function open(path: string, currentMe: Me): Promise<HTMLElement> {
    mockApi(currentMe)
    const router = newRouter()
    await router.push(path)
    await router.isReady()
    const el = mount(() => h(RouterView), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    expect(unknownCalls).toEqual([])
    return el
  }

  it('lists the platforms with the failed update and its reason', async () => {
    const el = await open('/admin/trust-stores', me())
    const text = el.textContent ?? ''
    expect(text).toContain('Mozilla（Firefox）')
    expect(text).toContain('更新失敗')
    expect(text).toContain('下載逾時')
    expect(text).toContain('尚未更新')
    expect(el.querySelector('[data-table-key="trust_stores"]')).not.toBeNull()
  })

  it('shows the versions and the roots of the version in use', async () => {
    const el = await open('/admin/trust-stores/mozilla', me())
    const text = el.textContent ?? ''
    expect(el.querySelector('[data-table-key="trust_store_versions"]')).not.toBeNull()
    expect(el.querySelector('[data-table-key="trust_roots"]')).not.toBeNull()
    expect(text).toContain('CN=Test Root')
    expect(text).toContain('Distrust for TLS After Date: 2026.04.15')
    expect(text).toContain('設為使用中')
    expect(el.querySelector('input[type="file"]')).not.toBeNull()
  })

  it('an unknown platform shows not found without calling the API', async () => {
    const el = await open('/admin/trust-stores/java', me())
    expect(el.textContent).toContain('找不到資料')
  })
})

describe('inspection pages', () => {
  async function open(
    path: string,
    currentMe: Me,
    overrides: [string, RegExp, unknown][] = [],
  ): Promise<HTMLElement> {
    mockApi(currentMe, overrides)
    const router = newRouter()
    await router.push(path)
    await router.isReady()
    const el = mount(() => h(RouterView), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    expect(unknownCalls).toEqual([])
    return el
  }

  it('the result page shows the banner, addresses, sent order, chain, findings and policies', async () => {
    const el = await open('/inspections/i1', me())
    const text = el.textContent ?? ''
    const banner = el.querySelector('[data-testid="verdict-banner"]')
    expect(banner?.textContent).toContain('www.example.com')
    expect(banner?.textContent).toContain('警告')
    expect(banner?.querySelector('[data-platform="mozilla"]')?.textContent).toContain('✓')
    expect(banner?.querySelector('[data-platform="android"]')?.textContent).toContain('✗')
    // Two addresses: the summary table and a tab each.
    expect(el.querySelector('[data-table-key="inspection_addresses"]')).not.toBeNull()
    expect(text).toContain('192.0.2.11')
    // The first address: TLS, server type with its steps, the sent table, the chain graph.
    expect(text).toContain('TLS 1.3 支援')
    expect(text).toContain('nginx')
    expect(text).toContain('ssl_certificate')
    expect(el.querySelector('[data-table-key="inspection_sent"]')).not.toBeNull()
    expect(text).toContain('1 → 2')
    expect(el.querySelectorAll('[data-kind]')).toHaveLength(3)
    expect(el.querySelector('[data-kind="root"]')?.textContent).toContain('根憑證不查廢止')
    // Each judged level is marked: green without findings, else by its worst finding.
    for (const layer of el.querySelectorAll('.layer')) {
      expect(['layer--ok', 'layer--warning', 'layer--error'].some((c) => layer.classList.contains(c))).toBe(true)
    }
    // Issue and expiry dates are yyyy/mm/dd.
    expect(text).toMatch(/\d{4}\/\d{2}\/\d{2}/)
    expect(text).not.toMatch(/\d{4}年\d{1,2}月\d{1,2}日/)
    expect(text).toContain('憑證的順序不對')
    expect(text).toContain('無法確認 Test CA 的廢止狀態（憑證沒有 OCSP 或 CRL 位址）')
    expect(text).toContain('找不到通往此平台信任根的路徑')
    expect(text).toContain('下載正確順序的 fullchain')
    expect(text).toContain('TWCA 2026')
    expect(text).toContain('這個位址還有錯誤')
    expect(text).toContain('匯出 JSON')
  })

  it('a failed result explains its code and offers no export', async () => {
    const failed = { ...INSPECTION, status: 'failed', verdict: null, error_code: 'inspection_lost', report: null }
    const el = await open('/inspections/i1', me(), [['GET', /^\/api\/inspections\/[^/]+$/, failed]])
    const text = el.textContent ?? ''
    expect(text).toContain('檢測失敗')
    expect(text).toContain('背景工作程序沒有在時限內完成')
    expect(text).not.toContain('匯出 JSON')
  })

  it('an old result without TLS fields says so', async () => {
    const address = reportAddress('192.0.2.10')
    const old = {
      ...INSPECTION_DETAIL,
      report: {
        ...INSPECTION_DETAIL.report,
        addresses: [{ ...address, tls_version: null, protocols: {} }],
      },
    }
    const el = await open('/inspections/i1', me(), [['GET', /^\/api\/inspections\/[^/]+$/, old]])
    expect(el.textContent).toContain('未記錄')
    expect(el.querySelector('[data-table-key="inspection_addresses"]')).toBeNull()
  })

  it('the history lists results with their badge; the new page offers both kinds', async () => {
    let el = await open('/inspections', me())
    expect(el.querySelector('[data-table-key="inspections"]')).not.toBeNull()
    expect(el.textContent).toContain('www.example.com')
    expect(el.textContent).toContain('新檢測')
    el = await open('/inspections/new', me())
    const text = el.textContent ?? ''
    expect(text).toContain('線上站台')
    expect(text).toContain('憑證檔')
    // The wildcard subdomains from the options, in the hint; a pinned address may carry a port.
    expect(text).toContain('www、mail')
    expect(text).toContain('網域@IP:埠')
  })

  it('a version is inspected from the certificate page, and its chain uses the graph', async () => {
    const queued = { batch_id: 'b2', items: [{ ...INSPECTION, id: 'i9', kind: 'version' }] }
    const el = await open('/certificates/c1', me(), [
      ['POST', /^\/api\/inspections\/version$/, queued],
    ])
    const inspect = el.querySelector<HTMLButtonElement>('button[aria-label="檢測版本 1"]')
    expect(inspect).not.toBeNull()
    inspect?.click()
    await settle()
    const calls = vi.mocked(fetch).mock.calls as unknown as [string, RequestInit | undefined][]
    const post = calls.find(([url, init]) => url === '/api/inspections/version' && init?.method === 'POST')
    expect(JSON.parse(post?.[1]?.body as string)).toEqual({
      certificate_id: 'c1',
      version_id: 'v1',
      site_id: null,
    })
    // Then the result page of the queued inspection.
    await settle()
    expect(el.querySelector('[data-testid="verdict-banner"]')).not.toBeNull()
  })

  it('the chain dialog of a version uses the chain graph without judgement', async () => {
    const el = await open('/certificates/c1', me())
    el.querySelector<HTMLButtonElement>('button[aria-label="版本 1 的憑證鏈"]')?.click()
    await settle()
    const layer = document.querySelector('.layer[data-kind="leaf"]')
    expect(layer?.textContent).toContain('憑證庫保存')
    expect(layer?.querySelector('.badges')).toBeNull()
    expect(layer?.classList.contains('layer--ok')).toBe(false)
  })

  it('a read-only account sees no inspect button on the certificate page', async () => {
    const readOnly = me({
      roles: [{ role: 'readonly', tenant_id: 't1', site_id: null, permissions: ['cert.read', 'inspect.read'] }],
      permissions: ['cert.read', 'inspect.read'],
    })
    const el = await open('/certificates/c1', readOnly)
    expect(el.querySelector('button[aria-label="檢測版本 1"]')).toBeNull()
  })

  it('lists the replacement policies; a platform policy can be edited by a system admin', async () => {
    const el = await open('/inspections/policies', me())
    expect(el.querySelector('[data-table-key="replacement_policies"]')).not.toBeNull()
    const text = el.textContent ?? ''
    expect(text).toContain('TWCA 2026')
    expect(text).toContain('平台（所有組織）')
    expect(text).toContain('New Issuing CA')
    expect(el.querySelector('button[aria-label="編輯政策 TWCA 2026"]')).not.toBeNull()
    expect(el.querySelector('button[aria-label="刪除政策 TWCA 2026"]')).not.toBeNull()
  })

  it('a tenant account sees platform policies without edit buttons', async () => {
    const perms: Permission[] = ['inspect.read', 'inspect.run', 'policy.manage']
    const tenantAdmin = me({
      tenant_id: 't1',
      roles: [{ role: 'tenant_admin', tenant_id: 't1', site_id: null, permissions: perms }],
      permissions: perms,
    })
    const el = await open('/inspections/policies', tenantAdmin)
    expect(el.textContent).toContain('TWCA 2026')
    expect(el.querySelector('button[aria-label="編輯政策 TWCA 2026"]')).toBeNull()
    // Its own tenant's policies can still be created.
    expect(el.textContent).toContain('新增政策')
  })

  it('file and version results are named by their leaf; the kind column says what was inspected', async () => {
    const file = { ...INSPECTION, id: 'f1', kind: 'file', target: null, leaf_name: '*.files.test' }
    const old = { ...INSPECTION, id: 'v1', kind: 'version', target: null, leaf_name: null }
    const el = await open('/inspections', me(), [
      ['GET', /^\/api\/inspections$/, { items: [file, old], total: 2 }],
    ])
    const rows = [...el.querySelectorAll('[data-table-key="inspections"] tbody tr')].map((r) => r.textContent ?? '')
    expect(rows[0]).toContain('*.files.test')
    expect(rows[0]).toContain('上傳的憑證檔')
    expect(rows[1]).toContain('憑證庫的憑證')
    expect(el.textContent).not.toContain('憑證庫的版本')
  })

  it('the menu groups the inspection pages with the trust stores', () => {
    const group = MENU_GROUPS.find((g) => g.key === 'inspection-group')
    expect(group?.children.map((c) => c.name)).toEqual([
      'inspection-new',
      'inspections',
      'replacement-policies',
      'trust-stores',
    ])
    expect(MENU.some((e) => 'name' in e && e.name === 'trust-stores')).toBe(false)
  })
})

describe('logo', () => {
  it.each([
    ['dark', 'certrobox-mark-dark.svg'],
    ['light', 'certrobox-mark-light.svg'],
  ] as const)('the %s theme loads %s, and follows a theme switch', async (theme, file) => {
    const currentMe = me({
      preferences: { theme, table_density: 'compact', sidebar_collapsed: false, tables: {} },
    })
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    expect(errors).toEqual([])

    const img = el.querySelector<HTMLImageElement>('.app-brand img')
    expect(img?.getAttribute('src')).toMatch(new RegExp(`${file.replace('.', '\\.')}$`))
    expect(img?.getAttribute('alt')).toBe('')
    // An <img>, not inlined markup.
    expect(el.querySelector('.app-brand svg')).toBeNull()

    const other = theme === 'dark' ? 'light' : 'dark'
    usePreferencesStore().theme = other
    await settle()
    expect(img?.getAttribute('src')).toContain(`certrobox-mark-${other}.svg`)
  })
})

describe('app shell', () => {
  it('shows the password expiry reminder on every page', async () => {
    const expires = new Date(Date.now() + 5 * 86_400_000 - 60_000).toISOString()
    const currentMe = me({ password_expiry_reminder: true, password_expires_at: expires })
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/admin/password-policies')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    expect(unknownCalls).toEqual([])
    expect(el.textContent).toContain('5 天後')
    expect(el.textContent).toContain('predefined-pwd-rule')
    expect(el.textContent).toContain('依據 NIST SP 800-63B')
    // The top bar follows the button rule too (its icon buttons are the whitelisted ones).
    expectButtonsFollowRule(el, 'app shell')
    // Side menu toggle, theme switch, notification bell, user menu.
    expect(el.querySelectorAll('.app-header button.crx-toolbar-button')).toHaveLength(4)
  })

  it.each([
    ['signed in', '/admin/users', null, true],
    ['TOTP enrolment (restricted)', '/account/totp', 'totp_enrollment_required', false],
    ['forbidden', '/forbidden', null, true],
    ['login', '/login', null, false],
  ] as const)('%s: rendered inside the full-height shell', async (_, path, restriction, nav) => {
    const currentMe = path === '/login' ? null : me({ restriction })
    mockApi(currentMe ?? me())
    const router = newRouter()
    await router.push(path)
    await router.isReady()
    const el = mount(() => h(App), router, currentMe ?? me())
    if (currentMe === null) useAuthStore().me = null
    await settle()
    expect(errors).toEqual([])
    const shell = el.querySelector('.app-shell')
    expect(shell).not.toBeNull()
    expect(shell?.querySelector('main.app-main')?.textContent?.trim().length).toBeGreaterThan(0)
    expect(el.querySelector('.app-sider') !== null).toBe(nav)
    expect(el.querySelector('[data-testid="sider-toggle"]') !== null).toBe(nav)
    // No Naive UI layout (its own scroll containers) and no trigger on the divider.
    expect(el.querySelector('.n-layout')).toBeNull()
    expect(el.querySelector('.n-layout-toggle-button')).toBeNull()
  })

  it('the side menu toggle sits left of the logo and saves the choice', async () => {
    const currentMe = me()
    mockApi(currentMe, [['PATCH', /^\/api\/me\/preferences$/, currentMe.preferences]])
    const router = newRouter()
    await router.push('/')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    const header = el.querySelector('.app-header')
    expect(header?.children[0]?.querySelector('[data-testid="sider-toggle"]')).not.toBeNull()
    expect(header?.children[1]?.classList.contains('app-brand')).toBe(true)

    const toggle = el.querySelector<HTMLButtonElement>('[data-testid="sider-toggle"]')
    expect(toggle?.getAttribute('aria-expanded')).toBe('true')
    expect(toggle?.getAttribute('aria-controls')).toBe('app-sider')
    expect(el.querySelector('#app-sider')?.classList.contains('app-sider--collapsed')).toBe(false)
    toggle?.click()
    await settle()
    expect(el.querySelector('#app-sider')?.classList.contains('app-sider--collapsed')).toBe(true)
    expect(toggle?.getAttribute('aria-expanded')).toBe('false')
    // The mock above is called as fetch(path: string, init).
    const calls = vi.mocked(fetch).mock.calls as unknown as [string, RequestInit | undefined][]
    const patch = calls.find(
      ([url, init]) => url.endsWith('/api/me/preferences') && init?.method === 'PATCH',
    )
    expect(JSON.parse(patch?.[1]?.body as string)).toEqual({ sidebar_collapsed: true })
    expect(errors).toEqual([])
  })

  it('an account that collapsed the side menu gets it collapsed on load', async () => {
    const currentMe = me({
      preferences: { theme: 'system', table_density: 'compact', sidebar_collapsed: true, tables: {} },
    })
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    expect(el.querySelector('#app-sider')?.classList.contains('app-sider--collapsed')).toBe(true)
    expect(el.querySelector('.n-menu--collapsed')).not.toBeNull()
  })

  it('the side menu footer: built-in agent without a connection claim, import shortcut, version', async () => {
    const currentMe = me()
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/certificates')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    const agents = el.querySelector('[data-testid="sider-agents"]')
    expect(agents?.textContent?.trim()).toBe('派送節點：內建 · 1')
    // Nothing checks the agent yet (W2-Q2): no "connected" anywhere.
    expect(agents?.textContent).not.toContain('連線')
    expect(agents?.getAttribute('title')).toContain('目前不檢查連線狀態')
    const shortcut = el.querySelector('a[data-testid="sider-shortcut"]')
    expect(shortcut?.textContent?.trim()).toBe('快速匯入憑證')
    expect(shortcut?.getAttribute('href')).toBe('/certificates/new/import')
    expect(el.querySelector('[data-testid="sider-version"]')?.textContent?.trim()).toBe('v0.0.0')
  })

  it('on a certificate page the shortcut goes back to the list as it was left', async () => {
    const currentMe = me()
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/certificates?q=www&page=2')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    await router.push('/certificates/c1')
    await settle()
    expect(errors).toEqual([])
    const shortcut = el.querySelector('a[data-testid="sider-shortcut"]')
    expect(shortcut?.textContent?.trim()).toBe('返回憑證清冊')
    expect(shortcut?.getAttribute('href')).toBe('/certificates?q=www&page=2')
  })

  it('no import shortcut for accounts that may not import; collapsed keeps only the dot', async () => {
    const readOnly: Permission[] = ['cert.read']
    const currentMe = me({
      roles: [{ role: 'readonly', tenant_id: 't1', site_id: null, permissions: readOnly }],
      permissions: readOnly,
      tenant_id: 't1',
    })
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/certificates')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    expect(el.querySelector('[data-testid="sider-shortcut"]')).toBeNull()

    el.querySelector<HTMLButtonElement>('[data-testid="sider-toggle"]')?.click()
    await settle()
    expect(el.querySelector('.sider-foot__dot')).not.toBeNull()
    expect(el.querySelector('.sider-foot__agents-text')).toBeNull()
    expect(el.querySelector('[data-testid="sider-version"]')).toBeNull()
    expect(el.querySelector('.app-sider__section')).toBeNull()
  })

  it('the user menu shows the first letter of the name as an avatar', async () => {
    const currentMe = me({ display_name: '陳志豪' })
    mockApi(currentMe)
    const router = newRouter()
    await router.push('/')
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    const avatar = el.querySelector('.app-header [data-testid="user-avatar"]')
    expect(avatar?.textContent?.trim()).toBe('陳')
    expect(avatar?.getAttribute('aria-hidden')).toBe('true')
    expect(avatar?.closest('button')?.getAttribute('aria-label')).toBe('使用者選單: 陳志豪')
  })
})

describe('certificate topology (UI v2 WP-4)', () => {
  const LAST_JOB = {
    id: 'j1',
    status: 'done',
    outcome: 'rolled_back',
    code: null,
    created_at: '2026-12-01T00:00:00Z',
    finished_at: '2026-12-01T00:01:00Z',
  }
  const TOPOLOGY_BINDING = { ...BINDING, last_job: LAST_JOB }
  const SITES = [{ id: 's1', name: 'DC1' }]

  async function open(
    path: string,
    overrides: [string, RegExp, unknown][] = [],
  ): Promise<{ el: HTMLElement; router: Router }> {
    const currentMe = me()
    mockApi(currentMe, overrides)
    const router = newRouter()
    await router.push(path)
    await router.isReady()
    const el = mount(() => h(RouterView), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    expect(unknownCalls).toEqual([])
    return { el, router }
  }

  it('is in the menu right after certificates', () => {
    const names = MENU.map((entry) => ('name' in entry ? entry.name : entry.key))
    expect(names.indexOf('topology')).toBe(names.indexOf('certificates') + 1)
  })

  it('opens a certificate from the URL: canvas, legend and the list', async () => {
    const { el } = await open('/topology?certificate=c1', [
      [
        'GET',
        /^\/api\/topology\/certificates\/c1$/,
        { certificate: CERTIFICATE, bindings: [TOPOLOGY_BINDING], targets: [TARGET], sites: SITES },
      ],
    ])
    expect(el.textContent).toContain('關聯拓撲：www')
    expect(el.textContent).toContain('唯讀拓撲視圖 · 憑證視角')
    expect(el.querySelector('[role="region"]')?.getAttribute('aria-label')).toBe('憑證拓撲圖畫板')
    const rows = el.querySelectorAll('[data-table-key="topology_bindings"] tbody tr')
    expect(rows.length).toBe(1)
    expect(rows[0]?.textContent).toContain('PVE249')
    expect(rows[0]?.textContent).toContain('已回滾')
    expectButtonsFollowRule(el, '/topology')
  })

  it('opens a device from the URL', async () => {
    const { el } = await open('/topology?target=tg1', [
      [
        'GET',
        /^\/api\/topology\/targets\/tg1$/,
        { target: TARGET, bindings: [TOPOLOGY_BINDING], certificates: [CERTIFICATE], sites: SITES },
      ],
    ])
    expect(el.textContent).toContain('關聯拓撲：PVE249')
    expect(el.textContent).toContain('唯讀拓撲視圖 · 裝置視角')
    expect(el.querySelector('[data-table-key="topology_bindings"] tbody tr')?.textContent).toContain(
      'www',
    )
  })

  it('shows everything when nothing is picked, from either side', async () => {
    const { el, router } = await open('/topology')
    expect(el.textContent).toContain('關聯拓撲：全部')
    expect(el.textContent).toContain('唯讀拓撲視圖 · 憑證視角')
    expect(el.querySelector('[role="region"]')).not.toBeNull()
    expect(el.querySelector('[data-table-key="topology_bindings"] tbody tr')?.textContent).toContain(
      'PVE249',
    )
    expect(el.querySelector('.n-alert')).toBeNull()
    await router.replace('/topology?view=target')
    await settle()
    expect(el.textContent).toContain('唯讀拓撲視圖 · 裝置視角')
    expect(el.querySelector('[role="region"]')).not.toBeNull()
  })

  it('says when the overview is cut at the limit, and when there is nothing yet', async () => {
    const { el } = await open('/topology', [
      [
        'GET',
        /^\/api\/topology\/overview$/,
        { bindings: [TOPOLOGY_BINDING], certificates: [CERTIFICATE], targets: [TARGET], sites: SITES, total: 250, limit: 200 },
      ],
    ])
    expect(el.querySelector('.n-alert')?.textContent).toContain('綁定共有 250 個，畫面只畫前 200 個')

    const empty = await open('/topology', [
      [
        'GET',
        /^\/api\/topology\/overview$/,
        { bindings: [], certificates: [], targets: [], sites: [], total: 0, limit: 200 },
      ],
    ])
    expect(empty.el.textContent).toContain('目前還沒有任何綁定')
    expect(empty.el.querySelector('[role="region"]')).toBeNull()
  })

  it('shows the API error (out of scope is 404)', async () => {
    const currentMe = me()
    mockApi(currentMe) // the topology call is unknown here, so it answers 404
    const router = newRouter()
    await router.push('/topology?certificate=gone')
    await router.isReady()
    const el = mount(() => h(RouterView), router, currentMe)
    await settle()
    expect(unknownCalls).toEqual(['GET /api/topology/certificates/gone'])
    expect(el.querySelector('.n-alert')).not.toBeNull()
    expect(el.querySelector('[role="region"]')).toBeNull()
  })

  it.each([
    ['/certificates/c1', '/topology?certificate=c1'],
    ['/push/targets/tg1', '/topology?target=tg1'],
    ['/push/jobs/j1', '/topology?certificate=c1'],
  ])('%s links to the topology', async (path, expected) => {
    const { el, router } = await open(path)
    const button = [...el.querySelectorAll<HTMLButtonElement>('[data-testid="card-toolbar"] button')].find(
      (b) => ['在拓撲圖查看', '查看憑證拓撲圖'].includes(b.textContent?.trim() ?? ''),
    )
    expect(button, path).toBeDefined()
    button?.click()
    await settle()
    expect(router.currentRoute.value.fullPath).toBe(expected)
  })
})

describe('top bar: global search and notification bell (UI v2 WP-5)', () => {
  type Call = [string, RequestInit | undefined]

  async function openApp(path: string, currentMe: Me, overrides: [string, RegExp, unknown][] = []) {
    mockApi(currentMe, overrides)
    const router = newRouter()
    await router.push(path)
    await router.isReady()
    const el = mount(() => h(App), router, currentMe)
    await settle()
    expect(errors).toEqual([])
    expect(unknownCalls).toEqual([])
    return { el, router, calls: () => vi.mocked(fetch).mock.calls as unknown as Call[] }
  }

  it('the bell shows a dot for unread items; opening lists them and marks them read', async () => {
    const { el, calls } = await openApp('/', me(), [
      ['GET', /^\/api\/notifications$/, NOTIFICATIONS],
    ])
    const first = calls().find(([url]) => url === '/api/notifications')
    // The bell's polling is a background request: it does not extend the idle logout.
    expect((first?.[1]?.headers as Record<string, string>)['X-CRX-Background']).toBe('1')
    const bell = el.querySelector<HTMLButtonElement>('button.crx-bell')
    expect(bell?.getAttribute('aria-label')).toBe('通知（2 則未讀）')
    expect(el.querySelector('[data-testid="bell-dot"]')).not.toBeNull()

    bell?.click()
    await settle()
    expect(calls().some(([url, init]) => url === '/api/notifications/seen' && init?.method === 'POST')).toBe(
      true,
    )
    expect(el.querySelector('[data-testid="bell-dot"]')).toBeNull()
    const panel = document.body.querySelector('.crx-bell-panel')
    expect(panel?.textContent).toContain('推送（最近 7 天）')
    expect(panel?.textContent).toContain('PVE249 · ')
    expect(panel?.textContent).toContain('回滾失敗')
    expect(panel?.textContent).toContain('還有 2 則')
    expect(panel?.textContent).toContain('剩 3 天')
    const links = [...(panel?.querySelectorAll('a') ?? [])].map((a) => a.getAttribute('href'))
    // M5 WP-4t: the management certificate a job pinned by itself, last.
    expect(panel?.textContent).toContain('管理介面憑證已變更（最近 7 天）指紋已自動更新FADC-804')
    expect(links).toEqual([
      '/push/jobs/j1',
      '/push/jobs',
      '/certificates/c1',
      '/certificates',
      '/push/targets/t1',
    ])
  })

  it('the search shows grouped results and opens the chosen one with the keyboard', async () => {
    const { el, router, calls } = await openApp('/', me())
    const input = el.querySelector<HTMLInputElement>('.crx-search input')
    expect(input?.placeholder).toBe('全域搜尋憑證、裝置或組織…')
    input?.focus()
    input?.dispatchEvent(new FocusEvent('focus'))
    if (input) {
      input.value = 'www'
      input.dispatchEvent(new Event('input'))
    }
    await new Promise((resolve) => setTimeout(resolve, 300))
    await settle()
    expect(calls().some(([url]) => url === '/api/search?q=www')).toBe(true)
    const panel = document.body.querySelector('.crx-search-panel')
    const options = [...(panel?.querySelectorAll('[role="option"]') ?? [])].map((o) =>
      o.textContent?.replace(/\s+/g, ' ').trim(),
    )
    expect(options).toEqual([
      'wwwCN=www.example.com有效',
      '查看全部（7）',
      'PVE24910.16.0.249:8006 · DC1',
      '查看全部（1）',
    ])
    // The platform account's empty tenant / Site group is left out.
    expect(panel?.textContent).not.toContain('組織與 Site')

    input?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }))
    input?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }))
    await settle()
    expect(input?.getAttribute('aria-activedescendant')).toBe('crx-search-certificates-all')
    input?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))
    await new Promise((resolve) => setTimeout(resolve, 50))
    await settle()
    expect(router.currentRoute.value.fullPath).toBe('/certificates?q=www')
  })

  it('"/" focuses the search unless the person is typing elsewhere', async () => {
    const { el } = await openApp('/', me())
    const input = el.querySelector<HTMLInputElement>('.crx-search input')
    window.dispatchEvent(new KeyboardEvent('keydown', { key: '/' }))
    expect(document.activeElement).toBe(input)
  })

  it('an account without cert.read gets neither the search nor the bell', async () => {
    const auditor = me({
      tenant_id: 't1',
      roles: [{ role: 'auditor', tenant_id: 't1', site_id: null, permissions: ['audit.read'] }],
      permissions: ['audit.read'],
    })
    const { el, calls } = await openApp('/', auditor)
    expect(el.querySelector('.crx-search')).toBeNull()
    expect(el.querySelector('.crx-bell')).toBeNull()
    expect(calls().some(([url]) => url.startsWith('/api/notifications'))).toBe(false)
  })

  it.each([
    ['/push/targets?q=fw', '/api/targets?q=fw', '名稱、主機或 IP'],
    ['/admin/tenants?q=DC', '/api/tenants?q=DC', '組織或 Site 名稱'],
  ])('%s searches its list with the words from the URL', async (path, request, placeholder) => {
    const { el, calls } = await openApp(path, me())
    expect(calls().some(([url]) => url === request)).toBe(true)
    const search = el.querySelector<HTMLInputElement>(`.app-main input[placeholder="${placeholder}"]`)
    expect(search?.value).toBe(request.split('=')[1])
    // Search → clear → columns, left of the table (Toolbar.md).
    const tools = [...el.querySelectorAll('.app-main .crx-table-tools button')].map((b) =>
      b.textContent?.trim(),
    )
    expect(tools.slice(0, 3)).toEqual(['搜尋', '清除', '欄位'])
  })
})

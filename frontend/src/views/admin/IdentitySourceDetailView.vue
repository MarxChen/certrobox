<script setup lang="ts">
/**
 * Users › External account sources › <name>: what to enter at the IdP (redirect URI / SP
 * metadata), the IdP settings, and how its identities map to accounts. Each card saves on its
 * own (partial PATCH). Secrets are write-only: only "set / not set" is ever shown.
 */
import {
  NAlert,
  NButton,
  NCard,
  NDescriptions,
  NDescriptionsItem,
  NForm,
  NFormItem,
  NInput,
  NSelect,
  NSpace,
  NSwitch,
  NTag,
  NText,
  useMessage,
  type SelectOption,
} from 'naive-ui'
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import {
  DEFAULT_ROLES,
  MAPPABLE_ROLES,
  identityProvidersApi,
  type DefaultRole,
  type IdentityProvider,
  type IdpUpdateInput,
  type RoleMapping,
} from '@/api/identityProviders'
import { sitesApi, type Site } from '@/api/tenants'
import ActionButton from '@/components/ActionButton.vue'
import CardHeader from '@/components/CardHeader.vue'
import CopyField from '@/components/CopyField.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import { useApiError } from '@/composables/useApiError'
import { useConfirmDialog } from '@/composables/useConfirmDialog'
import { useLabels } from '@/composables/useLabels'
import { useAuthStore } from '@/stores/auth'
import { useBreadcrumbLabel } from '@/stores/breadcrumbs'

const NAMEID_FORMATS = [
  'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
  'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
  'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
]

const props = defineProps<{ idpId: string }>()

const { t } = useI18n()
const router = useRouter()
const confirm = useConfirmDialog()
const message = useMessage()
const auth = useAuthStore()
const describe = useApiError()
const labels = useLabels()

const idp = ref<IdentityProvider | null>(null)
const sites = ref<Site[]>([])
const error = ref<string | null>(null)
const busy = ref(false)

useBreadcrumbLabel(() => idp.value?.name)

const isSaml = computed(() => idp.value?.type === 'saml')
const isSystem = computed(() => idp.value?.tenant_id === null)
const canEditDomains = computed(() => auth.isPlatform('idp.manage'))

// --- form state (filled from the source on load) ---------------------------------------

const name = ref('')
const metadataXml = ref('')
const nameIdFormat = ref(NAMEID_FORMATS[0])
const emailAttribute = ref('')
const nameAttribute = ref('')
const issuer = ref('')
const clientId = ref('')
const clientSecret = ref('')
const scopes = ref('')
const tokenAuthMethod = ref<'client_secret_basic' | 'client_secret_post'>('client_secret_basic')
const nameClaim = ref('name')
const hostedDomain = ref('')
const domains = ref('')
const autoCreate = ref(false)
const defaultRole = ref<DefaultRole>('readonly')
const requireTotp = ref(false)
const mappings = ref<RoleMapping[]>([])

function fill(source: IdentityProvider): void {
  idp.value = source
  const c = source.config
  name.value = source.name
  metadataXml.value = ''
  nameIdFormat.value = c.name_id_format ?? NAMEID_FORMATS[0]
  emailAttribute.value = c.email_attribute ?? ''
  nameAttribute.value = c.name_attribute ?? ''
  issuer.value = c.issuer ?? ''
  clientId.value = c.client_id ?? ''
  clientSecret.value = ''
  scopes.value = (c.scopes ?? ['openid', 'email', 'profile']).join(' ')
  tokenAuthMethod.value = c.token_auth_method ?? 'client_secret_basic'
  nameClaim.value = c.name_claim ?? 'name'
  hostedDomain.value = c.hosted_domain ?? ''
  domains.value = source.domains.join('\n')
  autoCreate.value = source.auto_create
  defaultRole.value = (DEFAULT_ROLES as readonly string[]).includes(source.default_role)
    ? (source.default_role as DefaultRole)
    : 'readonly'
  requireTotp.value = source.require_totp
  mappings.value = source.role_mappings.map((m) => ({ ...m }))
}

async function load(): Promise<void> {
  error.value = null
  try {
    const source = await identityProvidersApi.get(props.idpId)
    fill(source)
    sites.value = source.tenant_id ? await sitesApi.list(source.tenant_id) : []
  } catch (e) {
    error.value = describe(e)
  }
}

onMounted(load)

async function save(body: IdpUpdateInput, done = t('idp.saved')): Promise<void> {
  if (!idp.value) return
  busy.value = true
  try {
    fill(await identityProvidersApi.update(idp.value.id, body))
    message.success(done)
  } catch (e) {
    message.error(describe(e))
  } finally {
    busy.value = false
  }
}

// --- header actions --------------------------------------------------------------------

function toggleEnabled(): void {
  const source = idp.value
  if (!source) return
  if (!source.enabled) {
    void save({ enabled: true }, t('idp.enableDone'))
    return
  }
  confirm({
    title: t('idp.disable'),
    content: t('idp.disableConfirm', { name: source.name }),
    positiveText: t('idp.disable'),
    negativeText: t('common.cancel'),
    onPositiveClick: () => save({ enabled: false }, t('idp.disableDone')),
  })
}

function remove(): void {
  const source = idp.value
  if (!source) return
  confirm({
    danger: true,
    title: t('idp.deleteTitle'),
    content: t('idp.deleteConfirm', { name: source.name }),
    positiveText: t('common.delete'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      try {
        await identityProvidersApi.remove(source.id)
        message.success(t('idp.deleted'))
        await router.replace({ name: 'user-sources' })
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

function rotate(): void {
  const source = idp.value
  if (!source) return
  confirm({
    title: t('idp.rotateSpKey'),
    content: t('idp.rotateConfirm'),
    positiveText: t('idp.rotateSpKey'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      try {
        fill(await identityProvidersApi.rotateSpKey(source.id))
        message.success(t('idp.rotated'))
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

async function refreshDiscovery(): Promise<void> {
  if (!idp.value) return
  busy.value = true
  try {
    fill(await identityProvidersApi.refresh(idp.value.id))
    message.success(t('idp.refreshed'))
  } catch (e) {
    message.error(describe(e))
  } finally {
    busy.value = false
  }
}

// --- IdP settings ----------------------------------------------------------------------

async function readMetadataFile(event: Event): Promise<void> {
  const file = (event.target as HTMLInputElement).files?.[0]
  if (file) metadataXml.value = await file.text()
}

function saveSaml(): void {
  const body: IdpUpdateInput = {
    name: name.value.trim(),
    config: {
      name_id_format: nameIdFormat.value,
      email_attribute: emailAttribute.value.trim() || null,
      name_attribute: nameAttribute.value.trim() || null,
    },
  }
  if (metadataXml.value.trim()) body.saml_metadata_xml = metadataXml.value
  void save(body)
}

function saveOidc(): void {
  const body: IdpUpdateInput = {
    name: name.value.trim(),
    config: {
      issuer: issuer.value.trim() || null,
      client_id: clientId.value.trim() || null,
      scopes: scopes.value.split(/\s+/).filter(Boolean),
      token_auth_method: tokenAuthMethod.value,
      name_claim: nameClaim.value.trim() || 'name',
      hosted_domain: hostedDomain.value.trim() || null,
    },
  }
  if (clientSecret.value) body.client_secret = clientSecret.value
  void save(body)
}

function clearSecret(): void {
  void save({ client_secret: '' })
}

const nameIdOptions = computed<SelectOption[]>(() =>
  NAMEID_FORMATS.map((f) => ({ label: f.split(':').pop() ?? f, value: f })),
)
const authMethodOptions: SelectOption[] = [
  { label: 'client_secret_basic', value: 'client_secret_basic' },
  { label: 'client_secret_post', value: 'client_secret_post' },
]

// --- account mapping -------------------------------------------------------------------

const defaultRoleOptions = computed<SelectOption[]>(() =>
  DEFAULT_ROLES.map((r) => ({ label: labels.role(r), value: r })),
)
const mappingRoleOptions = computed<SelectOption[]>(() =>
  MAPPABLE_ROLES.map((r) => ({ label: labels.role(r), value: r })),
)
const matchOptions = computed<SelectOption[]>(() => [
  { label: t('idp.mappingMatches.equals'), value: 'equals' },
  { label: t('idp.mappingMatches.contains'), value: 'contains' },
])
const siteOptions = computed<SelectOption[]>(() =>
  sites.value.map((s) => ({ label: s.name, value: s.id })),
)

function addMapping(): void {
  mappings.value = [
    ...mappings.value,
    { source: 'groups', match: 'equals', value: '', role: 'readonly', site_id: null },
  ]
}

function removeMapping(index: number): void {
  mappings.value = mappings.value.filter((_, i) => i !== index)
}

function saveAccounts(): void {
  const body: IdpUpdateInput = {
    require_totp: requireTotp.value,
  }
  if (!isSystem.value) {
    body.auto_create = autoCreate.value
    body.default_role = defaultRole.value
    body.role_mappings = mappings.value
      .filter((m) => m.source.trim() && m.value.trim())
      .map((m) => ({
        ...m,
        source: m.source.trim(),
        site_id: m.role === 'site_admin' ? m.site_id : null,
      }))
  }
  if (canEditDomains.value) {
    body.domains = domains.value
      .split(/[\s,]+/)
      .map((d) => d.trim())
      .filter(Boolean)
  }
  void save(body)
}

const missingText = computed(() =>
  idp.value && idp.value.missing.length
    ? t('idp.missing', { fields: idp.value.missing.join(t('common.listSeparator')) })
    : null,
)
</script>

<template>
  <div class="stack">
    <n-alert
      v-if="error"
      type="error"
      :show-icon="false"
    >
      {{ error }}
    </n-alert>

    <template v-if="idp">
      <!-- Summary -->
      <n-card>
        <template #header>
          <card-header :title="idp.name">
            <action-button
              v-if="idp.enabled"
              :loading="busy"
              data-testid="toggle-enabled"
              @click="toggleEnabled"
            >
              {{ t('idp.disable') }}
            </action-button>
            <n-button
              v-else-if="idp.configured"
              type="primary"
              :loading="busy"
              data-testid="toggle-enabled"
              @click="toggleEnabled"
            >
              {{ t('idp.enable') }}
            </n-button>
            <action-button
              danger
              @click="remove"
            >
              {{ t('common.delete') }}
            </action-button>
          </card-header>
        </template>
        <n-descriptions
          :column="2"
          label-placement="left"
          size="small"
        >
          <n-descriptions-item :label="t('idp.type')">
            <n-tag size="small">
              {{ t(`idp.types.${idp.type}`) }}
            </n-tag>
          </n-descriptions-item>
          <n-descriptions-item :label="t('idp.level')">
            {{ idp.tenant_id === null ? t('idp.systemLevel') : idp.tenant_name }}
          </n-descriptions-item>
          <n-descriptions-item :label="t('idp.status')">
            <status-badge
              v-if="idp.enabled"
              status="valid"
              :label="t('idp.enabled')"
            />
            <status-badge
              v-else-if="!idp.configured"
              status="soon"
              :label="t('idp.notConfigured')"
            />
            <status-badge
              v-else
              status="unknown"
              :label="t('idp.disabled')"
            />
          </n-descriptions-item>
          <n-descriptions-item :label="t('idp.certExpiry')">
            {{ idp.cert_not_after ? labels.dateTime(idp.cert_not_after) : t('common.none') }}
          </n-descriptions-item>
        </n-descriptions>
        <n-alert
          v-if="missingText"
          type="warning"
          :show-icon="false"
          class="gap-top"
        >
          {{ missingText }}
        </n-alert>
      </n-card>

      <!-- What to enter at the IdP -->
      <n-card :title="t('idp.forIdp')">
        <n-text
          depth="3"
          class="crx-help"
        >
          {{ t('idp.forIdpHint') }}
        </n-text>
        <n-form
          label-placement="top"
          class="gap-top"
        >
          <template v-if="isSaml">
            <n-form-item :label="t('idp.entityId')">
              <copy-field
                :value="idp.redirect_urls.entity_id ?? ''"
                :label="t('idp.entityId')"
              />
            </n-form-item>
            <n-form-item :label="t('idp.acsUrl')">
              <copy-field
                :value="idp.redirect_urls.acs_url ?? ''"
                :label="t('idp.acsUrl')"
              />
            </n-form-item>
            <n-form-item :label="t('idp.metadataUrl')">
              <n-space
                vertical
                class="full"
              >
                <copy-field
                  :value="idp.redirect_urls.metadata_url ?? ''"
                  :label="t('idp.metadataUrl')"
                />
                <a
                  :href="idp.redirect_urls.metadata_url ?? '#'"
                  class="crx-link"
                  download
                >{{ t('idp.downloadMetadata') }}</a>
              </n-space>
            </n-form-item>
            <n-form-item :label="t('idp.spCert')">
              <n-space align="center">
                <n-text v-if="idp.sp_cert">
                  {{ labels.dateTime(idp.sp_cert.not_after) }}
                </n-text>
                <action-button
                  size="small"
                  @click="rotate"
                >
                  {{ t('idp.rotateSpKey') }}
                </action-button>
              </n-space>
            </n-form-item>
          </template>
          <n-form-item
            v-else
            :label="t('idp.redirectUri')"
          >
            <copy-field
              :value="idp.redirect_urls.redirect_uri ?? ''"
              :label="t('idp.redirectUri')"
            />
          </n-form-item>
          <n-form-item :label="t('idp.loginUrl')">
            <copy-field
              :value="idp.login_url"
              :label="t('idp.loginUrl')"
            />
          </n-form-item>
        </n-form>
      </n-card>

      <!-- IdP settings -->
      <n-card :title="isSaml ? t('idp.samlIdp') : t('idp.oidcIdp')">
        <n-form
          label-placement="top"
          @submit.prevent="isSaml ? saveSaml() : saveOidc()"
        >
          <n-form-item :label="t('idp.name')">
            <n-input
              v-model:value="name"
              :maxlength="200"
            />
          </n-form-item>

          <template v-if="isSaml">
            <n-form-item
              :label="t('idp.metadataXml')"
              :feedback="t('idp.metadataXmlHint')"
            >
              <n-space
                vertical
                class="full"
              >
                <n-input
                  v-model:value="metadataXml"
                  type="textarea"
                  class="crx-mono"
                  :autosize="{ minRows: 3, maxRows: 10 }"
                  :input-props="{ spellcheck: false }"
                />
                <input
                  type="file"
                  accept=".xml,application/xml,text/xml,application/samlmetadata+xml"
                  :aria-label="t('idp.metadataFile')"
                  @change="readMetadataFile"
                >
              </n-space>
            </n-form-item>
            <n-descriptions
              :column="1"
              label-placement="left"
              size="small"
              class="gap"
            >
              <n-descriptions-item :label="t('idp.idpEntityId')">
                <code class="crx-mono">{{ idp.config.idp_entity_id ?? t('common.none') }}</code>
              </n-descriptions-item>
              <n-descriptions-item :label="t('idp.idpSsoUrl')">
                <code class="crx-mono">{{ idp.config.idp_sso_url ?? t('common.none') }}</code>
              </n-descriptions-item>
              <n-descriptions-item :label="t('idp.idpCerts')">
                <template v-if="idp.idp_certs.length">
                  <div
                    v-for="cert in idp.idp_certs"
                    :key="cert.subject + cert.not_after"
                  >
                    <code class="crx-mono">{{ cert.subject }}</code>
                    · {{ labels.dateTime(cert.not_after) }}
                  </div>
                </template>
                <span v-else>{{ t('common.none') }}</span>
              </n-descriptions-item>
            </n-descriptions>
            <div class="grid">
              <n-form-item :label="t('idp.nameIdFormat')">
                <n-select
                  v-model:value="nameIdFormat"
                  :options="nameIdOptions"
                />
              </n-form-item>
              <n-form-item
                :label="t('idp.emailAttribute')"
                :feedback="t('idp.emailAttributeHint')"
              >
                <n-input v-model:value="emailAttribute" />
              </n-form-item>
              <n-form-item :label="t('idp.nameAttribute')">
                <n-input v-model:value="nameAttribute" />
              </n-form-item>
            </div>
          </template>

          <template v-else>
            <n-form-item
              :label="t('idp.issuer')"
              :feedback="t('idp.issuerHint')"
            >
              <n-input
                v-model:value="issuer"
                class="crx-mono"
              />
            </n-form-item>
            <div class="grid">
              <n-form-item :label="t('idp.clientId')">
                <n-input v-model:value="clientId" />
              </n-form-item>
              <n-form-item
                :label="t('idp.clientSecret')"
                :feedback="t('idp.secretReplace')"
              >
                <n-space
                  vertical
                  class="full"
                >
                  <n-space align="center">
                    <status-badge
                      :status="idp.secrets_set.includes('client_secret') ? 'valid' : 'unknown'"
                      :label="
                        idp.secrets_set.includes('client_secret')
                          ? t('idp.secretSet')
                          : t('idp.secretNotSet')
                      "
                      data-testid="secret-status"
                    />
                    <action-button
                      v-if="idp.secrets_set.includes('client_secret')"
                      size="small"
                      danger
                      @click="clearSecret"
                    >
                      {{ t('idp.secretClear') }}
                    </action-button>
                  </n-space>
                  <n-input
                    v-model:value="clientSecret"
                    type="password"
                    show-password-on="click"
                    autocomplete="off"
                    :input-props="{ 'aria-label': t('idp.clientSecret') }"
                  />
                </n-space>
              </n-form-item>
              <n-form-item :label="t('idp.scopes')">
                <n-input
                  v-model:value="scopes"
                  class="crx-mono"
                />
              </n-form-item>
              <n-form-item :label="t('idp.tokenAuthMethod')">
                <n-select
                  v-model:value="tokenAuthMethod"
                  :options="authMethodOptions"
                />
              </n-form-item>
              <n-form-item :label="t('idp.nameClaim')">
                <n-input v-model:value="nameClaim" />
              </n-form-item>
              <n-form-item
                :label="t('idp.hostedDomain')"
                :feedback="t('idp.hostedDomainHint')"
              >
                <n-input v-model:value="hostedDomain" />
              </n-form-item>
            </div>
            <n-form-item :label="t('idp.discovery')">
              <n-space align="center">
                <n-text>
                  {{
                    idp.discovery
                      ? t('idp.discoveryFetched', {
                        time: labels.dateTime(idp.discovery.fetched_at),
                        until: labels.dateTime(idp.discovery.expires_at),
                      })
                      : t('idp.discoveryNone')
                  }}
                </n-text>
                <action-button
                  size="small"
                  :loading="busy"
                  :disabled="!idp.config.issuer"
                  @click="refreshDiscovery"
                >
                  {{ t('idp.refresh') }}
                </action-button>
              </n-space>
            </n-form-item>
          </template>

          <n-space>
            <n-button
              type="primary"
              attr-type="submit"
              :loading="busy"
            >
              {{ t('common.save') }}
            </n-button>
          </n-space>
        </n-form>
      </n-card>

      <!-- Account mapping -->
      <n-card :title="t('idp.accounts')">
        <n-form
          label-placement="top"
          @submit.prevent="saveAccounts"
        >
          <n-form-item
            :label="t('idp.domains')"
            :feedback="canEditDomains ? t('idp.domainsHint') : t('idp.domainsPlatformOnly')"
          >
            <n-input
              v-model:value="domains"
              type="textarea"
              class="crx-mono"
              :disabled="!canEditDomains"
              :autosize="{ minRows: 2, maxRows: 8 }"
              data-testid="domains"
            />
          </n-form-item>
          <n-form-item
            :label="t('idp.requireTotp')"
            :feedback="t('idp.requireTotpHint')"
          >
            <n-switch v-model:value="requireTotp" />
          </n-form-item>

          <template v-if="isSystem">
            <n-text
              depth="3"
              class="crx-help"
            >
              {{ t('idp.autoCreateSystem') }}
            </n-text>
          </template>
          <template v-else>
            <div class="grid">
              <n-form-item
                :label="t('idp.autoCreate')"
                :feedback="t('idp.autoCreateHint')"
              >
                <n-switch v-model:value="autoCreate" />
              </n-form-item>
              <n-form-item :label="t('idp.defaultRole')">
                <n-select
                  v-model:value="defaultRole"
                  :options="defaultRoleOptions"
                />
              </n-form-item>
            </div>
            <n-form-item
              :label="t('idp.mappings')"
              :feedback="t('idp.mappingsHint')"
            >
              <n-space
                vertical
                class="full"
              >
                <div
                  v-for="(mapping, index) in mappings"
                  :key="`mapping-${index}`"
                  class="mapping-row"
                >
                  <n-input
                    v-model:value="mapping.source"
                    :placeholder="t('idp.mappingSource')"
                    :input-props="{ 'aria-label': t('idp.mappingSource') }"
                  />
                  <n-select
                    v-model:value="mapping.match"
                    :options="matchOptions"
                    :aria-label="t('idp.mappingMatch')"
                  />
                  <n-input
                    v-model:value="mapping.value"
                    :placeholder="t('idp.mappingValue')"
                    :input-props="{ 'aria-label': t('idp.mappingValue') }"
                  />
                  <n-select
                    v-model:value="mapping.role"
                    :options="mappingRoleOptions"
                    :aria-label="t('idp.mappingRole')"
                  />
                  <n-select
                    v-if="mapping.role === 'site_admin'"
                    v-model:value="mapping.site_id"
                    :options="siteOptions"
                    :placeholder="t('idp.mappingSite')"
                    :aria-label="t('idp.mappingSite')"
                  />
                  <span v-else />
                  <action-button
                    danger
                    @click="removeMapping(index)"
                  >
                    {{ t('idp.removeMapping') }}
                  </action-button>
                </div>
                <action-button @click="addMapping">
                  {{ t('idp.addMapping') }}
                </action-button>
              </n-space>
            </n-form-item>
          </template>

          <n-space>
            <n-button
              type="primary"
              attr-type="submit"
              :loading="busy"
            >
              {{ t('common.save') }}
            </n-button>
          </n-space>
        </n-form>
      </n-card>
    </template>
  </div>
</template>

<style scoped>
.stack {
  display: flex;
  flex-direction: column;
  gap: var(--space-4);
}

.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  column-gap: var(--space-4);
}

.full {
  width: 100%;
}

.gap {
  margin-bottom: var(--space-3);
}

.gap-top {
  margin-top: var(--space-3);
}

.mapping-row {
  display: grid;
  grid-template-columns: 1.2fr 0.8fr 1.2fr 1fr 1fr auto;
  gap: var(--space-2);
  align-items: center;
}

@media (width <= 720px) {
  .mapping-row {
    grid-template-columns: 1fr;
  }
}
</style>

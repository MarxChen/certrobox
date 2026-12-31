<script setup lang="ts">
/**
 * Create or edit a binding: one certificate on one service of a target, with its SSL Check
 * address (where the service presents the certificate; checked before and after a push). Only certificates of the target's tenant that are shared by
 * the whole tenant or linked to the target's Site are offered (W2-b; the API checks again).
 *
 * M5 WP-2b (W2b-a): for a device that can be read, a new binding's scope can be picked from the
 * last read of the device (server policies, SNI entries with the policies using them); the
 * picked scope fills the fields below, which stay editable (manual entry still works).
 * FortiADC's certificate group is picked by virtual server (M5 WP-4b): the group and member are
 * filled in; manual entry shows their fields instead of the virtual server. Every virtual server
 * that has the certificate gets an SSL Check address of its own (M5 WP-4m), filled in with where
 * it listens; another address gets a warning, also when editing (M5 WP-4e; it may be right behind
 * NAT, so it can be saved). The form is about one virtual server, the picked one or the edited
 * row's: those that share its certificate are named, their addresses shown on request (M5 WP-4m2).
 * For the management service the target's own address is filled in, and stored as "empty" while
 * unchanged (M5 WP-4h).
 *
 * M5 WP-4j: the certificate a picked virtual server uses now is selected by itself when it is in
 * the library. A virtual server whose certificate group is already bound opens that binding: the
 * device has one certificate there, so saving changes the binding instead of adding another.
 *
 * M5 WP-4k: instead, a certificate for another domain can be added to the group (SNI). The device
 * picks it by the domain the client asks for, so every address gets a domain of the certificate.
 * What a binding does, replace or add, is fixed once it is created (K-9).
 *
 * M5 WP-4p: a virtual server of a shared certificate group gets a group of its own by default
 * (`VirtualServerPicker`), and with VDOMs the certificate goes to the server's VDOM or to
 * `global`, which every VDOM can use; that is fixed once created as well (O-7, O-9).
 *
 * M5 WP-4n: FortiADC's settings that name a certificate themselves are picked from the read as well
 * (`DirectPlacePicker`). A real server SSL profile's certificate is only seen by the servers behind
 * the device, so it has no SSL Check address; what else to know about the certificate is said
 * below it (N-11, N-13). DNS over TLS and DNS over HTTPS (M5 WP-4n3) take no new binding while
 * both are off on the device, nor a certificate that cannot serve them, and get a first SSL Check
 * address by themselves.
 *
 * A new binding whose place is picked from a read older than ten minutes reads the device by
 * itself, once per opening (M5 WP-4f): the last list stays usable meanwhile, and after a failure.
 */
import {
  NAlert,
  NButton,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NSelect,
  NSpace,
  NText,
} from 'naive-ui'
import { computed, nextTick, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import { ApiError } from '@/api/client'
import { certificatesApi, type Certificate } from '@/api/certificates'
import {
  targetsApi,
  type Binding,
  type DeviceKind,
  type ScopeOption,
  type Target,
} from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import DeviceFormFields from '@/components/push/DeviceFormFields.vue'
import DevicePlace from '@/components/push/DevicePlace.vue'
import DirectPlacePicker from '@/components/push/DirectPlacePicker.vue'
import SwitchField from '@/components/push/SwitchField.vue'
import VirtualServerPicker from '@/components/push/VirtualServerPicker.vue'
import {
  addedAt,
  asksForDomain,
  certificateDomains,
  firstDomain,
  groupMembers,
  isAdded,
  memberToAdd,
} from '@/composables/addedMember'
import { storedAddress, targetCheckAddress, usesTargetAddress } from '@/composables/bindingCheck'
import {
  DNS_TLS,
  SERVER_SSL,
  certificateNotes,
  certificateProblems,
  dnsCheckAddress,
  dnsIsOff,
  isDirect,
  isUnseen,
} from '@/composables/directServices'
import {
  addressLeftOut,
  confirmsChanged,
  listeningAlone,
  listeningAt,
  listeningOf,
  otherAddress,
  refusesWithoutDomain,
  serverAddresses,
  serverConfirms,
  splitAddresses,
  type Listening,
  type ServerAddress,
} from '@/composables/serverAddresses'
import { refilled } from '@/composables/sslCheckAddress'
import {
  initialValues,
  inventoryOptions,
  pickedValues,
  problems,
  sameScope,
  schemaFields,
  scopeKey,
  servedThrough,
  serverText,
  serviceAvailable,
  toBody,
  unusedOption,
  type FieldValue,
} from '@/composables/targets'
import { useApiError } from '@/composables/useApiError'
import { placeIsGone, readIsStale, useDeviceInventory } from '@/composables/useDeviceInventory'
import { useInventoryReadError } from '@/composables/useInventoryReadError'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'
import {
  BY_VIRTUAL_SERVER,
  bindingAt,
  certificateHome,
  keptInGlobal,
  knownCertificate,
  refill,
} from '@/composables/virtualServers'

const props = defineProps<{
  target: Target
  kind: DeviceKind | null
  /** Null: a new binding. */
  binding: Binding | null
  /** Services already bound (a service takes one binding). */
  taken: readonly string[]
  /** The target's bindings. */
  bindings: readonly Binding[]
  /** FortiADC: the virtual server of the row being edited, as `used_by` names it. */
  rowServer?: string | null
}>()

const show = defineModel<boolean>('show', { required: true })
const emit = defineEmits<{
  saved: [binding: Binding]
  /** The device was read: the target page shows the new list too. */
  read: []
}>()

const i18n = useI18n()
const { t } = i18n
const te = (key: string) => i18n.te(key)
const describe = useApiError()

/** The API's page size limit; a tenant with more certificates can search by name. */
const CERT_LIMIT = 200

const service = ref<string | null>(null)
const certificateId = ref<string | null>(null)
const confirmAddress = ref('')
const certificates = ref<Certificate[]>([])
const loadingCerts = ref(false)
const saving = ref(false)
const error = ref<string | null>(null)

const serviceLabel = (name: string) =>
  te(`targets.services.${name}`) ? t(`targets.services.${name}`) : name
const pushLabels = usePushLabels()

const serviceOptions = computed(() =>
  (props.kind?.services ?? []).map((s) => ({
    label: serviceLabel(s),
    value: s,
    // Services with a scope (M5 WP-1) take one binding per scope, so they stay selectable.
    disabled: props.binding === null && !serviceAvailable(props.kind, s, props.taken),
  })),
)

/** The scope form of the chosen service; a binding's scope is fixed once created (W1-c). */
const scopeFields = computed(() =>
  service.value === null ? [] : schemaFields(props.kind?.scopes?.[service.value]),
)
const scopeValues = ref<Record<string, FieldValue>>({})
const tried = ref(false)
const serverFields = ref<string[]>([])
const scopeProblems = computed(() =>
  tried.value ? problems(scopeFields.value, scopeValues.value) : {},
)
watch(scopeFields, (fields) => {
  scopeValues.value = initialValues(fields)
  serverFields.value = []
})

// --- picking the scope from the device (M5 WP-2b) ---------------------------------------------

const labels = useLabels()
/** A failed read of the device: its code in words (a 502 carries the Connector's code). */
const { inventory, reading, readError, load: loadInventory, read: readDevice } = useDeviceInventory(
  useInventoryReadError(),
)
const picked = ref<string | null>(null)
const offersInventory = computed(
  () => props.binding === null && props.kind?.inventory === true && scopeFields.value.length > 0,
)
/** FortiADC (M5 WP-4b): the place is picked by virtual server; `manual` shows the fields. */
const byServer = computed(() => offersInventory.value && service.value === BY_VIRTUAL_SERVER)
/** FortiADC: a setting that names its certificate itself (M5 WP-4n). */
const direct = computed(() => offersInventory.value && isDirect(service.value))
/** Either way the fields stay hidden unless the person asks for them. */
const picksPlace = computed(() => byServer.value || direct.value)
const manual = ref(false)
/** FortiADC: the picked virtual server. */
const server = ref<string | null>(null)
/** A new read no longer has what was picked; shown until the person picks again. */
const gone = ref(false)
/** While the picks follow a new read: not the person's choice. */
let following = false
/** The scope fields as the last pick filled them in. */
let pickedFields = ''
const readText = computed(() => {
  const last = inventory.value?.read_at
  if (!last) return t(`bindings.inventory.${reading.value ? 'readingFirst' : 'never'}`)
  return t(`bindings.inventory.${reading.value ? 'readingAgain' : 'readAt'}`, {
    time: labels.dateTime(last),
  })
})
const options = computed(() => inventoryOptions(inventory.value?.inventory, service.value))
/** FortiADC: add a certificate to the group of the picked virtual server (M5 WP-4k). */
const adds = ref(false)
/** ... or of the group the push creates for it (M5 WP-4p). */
const create = ref(false)
const toAdd = computed(() =>
  byServer.value && (props.kind?.adds_entry ?? {})[BY_VIRTUAL_SERVER] !== undefined
    ? memberToAdd(options.value, server.value, props.bindings, create.value)
    : null,
)
const pickedOption = computed(() =>
  adds.value
    ? toAdd.value
    : (options.value.find((o) => scopeKey(o.scope) === picked.value) ?? null),
)
const unsupportedLabel = (code: string) =>
  te(`bindings.inventory.unsupported.${code}`) ? t(`bindings.inventory.unsupported.${code}`) : code

function optionLabel(option: ScopeOption): string {
  const parts = [pushLabels.scope(option.scope)]
  if (option.details.certificate) {
    parts.push(t('bindings.inventory.uses', { certificate: option.details.certificate }))
  }
  const through = servedThrough(service.value)
  if (through) {
    parts.push(
      option.used_by.length > 0
        ? t('bindings.inventory.usedBy', {
            names: option.used_by.join(t('common.listSeparator')),
          })
        : t(`bindings.inventory.${through.unused}`),
    )
  }
  if (option.unsupported) parts.push(unsupportedLabel(option.unsupported))
  return parts.join(' · ')
}

const pickOptions = computed(() =>
  options.value.map((o) => ({
    label: optionLabel(o),
    value: scopeKey(o.scope),
    disabled: o.unsupported !== null,
  })),
)
const pickFeedback = computed(() => {
  if (!inventory.value?.read_at) return readText.value
  const parts = [readText.value]
  if (inventory.value?.inventory?.truncated) parts.push(t('bindings.inventory.truncated'))
  parts.push(t('bindings.inventory.pickHint'))
  return parts.join(' ')
})
/** Nothing picked: the hidden fields may be complete all the same (`vdom` has a default). */
const directMissing = computed(() => direct.value && !manual.value && pickedOption.value === null)
/** The picked place serves nobody (an SNI configuration or certificate group nothing uses). */
const unusedWarning = computed(() =>
  unusedOption(service.value, pickedOption.value)
    ? t(`bindings.inventory.${servedThrough(service.value)?.unused}Warning`)
    : null,
)

watch(service, () => {
  picked.value = null
  adds.value = false
  create.value = false
  gone.value = false
})
const pickedKey = computed(() => (pickedOption.value ? scopeKey(pickedOption.value.scope) : null))
// By key: the same place in a new read must not undo what was typed since it was picked.
watch(pickedKey, () => {
  const option = pickedOption.value
  if (option && !following) gone.value = false
  // From empty fields: a root option has no `adom` / `vdom`, and one picked before must not
  // leave its own (M5 WP-2i).
  if (option) {
    scopeValues.value = pickedValues(scopeFields.value, option.scope)
    pickedFields = JSON.stringify(scopeValues.value)
  }
  // Hidden fields must not keep the place of a server picked before (WP-4b).
  else if (picksPlace.value && !manual.value) scopeValues.value = initialValues(scopeFields.value)
})
/** The two ways replace each other (the virtual server is not asked for in manual entry): typing
 * starts from what was picked, picking starts over. */
watch(manual, (on) => {
  if (!picksPlace.value) return
  picked.value = null
  adds.value = false
  create.value = false
  server.value = null
  gone.value = false
  if (!on) scopeValues.value = initialValues(scopeFields.value)
})

// --- FortiADC: the binding and the certificate the picked place has (M5 WP-4j) -----------------

/** The picked place's binding: the form then changes it. */
const bound = computed(() =>
  picksPlace.value && !manual.value && service.value !== null
    ? bindingAt(pickedOption.value, props.bindings, service.value)
    : null,
)
/** The binding a save changes; null: it adds one. */
const existing = computed(() => props.binding ?? bound.value)
const boundText = computed(() =>
  bound.value
    ? t(`bindings.${direct.value ? 'direct' : 'virtualServer'}.bound`, {
        certificate: bound.value.certificate_name,
      })
    : null,
)
/** The certificate the picked place uses now, when it is in the library. */
const inUse = computed(() =>
  offersInventory.value
    ? knownCertificate(pickedOption.value, inventory.value?.certificates)
    : null,
)
let filledCertificate: string | null = null
watch(
  [() => bound.value?.id, () => bound.value?.certificate_id ?? inUse.value?.certificate_id ?? null],
  ([id, next], [before]) => {
    const entered = id !== undefined && id !== before
    certificateId.value = refill(certificateId.value, filledCertificate, next, entered)
    filledCertificate = next
  },
)

// --- FortiADC: where the certificate is kept (M5 WP-4p O-7) ------------------------------------

/** The person chose Global; meaningful only where there is a choice. */
const sharedStore = ref(false)
const home = computed(() =>
  certificateHome(
    existing.value?.scope ??
      pickedOption.value?.scope ??
      (manual.value ? (toBody(scopeFields.value, scopeValues.value) as ScopeOption['scope']) : null),
    options.value,
    service.value === null ? undefined : props.kind?.shared_places?.[service.value],
  ),
)
/** Fixed for a binding that exists, and for a group of `global`. */
const homeFixed = computed(() => existing.value !== null || home.value?.vdom === null)
const homeValue = computed({
  get: () => {
    const inGlobal = existing.value ? keptInGlobal(existing.value) : sharedStore.value
    return inGlobal || home.value?.vdom === null ? 'global' : 'vdom'
  },
  set: (value: string) => {
    sharedStore.value = value === 'global'
  },
})
const homeOptions = computed(() => [
  ...(home.value?.vdom
    ? [{ label: t('bindings.home.vdom', { vdom: home.value.vdom }), value: 'vdom' }]
    : []),
  { label: t('bindings.home.global'), value: 'global' },
])
const homeHint = computed(() => {
  if (existing.value) return t('bindings.home.fixedHint')
  if (home.value?.vdom === null) return t('bindings.home.globalGroupHint')
  return t(`bindings.home.${homeValue.value}Hint`)
})
watch([service, server], () => {
  sharedStore.value = false
})

// --- the SSL Check address filled in ----------------------------------------------------------

/** What the form filled in by itself; anything else in the field is the person's own. */
const filled = ref<string | null>(null)

/** The target's own address, for the management service only (WP-4c: empty means the same). */
const ownAddress = computed(() =>
  usesTargetAddress(props.kind ?? undefined, service.value)
    ? targetCheckAddress(props.target)
    : null,
)

// FortiADC: one address per virtual server that has the certificate (M5 WP-4e, WP-4m).
/** The place in the last read: the bound one when editing, else the picked or typed one. */
const place = computed(() => {
  if (pickedOption.value) return pickedOption.value
  const scope = props.binding?.scope ?? toBody(scopeFields.value, scopeValues.value)
  const found = options.value.find((o) => sameScope(o.scope, scope as ScopeOption['scope']))
  // Not pushed yet: where its member will be.
  return found ?? (props.binding?.adds_entry ? addedAt(options.value, props.binding.scope) : null)
})
/** The certificate is picked by domain: added by the form, or by the binding it changes. */
const byDomain = computed(() => adds.value || existing.value?.adds_entry === true)
/** The chosen certificate, when it is among those loaded. */
const chosen = computed(() => certificates.value.find((c) => c.id === certificateId.value) ?? null)
/** Its domains; null: not known here. */
const domains = computed(() => {
  const version = chosen.value?.current_version
  return version ? certificateDomains(version) : null
})
const notes = computed(() => certificateNotes(service.value, chosen.value))
const unseen = computed(() => isUnseen(props.kind, service.value))
const domain = computed(() => firstDomain(domains.value ?? []))
/** What to fill in for a service with one address: the target's own for the management service,
 * where DNS probably answers for a new binding of the DNS setting (M5 WP-4n3), else nothing. A
 * binding of the DNS setting that exists shows the address it has. */
const suggested = computed(() => {
  if (ownAddress.value !== null) return ownAddress.value
  if (service.value !== DNS_TLS) return null
  if (existing.value) return existing.value.confirm ?? null
  if (directMissing.value) return null
  const vdom = String(pickedOption.value?.scope.vdom ?? scopeValues.value.vdom ?? 'root')
  return dnsCheckAddress(props.target, vdom, place.value, domain.value)
})
watch(suggested, (next) => {
  confirmAddress.value = refilled(confirmAddress.value, filled.value, next)
  filled.value = next
})
/** DNS over TLS and DNS over HTTPS: why a new binding, or another certificate, cannot work (M5
 * WP-4n3). With both switched off the device keeps no certificate, whichever it is. */
const dnsOff = computed(
  () =>
    service.value === DNS_TLS &&
    existing.value === null &&
    pickedOption.value !== null &&
    dnsIsOff(pickedOption.value),
)
const certProblems = computed(() =>
  certificateId.value === existing.value?.certificate_id
    ? []
    : certificateProblems(service.value, chosen.value),
)
const blocked = computed(() => dnsOff.value || certProblems.value.length > 0)
/** The virtual server refuses a check without a domain (M5 WP-4r). */
const needsDomain = (of: string) => refusesWithoutDomain(of, options.value, props.binding)
const perServer = computed(
  () => service.value !== null && (props.kind?.checks_per_server ?? []).includes(service.value),
)
/** The virtual servers to ask an address for; null: the service has one address, also for a place
 * typed in that the last read does not have. */
const servers = computed<Listening | null>(() => {
  if (!perServer.value) return null
  if (place.value && place.value.used_by.length > 0) return listeningAt(place.value)
  if (props.binding) return listeningOf(props.binding)
  return server.value === null ? null : listeningAlone(options.value, server.value)
})
const addresses = ref<ServerAddress[]>([])
function fillAddresses(from: readonly ServerAddress[]): void {
  addresses.value = servers.value
    ? serverAddresses(servers.value, existing.value, from, (of) =>
        byDomain.value || needsDomain(of) ? domain.value : null,
      )
    : []
}
watch([servers, () => existing.value?.id, domain, byDomain], ([, id], [, before]) =>
  // A binding that exists shows its own addresses.
  fillAddresses(id === before ? addresses.value : []),
)
/** Nothing to ask for until a virtual server is picked, or when no client sees the certificate. */
const asksAddress = computed(
  () =>
    !unseen.value &&
    !(perServer.value && byServer.value && !manual.value && server.value === null),
)
const leftOut = computed(() => addressLeftOut(existing.value, addresses.value))
function addressWarning(address: ServerAddress): string | null {
  // Of a certificate several virtual servers share, an address does not stop the push (WP-4u).
  const shared = addresses.value.length > 1 ? 'Shared' : ''
  const right = otherAddress(address)
  if (right !== null) {
    return t(`bindings.confirmOtherServer${shared}`, {
      server: serverText(address.server),
      address: right,
    })
  }
  const refuses = needsDomain(address.server)
  if (!byDomain.value && !refuses) return null
  if (domains.value === null || asksForDomain(address.text, domains.value)) return null
  return t(`bindings.${refuses ? `confirmSniRequired${shared}` : 'confirmNeedsDomain'}`, {
    domains: domains.value.join(t('common.listSeparator')),
  })
}

// The form is about one virtual server; the others that share its certificate are named, and their
// addresses are a click away (M5 WP-4m2). They are saved with it either way.
const mainServer = computed(() => {
  if (props.binding === null) return server.value
  const using = place.value?.used_by ?? []
  const row = props.rowServer ?? null
  return using.length === 0 || (row !== null && using.includes(row)) ? row : (using[0] ?? null)
})
const shown = computed(() => splitAddresses(addresses.value, mainServer.value))
const othersText = computed(() =>
  shown.value.others.length === 0
    ? null
    : t(`bindings.virtualServer.${byDomain.value ? 'sharedAdd' : 'sharedWith'}`, {
        names: pushLabels.servers(shown.value.others.map((a) => a.server)),
      }),
)
const showOthers = ref(false)
/** An address to look at is never hidden; once corrected, it stays in view. */
const othersWarn = computed(() => shown.value.others.some((a) => addressWarning(a) !== null))
watch(mainServer, () => {
  showOthers.value = false
})
/** The bound place in the last read, for the steps shown when editing. */
const boundPlace = computed(() =>
  props.binding?.service === BY_VIRTUAL_SERVER && place.value && place.value.used_by.length > 0
    ? place.value
    : null,
)
const boundPresent = computed(() =>
  boundPlace.value && isAdded(boundPlace.value)
    ? groupMembers(options.value, boundPlace.value.scope)
    : [],
)
/** Likewise the bound real server SSL profile (M5 WP-4n). */
const boundProfile = computed(() =>
  props.binding?.service === SERVER_SSL ? place.value : null,
)
/** Where a binding that is not of a virtual server is; '' when there is nothing to tell. */
const boundScope = computed(() => (props.binding ? pushLabels.placeText(props.binding) : ''))

// --- reading the device (by the button, or by itself: M5 WP-4f) --------------------------------

async function readNow(): Promise<void> {
  if (await readDevice(props.target.id)) emit('read')
}
// At once: the virtual server picker drops what the new list does not have.
watch(
  inventory,
  (found) => {
    if (found === null) return
    if (!placeIsGone(options.value, picked.value, byServer.value ? server.value : null)) return
    gone.value = true
    following = true
    void nextTick(() => {
      following = false
    })
    if (byServer.value) return
    picked.value = null
    // Fields still as the pick filled them in go with it; changed ones are the person's own.
    if (JSON.stringify(scopeValues.value) === pickedFields) {
      scopeValues.value = initialValues(scopeFields.value)
    }
  },
  { flush: 'sync' },
)

/** Set once the last read is there: how old it is decides whether to read the device. */
const loaded = ref(false)
let opening = 0
let readByItself = false
async function loadLast(): Promise<void> {
  loaded.value = false
  readByItself = false
  const mine = ++opening
  if (props.kind?.inventory !== true) return
  await loadInventory(props.target.id)
  if (mine === opening) loaded.value = true
}
watch([loaded, offersInventory], () => {
  if (!show.value || !loaded.value || !offersInventory.value || readByItself) return
  if (!props.target.credential_set || !readIsStale(inventory.value?.read_at)) return
  readByItself = true
  void readNow()
})

const confirmHint = computed(() => {
  if (ownAddress.value !== null) {
    return t('bindings.confirmHintManagement', { address: ownAddress.value })
  }
  // M5 WP-3 (W3-d): where the service listens, when that is not the management address.
  const where = `bindings.confirmHintService.${service.value ?? ''}`
  return service.value !== null && te(where)
    ? `${t('bindings.confirmHintOther')} ${t(where)}`
    : t('bindings.confirmHintOther')
})
const confirmPlaceholder = computed(() => ownAddress.value ?? t('bindings.confirmPlaceholder'))

const certificateOptions = computed(() => {
  const listed = certificates.value
    .filter((c) => c.site_ids.length === 0 || c.site_ids.includes(props.target.site_id))
    .map((c) => ({ label: c.name, value: c.id }))
  // One the form selects by itself may be beyond the page of certificates loaded here.
  const own = existing.value ?? inUse.value
  return own === null || loadingCerts.value || listed.some((c) => c.value === own.certificate_id)
    ? listed
    : [{ label: own.certificate_name, value: own.certificate_id }, ...listed]
})

async function loadCertificates(): Promise<void> {
  loadingCerts.value = true
  try {
    const page = await certificatesApi.list(
      { tenant_id: props.target.tenant_id },
      'name',
      CERT_LIMIT,
      0,
    )
    certificates.value = page.items
  } catch (e) {
    error.value = describe(e)
  } finally {
    loadingCerts.value = false
  }
}

watch(show, (open) => {
  if (!open) return
  error.value = null
  tried.value = false
  serverFields.value = []
  service.value =
    props.binding?.service ??
    serviceOptions.value.find((o) => !o.disabled)?.value ??
    null
  certificateId.value = props.binding?.certificate_id ?? null
  filledCertificate = null
  picked.value = null
  adds.value = false
  create.value = false
  sharedStore.value = false
  server.value = null
  manual.value = false
  gone.value = false
  showOthers.value = false
  filled.value = suggested.value
  confirmAddress.value = props.binding?.confirm ?? suggested.value ?? ''
  fillAddresses([])
  void loadCertificates()
  void loadLast()
})

const ready = computed(
  () => service.value !== null && certificateId.value !== null && !blocked.value,
)

async function save(): Promise<void> {
  if (service.value === null || certificateId.value === null || blocked.value) return
  tried.value = true
  serverFields.value = []
  if (directMissing.value) return
  if (props.binding === null && Object.keys(scopeProblems.value).length > 0) return
  saving.value = true
  error.value = null
  const current = existing.value
  const confirms = serverConfirms(addresses.value)
  const unchanged = current !== null && !confirmsChanged(current, confirms)
  const checks =
    unseen.value || (confirms.length > 0 && unchanged)
      ? {}
      : confirms.length > 0
        ? { confirms }
        : { confirm: storedAddress(confirmAddress.value, ownAddress.value) }
  try {
    const saved = current
      ? await targetsApi.updateBinding(current.id, {
          ...(certificateId.value !== current.certificate_id
            ? { certificate_id: certificateId.value }
            : {}),
          ...checks,
        })
      : await targetsApi.createBinding(props.target.id, {
          service: service.value,
          ...(scopeFields.value.length > 0
            ? { scope: toBody(scopeFields.value, scopeValues.value) }
            : {}),
          ...(adds.value ? { adds_entry: true } : {}),
          ...(home.value && !homeFixed.value && sharedStore.value ? { shared_store: true } : {}),
          certificate_id: certificateId.value,
          ...checks,
        })
    show.value = false
    emit('saved', saved)
  } catch (e) {
    if (e instanceof ApiError && e.code === 'binding_scope_invalid') {
      serverFields.value = [...e.items]
      // The refused fields are named on the form.
      manual.value = true
      error.value = t('errors.binding_scope_invalid')
    } else {
      error.value = describe(e)
    }
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    :title="binding ? t('bindings.edit') : t('bindings.create')"
    class="form-modal"
  >
    <n-form @submit.prevent="save">
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ error }}
      </n-alert>
      <n-alert
        v-if="offersInventory && readError"
        type="warning"
        :show-icon="false"
        class="gap"
      >
        {{ readError }}
      </n-alert>
      <n-alert
        v-if="offersInventory && gone"
        type="warning"
        :show-icon="false"
        class="gap"
      >
        {{ t('bindings.inventory.gone') }}
      </n-alert>
      <n-form-item
        :label="t('bindings.service')"
        required
      >
        <n-select
          v-model:value="service"
          :options="serviceOptions"
          :disabled="binding !== null"
        />
      </n-form-item>
      <n-form-item
        v-if="binding && binding.service === BY_VIRTUAL_SERVER"
        :label="t('bindings.virtualServer.server')"
        :feedback="boundPlace
          ? t('bindings.virtualServer.placeHint', { read: readText })
          : t('bindings.scopeHint')"
      >
        {{ mainServer === null
          ? pushLabels.place(binding)
          : pushLabels.server(mainServer, binding.scope) }}
      </n-form-item>
      <n-form-item
        v-else-if="boundScope"
        :label="t('bindings.scope')"
        :feedback="t('bindings.scopeHint')"
      >
        {{ boundScope }}
      </n-form-item>
      <device-place
        v-if="boundProfile"
        :server="null"
        :option="boundProfile"
        :certificates="inventory?.certificates ?? []"
      />
      <device-place
        v-if="boundPlace && mainServer !== null"
        :server="mainServer"
        :option="boundPlace"
        :certificates="inventory?.certificates ?? []"
        :present="boundPresent"
      />
      <template v-if="picksPlace">
        <direct-place-picker
          v-if="direct && !manual && service !== null"
          :key="service"
          v-model="picked"
          :service="service"
          :options="options"
          :certificates="inventory?.certificates ?? []"
          :read="inventory?.inventory != null"
          :read-text="readText"
          :reading="reading"
          :truncated="inventory?.inventory?.truncated === true"
          :missing="tried && directMissing"
          @read="readNow"
        />
        <virtual-server-picker
          v-else-if="!manual"
          v-model="picked"
          v-model:server="server"
          v-model:adds="adds"
          v-model:create="create"
          :to-add="toAdd"
          :options="options"
          :certificates="inventory?.certificates ?? []"
          :read="inventory?.inventory != null"
          :read-text="readText"
          :reading="reading"
          :missing="Object.keys(scopeProblems).length > 0"
          @read="readNow"
        />
        <n-alert
          v-if="boundText"
          type="info"
          :show-icon="false"
          class="gap"
        >
          {{ boundText }}
        </n-alert>
        <switch-field
          v-model:value="manual"
          :label="t(`bindings.${direct ? 'direct' : 'virtualServer'}.manual`)"
          :hint="t(`bindings.${direct ? 'direct' : 'virtualServer'}.manualHint`)"
        />
      </template>
      <n-form-item
        v-else-if="offersInventory"
        :label="t('bindings.inventory.pick')"
        :feedback="pickFeedback"
      >
        <div class="pick-row">
          <n-select
            v-model:value="picked"
            :options="pickOptions"
            :placeholder="t('bindings.inventory.pickPlaceholder')"
            filterable
            clearable
            class="pick-select"
          />
          <action-button
            :loading="reading"
            @click="readNow"
          >
            {{ t('bindings.inventory.read') }}
          </action-button>
        </div>
      </n-form-item>
      <n-alert
        v-if="offersInventory && unusedWarning"
        type="warning"
        :show-icon="false"
        class="gap"
      >
        {{ unusedWarning }}
      </n-alert>
      <device-form-fields
        v-if="!binding && scopeFields.length > 0 && (!picksPlace || manual)"
        v-model="scopeValues"
        :fields="scopeFields"
        :problems="scopeProblems"
        :server-fields="serverFields"
      />
      <n-form-item
        :label="t('bindings.certificate')"
        required
        :feedback="existing ? t('bindings.certificateChangeHint') : t('bindings.certificateHint')"
      >
        <n-select
          v-model:value="certificateId"
          :options="certificateOptions"
          :loading="loadingCerts"
          filterable
        />
      </n-form-item>
      <n-alert
        v-for="problem in certProblems"
        :key="problem"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ t(`bindings.direct.${problem}`) }}
      </n-alert>
      <n-alert
        v-for="note in notes"
        :key="note"
        type="warning"
        :show-icon="false"
        class="gap"
      >
        {{ t(`bindings.direct.${note}`) }}
      </n-alert>
      <n-alert
        v-if="unseen"
        type="info"
        :show-icon="false"
        class="gap"
      >
        {{ t('bindings.direct.unseen') }}
      </n-alert>
      <n-form-item
        v-if="home"
        :label="t('bindings.home.label')"
        :feedback="homeHint"
      >
        <n-select
          v-model:value="homeValue"
          :options="homeOptions"
          :disabled="homeFixed"
        />
      </n-form-item>
      <n-alert
        v-if="leftOut"
        type="info"
        :show-icon="false"
        class="gap"
      >
        {{ t('bindings.confirmBefore', { address: leftOut }) }}
      </n-alert>
      <n-form-item
        v-if="addresses.length > 0"
        :label="t('bindings.confirm')"
        :feedback="t('bindings.confirmServersHint')"
      >
        <div class="servers">
          <div
            v-for="address in shown.own"
            :key="address.server"
            class="server"
          >
            <span v-if="shown.own.length > 1">{{ serverText(address.server) }}</span>
            <n-input
              v-model:value="address.text"
              :maxlength="300"
              :placeholder="t('bindings.checkAddressNotSet')"
              :input-props="{ spellcheck: false, 'aria-label': serverText(address.server) }"
            />
            <n-text
              v-if="addressWarning(address)"
              type="warning"
            >
              {{ addressWarning(address) }}
            </n-text>
          </div>
        </div>
      </n-form-item>
      <n-form-item
        v-else-if="asksAddress"
        :label="t('bindings.confirm')"
        :feedback="confirmHint"
      >
        <n-input
          v-model:value="confirmAddress"
          :maxlength="300"
          :placeholder="confirmPlaceholder"
          :input-props="{ spellcheck: false }"
        />
      </n-form-item>
      <n-alert
        v-if="othersText"
        type="warning"
        :show-icon="false"
        class="gap"
      >
        <div class="others">
          <span>{{ othersText }}</span>
          <div
            v-if="showOthers || othersWarn"
            class="servers"
          >
            <div
              v-for="address in shown.others"
              :key="address.server"
              class="server"
            >
              <span>{{ t('bindings.virtualServer.otherAddress', { server: serverText(address.server) }) }}</span>
              <n-input
                v-model:value="address.text"
                :maxlength="300"
                :placeholder="t('bindings.checkAddressNotSet')"
                :input-props="{ spellcheck: false, 'aria-label': serverText(address.server) }"
                @update:value="showOthers = true"
              />
              <n-text
                v-if="addressWarning(address)"
                type="warning"
              >
                {{ addressWarning(address) }}
              </n-text>
            </div>
          </div>
          <div v-if="!othersWarn">
            <action-button @click="showOthers = !showOthers">
              {{ t(`bindings.virtualServer.${showOthers ? 'hideOthers' : 'showOthers'}`) }}
            </action-button>
          </div>
        </div>
      </n-alert>
      <n-space justify="end">
        <action-button @click="show = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="saving"
          :disabled="!ready"
        >
          {{ existing ? t('common.save') : t('common.create') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
.gap {
  margin-bottom: var(--space-3);
}

.pick-row {
  display: flex;
  gap: var(--space-2);
  width: 100%;
}

.pick-select {
  flex: 1;
  min-width: 0;
}

.others {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
}

.servers {
  display: flex;
  flex-direction: column;
  gap: var(--space-3);
  width: 100%;
}

.server {
  display: flex;
  flex-direction: column;
  gap: var(--space-1);
}
</style>

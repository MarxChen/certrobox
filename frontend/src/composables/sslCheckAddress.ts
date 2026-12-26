import type { ScopeOption } from '@/api/targets'

/**
 * The SSL Check address against the addresses a device reports for a binding's place (M5
 * WP-4e; FortiADC's virtual servers). Helps the person while typing only: the agent compares
 * again before every push, with the device's settings of that moment.
 */

/** The addresses the read list holds for one place (`details.addresses`): one entry per name in
 * `used_by`, in its order, `<ip>:<ports>`; empty when that server's could not be read. */
function segments(option: ScopeOption | null | undefined): string[] {
  const text = option?.details.addresses
  return text ? text.split(';') : []
}

/** The mark after the last entry when the list did not fit. */
const CUT = '...'

/** One spelling per address; null when it is not an IP. */
function canonicalIp(text: string): string | null {
  const bare = text.trim().replace(/^\[(.*)\]$/, '$1')
  const v4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(bare)
  if (!v4 && !bare.includes(':')) return null
  try {
    return new URL(`http://${v4 ? bare : `[${bare}]`}/`).hostname
  } catch {
    return null
  }
}

function split(segment: string): { ip: string; ports: string } {
  const at = segment.lastIndexOf(':')
  return { ip: segment.slice(0, at), ports: segment.slice(at + 1) }
}

/** What to fill in for the picked virtual server: its address with its first port, or null. */
export function serverAddress(
  option: ScopeOption | null | undefined,
  server: string | null,
): string | null {
  const index = server === null ? -1 : (option?.used_by.indexOf(server) ?? -1)
  const segment = index < 0 ? undefined : segments(option)[index]
  if (!segment || segment === CUT) return null
  const { ip, ports } = split(segment)
  return `${ip}:${ports.split(/[ -]/)[0]}`
}

/** The same for the server alone: it listens there whichever certificate is picked, or when none
 * of its group can be replaced (M5 WP-4i). */
export function addressOfServer(
  options: readonly ScopeOption[],
  server: string | null,
): string | null {
  for (const option of options) {
    const address = serverAddress(option, server)
    if (address !== null) return address
  }
  return null
}

/** The IP and port of an SSL Check address (`host@ip:port`, `ip:port`, ...; port 443 when left
 * out), or null when it names no IP: only the agent can resolve a name. */
function typedAddress(text: string): { ip: string; port: number } | null {
  const raw = (text.trim().replace(/^https:\/\//i, '').split('/')[0] ?? '').split('@').pop() ?? ''
  const match = /^(\[[^\]]+\]|[^:]+)(?::(\d{1,5}))?$/.exec(raw)
  const ip = canonicalIp(match?.[1] ?? raw)
  return ip === null ? null : { ip, port: Number(match?.[2] ?? 443) }
}

function includes(segment: string, ip: string, port: number): boolean {
  const entry = split(segment)
  return (
    canonicalIp(entry.ip) === ip &&
    entry.ports.split(' ').some((part) => {
      const [first, last] = part.split('-').map(Number)
      return first !== undefined && first <= port && port <= (last ?? first)
    })
  )
}

/** The place's addresses when the typed one is none of them; null when it is, or when that
 * cannot be told (no IP typed, or not every address is known). */
export function otherAddress(
  option: ScopeOption | null | undefined,
  text: string,
): string[] | null {
  const typed = typedAddress(text)
  const known = segments(option)
  if (typed === null || known.length === 0) return null
  if (known.some((s) => s !== '' && s !== CUT && includes(s, typed.ip, typed.port))) return null
  return known.includes('') || known.includes(CUT) ? null : known
}

/** The address field after another virtual server was picked: what the person typed stays, and
 * what was filled in for the server before is replaced (K-8). */
export function refilled(current: string, filledBefore: string | null, next: string | null): string {
  const untouched = current.trim() === '' || current === filledBefore
  return untouched ? (next ?? '') : current
}

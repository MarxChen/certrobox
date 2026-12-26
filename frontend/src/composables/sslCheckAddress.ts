/**
 * An SSL Check address against where the device says a server listens (M5 WP-4e; FortiADC's
 * virtual servers): `<ip>:<ports>`, with several ports and ranges as the device writes them.
 * Helps the person while typing only: the agent compares again before every push, with the
 * device's settings of that moment.
 */

/** The mark after the last entry of a list in the read that did not fit. */
const CUT = '...'

/** The addresses the read lists for one place (`details.addresses`): one per name in `used_by`,
 * in its order, null where the read does not tell. */
export function segmentsOf(addresses: string | undefined): (string | null)[] {
  return addresses ? addresses.split(';').map((s) => (s === '' || s === CUT ? null : s)) : []
}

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

/** What to fill in for a server: its address with its first port. */
export function firstAddress(segment: string | null): string | null {
  if (segment === null) return null
  const { ip, ports } = split(segment)
  return `${ip}:${ports.split(/[ -]/)[0]}`
}

/** The IP and port of an SSL Check address (`host@ip:port`, `ip:port`, ...; port 443 when left
 * out), or null when it names no IP: only the agent can resolve a name. */
function typedAddress(text: string): { ip: string; port: number } | null {
  const raw = (text.trim().replace(/^https:\/\//i, '').split('/')[0] ?? '').split('@').pop() ?? ''
  const match = /^(\[[^\]]+\]|[^:]+)(?::(\d{1,5}))?$/.exec(raw)
  const ip = canonicalIp(match?.[1] ?? raw)
  return ip === null ? null : { ip, port: Number(match?.[2] ?? 443) }
}

/** Whether the server at `segment` listens on the typed address; null when it names no IP. */
export function listensOn(segment: string, text: string): boolean | null {
  const typed = typedAddress(text)
  if (typed === null) return null
  const { ip, ports } = split(segment)
  return (
    canonicalIp(ip) === typed.ip &&
    ports.split(' ').some((part) => {
      const [first, last] = part.split('-').map(Number)
      return first !== undefined && first <= typed.port && typed.port <= (last ?? first)
    })
  )
}

/** The address field after another place was picked or read: what the person typed stays, and
 * what was filled in before is replaced (K-8). */
export function refilled(current: string, filledBefore: string | null, next: string | null): string {
  const untouched = current.trim() === '' || current === filledBefore
  return untouched ? (next ?? '') : current
}

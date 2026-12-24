import { isIP } from 'node:net'

const CACHE_TTL_MS = 15 * 60 * 1000
const MAX_CACHE_ENTRIES = 500
const IPV4_PRIVATE_OR_RESERVED = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
]

function errorWithStatus(status, message) {
  return Object.assign(new Error(message), { status })
}

function ipv4ToBigInt(address) {
  return address.split('.').reduce((value, octet) => (value << 8n) | BigInt(octet), 0n)
}

function isPublicIpv4(address) {
  const value = ipv4ToBigInt(address)
  return !IPV4_PRIVATE_OR_RESERVED.some(([network, prefix]) => {
    const shift = BigInt(32 - prefix)
    return (value >> shift) === (ipv4ToBigInt(network) >> shift)
  })
}

function ipv6ToBigInt(address) {
  let value = address.toLowerCase()
  if (value.includes('%')) return null

  if (value.includes('.')) {
    const separator = value.lastIndexOf(':')
    const octets = value.slice(separator + 1).split('.').map(Number)
    const high = ((octets[0] << 8) | octets[1]).toString(16)
    const low = ((octets[2] << 8) | octets[3]).toString(16)
    value = `${value.slice(0, separator + 1)}${high}:${low}`
  }

  const halves = value.split('::')
  if (halves.length > 2) return null
  const left = halves[0] ? halves[0].split(':') : []
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const missing = 8 - left.length - right.length
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) return null
  const groups = [...left, ...Array(missing).fill('0'), ...right]
  if (groups.length !== 8) return null
  return groups.reduce((result, group) => (result << 16n) | BigInt(`0x${group || '0'}`), 0n)
}

export function normalizePublicIp(address) {
  if (typeof address !== 'string') return null
  const version = isIP(address)
  if (version === 4) return isPublicIpv4(address) ? address : null
  if (version !== 6) return null

  const value = ipv6ToBigInt(address)
  if (value === null) return null

  if ((value >> 32n) === 0xffffn) {
    const mappedIpv4 = Number(value & 0xffffffffn)
    const ipv4 = [24n, 16n, 8n, 0n].map((shift) => Number((BigInt(mappedIpv4) >> shift) & 255n)).join('.')
    return isPublicIpv4(ipv4) ? ipv4 : null
  }

  const globalUnicast = (value >> 125n) === 1n
  const documentationRange = (value >> 96n) === 0x20010db8n
  return globalUnicast && !documentationRange ? address.toLowerCase() : null
}

function createRequestError(status, provider) {
  if (status === 401 || status === 403) {
    return errorWithStatus(502, `A chave ou a permissão da API ${provider} é inválida`)
  }
  if (status === 429) return errorWithStatus(429, `Limite de consultas da API ${provider} atingido`)
  return errorWithStatus(502, `A API ${provider} respondeu HTTP ${status}`)
}

function createIpIntelligence({
  ip2LocationApiKey = process.env.IP2LOCATION_API_KEY,
  fetchImpl = fetch,
} = {}) {
  const cache = new Map()

  async function getJson(url, options, provider) {
    let response
    try {
      response = await fetchImpl(url, {
        ...options,
        signal: AbortSignal.timeout(10_000),
      })
    } catch {
      throw errorWithStatus(502, `Não foi possível conectar à API ${provider}`)
    }

    let body
    try {
      body = await response.json()
    } catch {
      throw errorWithStatus(502, `A API ${provider} retornou uma resposta inválida`)
    }
    if (!response.ok) throw createRequestError(response.status, provider)
    if (body?.error) {
      const message = typeof body.error === 'string' ? body.error : body.error.error_message
      throw errorWithStatus(502, message || `A API ${provider} não concluiu a consulta`)
    }
    return body
  }

  function fromCache(provider, ip) {
    const cached = cache.get(`${provider}:${ip}`)
    if (!cached) return null
    if (cached.expiresAt <= Date.now()) {
      cache.delete(`${provider}:${ip}`)
      return null
    }
    return cached.data
  }

  function saveCache(provider, ip, data) {
    const now = Date.now()
    for (const [key, entry] of cache) {
      if (entry.expiresAt <= now) cache.delete(key)
    }
    const cacheKey = `${provider}:${ip}`
    if (!cache.has(cacheKey) && cache.size >= MAX_CACHE_ENTRIES) {
      cache.delete(cache.keys().next().value)
    }
    cache.set(cacheKey, { data, expiresAt: now + CACHE_TTL_MS })
    return data
  }

  async function getIpLocation(address) {
    const ip = normalizePublicIp(address)
    if (!ip) throw errorWithStatus(400, 'A consulta externa aceita apenas IPs públicos válidos')

    const cached = fromCache('ip2location', ip)
    if (cached) return cached

    const url = new URL('https://api.ip2location.io/')
    url.searchParams.set('ip', ip)
    url.searchParams.set('format', 'json')
    const headers = ip2LocationApiKey ? { authorization: `Bearer ${ip2LocationApiKey}` } : {}
    const body = await getJson(url, { headers }, 'IP2Location')

    return saveCache('ip2location', ip, {
      ip: body.ip ?? ip,
      countryCode: body.country_code ?? null,
      countryName: body.country_name ?? null,
      region: body.region_name ?? null,
      city: body.city_name ?? null,
      latitude: body.latitude ?? null,
      longitude: body.longitude ?? null,
      timeZone: body.time_zone ?? null,
      asn: body.asn ?? null,
      networkName: body.as ?? null,
      isp: body.isp ?? null,
      isProxy: body.is_proxy ?? null,
      proxyType: body.proxy_type ?? null,
      threatLevel: body.threat_level ?? null,
      fraudScore: body.fraud_score ?? null,
    })
  }

  return { getIpLocation }
}

export { createIpIntelligence }

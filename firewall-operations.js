import { isIP } from 'node:net'

const DIRECTIONS = {
  incoming: { chain: 'input', selector: 'saddr' },
  outgoing: { chain: 'output', selector: 'daddr' },
}

function operationError(status, message) {
  return Object.assign(new Error(message), { status })
}

function validateAddress(address) {
  if (typeof address !== 'string') {
    throw operationError(400, 'Informe um endereço IPv4 ou IPv6 válido')
  }
  const family = isIP(address)
  if (!family) throw operationError(400, 'Informe um endereço IPv4 ou IPv6 válido')

  const normalizedAddress = address.toLowerCase()
  if ((family === 4 && normalizedAddress.startsWith('127.'))
    || (family === 6 && ['::1', '0:0:0:0:0:0:0:1', '::ffff:127.0.0.1'].includes(normalizedAddress))) {
    throw operationError(400, 'O endereço de loopback não pode ser bloqueado')
  }
  return { address: normalizedAddress, family }
}

function validateDirection(direction, allowBoth = false) {
  if (direction === 'incoming' || direction === 'outgoing' || (allowBoth && direction === 'both')) {
    return direction
  }
  throw operationError(400, 'A direção deve ser incoming, outgoing ou both')
}

function validateProtocol(protocol) {
  if (typeof protocol !== 'string' || !['tcp', 'udp'].includes(protocol.toLowerCase())) {
    throw operationError(400, 'O protocolo deve ser TCP ou UDP')
  }
  return protocol.toLowerCase()
}

function validatePort(rawPort) {
  if (!(typeof rawPort === 'number' && Number.isInteger(rawPort))
    && !(typeof rawPort === 'string' && /^\d+$/.test(rawPort))) {
    throw operationError(400, 'Informe uma porta entre 1 e 65535')
  }
  const port = Number(rawPort)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw operationError(400, 'Informe uma porta entre 1 e 65535')
  }
  return port
}

function parseManagedRules(output, direction) {
  const selector = DIRECTIONS[direction].selector
  return output.split(/\r?\n/).flatMap((line) => {
    const match = line.match(/^\s*ip(6)? (saddr|daddr) ([^\s]+) drop # handle (\d+)/)
    if (match && match[2] === selector) {
      return [{
        type: 'address',
        address: match[3],
        family: match[1] ? 'IPv6' : 'IPv4',
        direction,
        handle: Number(match[4]),
      }]
    }

    if (direction === 'outgoing') {
      const portMatch = line.match(/^\s*(tcp|udp) dport (\d+) drop # handle (\d+)/)
      if (portMatch) {
        return [{
          type: 'port',
          protocol: portMatch[1],
          port: Number(portMatch[2]),
          direction,
          handle: Number(portMatch[3]),
        }]
      }
    }
    return []
  })
}

export function createFirewallOperations(runNft) {
  async function listManagedRules() {
    const rulesByDirection = await Promise.all(Object.keys(DIRECTIONS).map(async (direction) => {
      const { chain } = DIRECTIONS[direction]
      const result = await runNft(['-a', 'list', 'chain', 'inet', 'sentinela_ai', chain])
      if (result.exitCode !== 0) {
        if (/no such file|not found/i.test(result.stderr)) return []
        throw operationError(403, result.stderr.trim() || 'Não foi possível consultar as regras Sentinela')
      }
      return parseManagedRules(result.stdout, direction)
    }))
    return rulesByDirection.flat()
  }

  async function ensureSentinelaChain(direction) {
    const { chain } = DIRECTIONS[direction]
    const table = await runNft(['list', 'table', 'inet', 'sentinela_ai'])
    if (table.exitCode !== 0) {
      const created = await runNft(['add', 'table', 'inet', 'sentinela_ai'])
      if (created.exitCode !== 0) {
        throw operationError(403, created.stderr.trim() || 'Não foi possível criar a tabela nftables')
      }
    }

    const existingChain = await runNft(['list', 'chain', 'inet', 'sentinela_ai', chain])
    if (existingChain.exitCode !== 0) {
      const created = await runNft([
        'add', 'chain', 'inet', 'sentinela_ai', chain, '{',
        'type', 'filter', 'hook', chain, 'priority', '-50', ';',
        'policy', 'accept', ';', '}',
      ])
      if (created.exitCode !== 0) {
        throw operationError(403, created.stderr.trim() || 'Não foi possível criar a cadeia nftables')
      }
    }
  }

  async function blockAddress(rawAddress, rawDirection = 'outgoing') {
    const { address, family } = validateAddress(rawAddress)
    const direction = validateDirection(rawDirection)
    const { chain, selector } = DIRECTIONS[direction]
    const currentRules = await listManagedRules()
    if (currentRules.some((rule) => rule.type === 'address'
      && rule.address.toLowerCase() === address
      && rule.direction === direction)) {
      return { address, direction, alreadyBlocked: true, rules: currentRules }
    }
    if (currentRules.length >= 100) {
      throw operationError(409, 'O limite de 100 regras Sentinela foi atingido')
    }

    await ensureSentinelaChain(direction)
    const result = await runNft([
      'add', 'rule', 'inet', 'sentinela_ai', chain,
      family === 4 ? 'ip' : 'ip6', selector, address, 'drop',
    ])
    if (result.exitCode !== 0) {
      throw operationError(403, result.stderr.trim() || 'Não foi possível adicionar a regra nftables')
    }
    return { address, direction, alreadyBlocked: false, rules: await listManagedRules() }
  }

  async function unblockAddress(rawAddress, rawDirection = 'outgoing') {
    const { address } = validateAddress(rawAddress)
    const direction = validateDirection(rawDirection, true)
    const currentRules = await listManagedRules()
    const matchingRules = currentRules.filter((rule) => (
      rule.type === 'address'
      &&
      rule.address.toLowerCase() === address
      && (direction === 'both' || rule.direction === direction)
    ))
    if (!matchingRules.length) throw operationError(404, 'Não existe regra Sentinela para esse endereço')

    for (const rule of matchingRules) {
      const { chain } = DIRECTIONS[rule.direction]
      const result = await runNft([
        'delete', 'rule', 'inet', 'sentinela_ai', chain, 'handle', String(rule.handle),
      ])
      if (result.exitCode !== 0) {
        throw operationError(403, result.stderr.trim() || 'Não foi possível remover a regra nftables')
      }
    }
    return {
      address,
      direction,
      removed: true,
      rules: await listManagedRules(),
    }
  }

  async function blockPort(rawProtocol, rawPort) {
    const protocol = validateProtocol(rawProtocol)
    const port = validatePort(rawPort)
    const currentRules = await listManagedRules()
    if (currentRules.some((rule) => rule.type === 'port'
      && rule.protocol === protocol
      && rule.port === port)) {
      return { protocol, port, alreadyBlocked: true, rules: currentRules }
    }
    if (currentRules.length >= 100) {
      throw operationError(409, 'O limite de 100 regras Sentinela foi atingido')
    }

    await ensureSentinelaChain('outgoing')
    const result = await runNft([
      'add', 'rule', 'inet', 'sentinela_ai', 'output', protocol, 'dport', String(port), 'drop',
    ])
    if (result.exitCode !== 0) {
      throw operationError(403, result.stderr.trim() || 'Não foi possível bloquear a porta nftables')
    }
    return { protocol, port, alreadyBlocked: false, rules: await listManagedRules() }
  }

  async function unblockPort(rawProtocol, rawPort) {
    const protocol = validateProtocol(rawProtocol)
    const port = validatePort(rawPort)
    const rule = (await listManagedRules()).find((item) => (
      item.type === 'port' && item.protocol === protocol && item.port === port
    ))
    if (!rule) throw operationError(404, 'Não existe regra Sentinela para essa porta')

    const result = await runNft([
      'delete', 'rule', 'inet', 'sentinela_ai', 'output', 'handle', String(rule.handle),
    ])
    if (result.exitCode !== 0) {
      throw operationError(403, result.stderr.trim() || 'Não foi possível liberar a porta nftables')
    }
    return { protocol, port, removed: true, rules: await listManagedRules() }
  }

  return { listManagedRules, blockAddress, unblockAddress, blockPort, unblockPort }
}

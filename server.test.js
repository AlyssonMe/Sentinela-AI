import test from 'node:test'
import assert from 'node:assert/strict'
import { createApiServer, getConnectionRisk } from './server.js'
import { createFirewallOperations } from './firewall-operations.js'
import { normalizePublicIp } from './ip-intelligence.js'

async function withServer(options, run) {
  const server = createApiServer(options)
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const address = server.address()
  try {
    await run(`http://127.0.0.1:${address.port}`)
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()))
  }
}

function firewallCommandStub() {
  let tableExists = false
  const chains = new Set()
  let nextHandle = 1
  const rules = new Map()

  return async (command, args) => {
    if (command === 'clamscan') {
      if (args[0] === '--version') return { exitCode: 0, stdout: 'ClamAV 1.5.5/28216/today\n', stderr: '' }
      const filePath = args.at(-1)
      return { exitCode: 0, stdout: '', stderr: `${filePath}: No such file\n` }
    }

    if (command === 'iptables') return { exitCode: 0, stdout: '', stderr: '' }
    if (command !== 'nft') throw new Error(`Unexpected command: ${command}`)

    if (args[0] === 'list' && args[1] === 'ruleset') {
      return { exitCode: 0, stdout: 'table inet filter { chain output { type filter hook output priority filter; policy accept; } }\n', stderr: '' }
    }
    if (args[0] === '-a' && args[1] === 'list' && args[2] === 'chain') {
      const chain = args[5]
      if (!chains.has(chain)) return { exitCode: 1, stdout: '', stderr: 'No such file or directory' }
      const selector = chain === 'input' ? 'saddr' : 'daddr'
      const output = [...rules.values()].filter((rule) => rule.chain === chain).map((rule) => (
        rule.type === 'port'
          ? ` ${rule.protocol} dport ${rule.port} drop # handle ${rule.handle}`
          : ` ${rule.address.includes(':') ? 'ip6' : 'ip'} ${selector} ${rule.address} drop # handle ${rule.handle}`
      )).join('\n')
      return { exitCode: 0, stdout: output, stderr: '' }
    }
    if (args[0] === 'list' && args[1] === 'table') {
      return { exitCode: tableExists ? 0 : 1, stdout: '', stderr: tableExists ? '' : 'No such file' }
    }
    if (args[0] === 'list' && args[1] === 'chain') {
      const exists = chains.has(args[4])
      return { exitCode: exists ? 0 : 1, stdout: '', stderr: exists ? '' : 'No such file' }
    }
    if (args[0] === 'add' && args[1] === 'table') {
      tableExists = true
      return { exitCode: 0, stdout: '', stderr: '' }
    }
    if (args[0] === 'add' && args[1] === 'chain') {
      chains.add(args[4])
      return { exitCode: 0, stdout: '', stderr: '' }
    }
    if (args[0] === 'add' && args[1] === 'rule') {
      const portIndex = args.indexOf('dport')
      const selectorIndex = args.indexOf('saddr') >= 0 ? args.indexOf('saddr') : args.indexOf('daddr')
      const handle = nextHandle++
      const rule = portIndex >= 0
        ? { chain: args[4], type: 'port', protocol: args[5], port: Number(args[portIndex + 1]), handle }
        : { chain: args[4], type: 'address', address: args[selectorIndex + 1], handle }
      rules.set(handle, rule)
      return { exitCode: 0, stdout: '', stderr: '' }
    }
    if (args[0] === 'delete' && args[1] === 'rule') {
      const handle = Number(args.at(-1))
      const rule = rules.get(handle)
      if (rule?.chain === args[4]) rules.delete(handle)
      return { exitCode: 0, stdout: '', stderr: '' }
    }
    throw new Error(`Unexpected nft arguments: ${args.join(' ')}`)
  }
}

test('public-IP validation rejects private, reserved, and local IPv6 addresses', () => {
  assert.equal(normalizePublicIp('8.8.8.8'), '8.8.8.8')
  assert.equal(normalizePublicIp('2001:4860:4860::8888'), '2001:4860:4860::8888')
  assert.equal(normalizePublicIp('::ffff:8.8.8.8'), '8.8.8.8')
  for (const address of [
    '127.0.0.1',
    '10.0.0.4',
    '100.64.0.2',
    '192.0.2.1',
    '203.0.113.8',
    '::1',
    'fe80::1',
    '2001:db8::1',
    '::ffff:10.0.0.4',
  ]) {
    assert.equal(normalizePublicIp(address), null, `${address} must not be sent to a provider`)
  }
})

test('firewall operations validate addresses and only remove managed rules', async () => {
  const runCommand = firewallCommandStub()
  const firewall = createFirewallOperations((args) => runCommand('nft', args))

  const blocked = await firewall.blockAddress('198.51.100.7')
  assert.equal(blocked.alreadyBlocked, false)
  assert.deepEqual(blocked.rules.map((rule) => rule.address), ['198.51.100.7'])

  const duplicate = await firewall.blockAddress('198.51.100.7')
  assert.equal(duplicate.alreadyBlocked, true)

  const incoming = await firewall.blockAddress('198.51.100.7', 'incoming')
  assert.equal(incoming.alreadyBlocked, false)
  assert.deepEqual(incoming.rules.map((rule) => rule.direction), ['incoming', 'outgoing'])

  const portBlocked = await firewall.blockPort('TCP', 443)
  assert.equal(portBlocked.alreadyBlocked, false)
  assert.deepEqual(portBlocked.rules.find((rule) => rule.type === 'port'), {
    type: 'port',
    protocol: 'tcp',
    port: 443,
    direction: 'outgoing',
    handle: 3,
  })
  assert.equal((await firewall.blockPort('tcp', 443)).alreadyBlocked, true)
  const portUnblocked = await firewall.unblockPort('tcp', 443)
  assert.equal(portUnblocked.removed, true)

  const removed = await firewall.unblockAddress('198.51.100.7', 'both')
  assert.equal(removed.removed, true)
  assert.deepEqual(removed.rules, [])

  await assert.rejects(firewall.blockAddress('127.0.0.1'), /loopback/)
  await assert.rejects(firewall.blockAddress('198.51.100.7', 'sideways'), /direção/)
  await assert.rejects(firewall.blockPort('icmp', 443), /TCP ou UDP/)
  await assert.rejects(firewall.blockPort('tcp', 65536), /1 e 65535/)
})

test('standard web ports are not classified as suspicious without other indicators', () => {
  assert.equal(getConnectionRisk(443), 'Não avaliado')
  assert.equal(getConnectionRisk(80), 'Não avaliado')
  assert.equal(getConnectionRisk(8080), 'Não avaliado')
})

test('health endpoint responds without starting system tools', async () => {
  await withServer({}, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/v1/health`)
    assert.equal(response.status, 200)
    assert.equal((await response.json()).status, 'ok')
  })
})

test('connections endpoint returns the live host connection list', async () => {
  await withServer({}, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/v1/connections`)
    const payload = await response.json()

    assert.equal(response.status, 200)
    assert.ok(Array.isArray(payload.items))
    assert.equal(payload.total, payload.items.length)
    for (const connection of payload.items) {
      assert.equal(typeof connection.process, 'string')
      assert.ok(connection.pid === null || Number.isInteger(connection.pid))
      assert.ok(['local', 'external'].includes(connection.scope))
    }
  })
})

test('VirusTotal API route is no longer exposed', async () => {
  let requests = 0
  await withServer({
    fetchImpl: async () => {
      requests += 1
      throw new Error('VirusTotal must be opened in the browser, not queried by the backend')
    },
  }, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/v1/ip/8.8.8.8/virustotal`)
    assert.equal(response.status, 404)
    assert.equal(requests, 0)
  })
})

test('IP2Location endpoint supports the public no-key API and maps location fields', async () => {
  await withServer({
    ip2LocationApiKey: '',
    fetchImpl: async (url, options) => {
      const requestUrl = new URL(url)
      assert.equal(requestUrl.origin, 'https://api.ip2location.io')
      assert.equal(requestUrl.searchParams.get('ip'), '8.8.4.4')
      assert.equal(options.headers.authorization, undefined)
      return Response.json({
        ip: '8.8.4.4',
        country_code: 'US',
        country_name: 'United States',
        region_name: 'California',
        city_name: 'Mountain View',
        latitude: 37.386,
        longitude: -122.084,
        asn: '15169',
        as: 'Google LLC',
        is_proxy: false,
      })
    },
  }, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/v1/ip/8.8.4.4/location`)
    const result = await response.json()
    assert.equal(response.status, 200)
    assert.equal(result.city, 'Mountain View')
    assert.equal(result.countryCode, 'US')
    assert.equal(result.isProxy, false)
  })
})

test('IP2Location lookup rejects private addresses before contacting the provider', async () => {
  let requests = 0
  await withServer({
    fetchImpl: async () => {
      requests += 1
      throw new Error('External API should not be called')
    },
  }, async (baseUrl) => {
    const privateAddress = await fetch(`${baseUrl}/api/v1/ip/10.0.0.4/location`)
    assert.equal(privateAddress.status, 400)
    assert.match((await privateAddress.json()).error, /IPs públicos/)
    assert.equal(requests, 0)
  })
})

test('WHOIS endpoint invokes the local whois command for public IPs only', async () => {
  const calls = []
  await withServer({
    whoisPath: '/usr/bin/whois',
    execute: async (command, args, options) => {
      calls.push({ command, args, options })
      return { exitCode: 0, stdout: 'NetRange: 8.8.8.0 - 8.8.8.255\nOrgName: Example Registry\n', stderr: '' }
    },
  }, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/v1/ip/8.8.8.8/whois`)
    const result = await response.json()
    assert.equal(response.status, 200)
    assert.equal(result.ip, '8.8.8.8')
    assert.match(result.output, /OrgName: Example Registry/)
    assert.equal(calls.length, 1)
    assert.equal(calls[0].command, '/usr/bin/whois')
    assert.deepEqual(calls[0].args, ['8.8.8.8'])
    assert.equal(calls[0].options.timeout, 15_000)

    const privateAddress = await fetch(`${baseUrl}/api/v1/ip/192.168.1.10/whois`)
    assert.equal(privateAddress.status, 400)
    assert.equal(calls.length, 1)
  })
})

test('dashboard reports host data and native antivirus/firewall status', async () => {
  await withServer({ execute: firewallCommandStub(), hasNetAdmin: async () => true }, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/v1/dashboard`)
    const dashboard = await response.json()
    assert.equal(response.status, 200)
    assert.equal(dashboard.antivirus.available, true)
    assert.equal(dashboard.antivirus.signatureCount, 28216)
    assert.equal(dashboard.firewall.available, true)
    assert.equal(dashboard.firewall.actionsAvailable, true)
    assert.equal(dashboard.antivirus.fullScan.status, 'idle')
    assert.equal(typeof dashboard.system.memory.usedPercent, 'number')
    assert.ok(Array.isArray(dashboard.connections))
    assert.ok(Array.isArray(dashboard.alerts))
  })
})

test('local scanner reports clean files and detections using ClamAV exit codes', async () => {
  await withServer({
    execute: async (command, args) => {
      if (command === 'clamscan' && args[0] === '--version') {
        return { exitCode: 0, stdout: 'ClamAV 1.5.5/28216/today\n', stderr: '' }
      }
      const filePath = args.at(-1)
      return { exitCode: 1, stdout: `${filePath}: Eicar-Test-Signature FOUND\n`, stderr: '' }
    },
  }, async (baseUrl) => {
    const form = new FormData()
    form.append('files', new Blob(['test sample']), '../sample.txt')
    const response = await fetch(`${baseUrl}/api/v1/clamav/scan`, { method: 'POST', body: form })
    const result = await response.json()
    assert.equal(response.status, 200)
    assert.equal(result.data.result[0].name, '../sample.txt')
    assert.equal(result.data.result[0].is_infected, true)
    assert.deepEqual(result.data.result[0].viruses, ['Eicar-Test-Signature'])
  })
})

test('scan endpoint rejects requests without multipart file uploads', async () => {
  await withServer({}, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/v1/clamav/scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    })
    assert.equal(response.status, 415)
    assert.match((await response.json()).error, /multipart\/form-data/)
  })
})

test('scan endpoint rejects files larger than the configured limit', async () => {
  const execute = async () => {
    throw new Error('ClamAV must not receive oversized uploads')
  }

  await withServer({ execute, maxUploadBytes: 4 }, async (baseUrl) => {
    const form = new FormData()
    form.append('files', new Blob(['12345']), 'large.txt')
    const response = await fetch(`${baseUrl}/api/v1/clamav/scan`, { method: 'POST', body: form })
    assert.equal(response.status, 413)
    assert.match((await response.json()).error, /limite permitido/)
  })
})

test('full scan runs recursively and exposes status without blocking the start request', async () => {
  let resolveScan
  let commandArgs
  let commandOptions
  await withServer({
    execute: async (_command, args, options) => {
      commandArgs = args
      commandOptions = options
      return new Promise((resolve) => { resolveScan = resolve })
    },
  }, async (baseUrl) => {
    const unauthorized = await fetch(`${baseUrl}/api/v1/clamav/scan/full`, {
      method: 'POST',
      headers: { origin: 'https://untrusted.example' },
    })
    assert.equal(unauthorized.status, 403)
    assert.equal(commandArgs, undefined)

    const started = await fetch(`${baseUrl}/api/v1/clamav/scan/full`, {
      method: 'POST',
      headers: { origin: 'http://127.0.0.1:5173' },
    })
    const startStatus = await started.json()
    assert.equal(started.status, 202)
    assert.equal(startStatus.status, 'running')
    assert.deepEqual(commandArgs.slice(0, 3), ['--recursive', '--infected', '--cross-fs=yes'])
    assert.ok(commandArgs.includes('--exclude-dir=^/(proc|sys|dev|run)(/|$)'))
    assert.equal(commandArgs.at(-1), '/')
    assert.equal(commandOptions.timeout, 60 * 60 * 1000)

    const duplicate = await fetch(`${baseUrl}/api/v1/clamav/scan/full`, {
      method: 'POST',
      headers: { origin: 'http://127.0.0.1:5173' },
    })
    assert.equal(duplicate.status, 409)

    resolveScan({
      exitCode: 1,
      stdout: '/tmp/infected: Eicar-Test-Signature FOUND\nScanned files: 42\n',
      stderr: '',
    })
    let status
    for (let attempt = 0; attempt < 20; attempt += 1) {
      const response = await fetch(`${baseUrl}/api/v1/clamav/scan/full`)
      status = await response.json()
      if (status.status !== 'running') break
      await new Promise((resolve) => setTimeout(resolve, 5))
    }
    assert.equal(status.status, 'completed')
    assert.equal(status.scannedFiles, 42)
    assert.equal(status.detectionCount, 1)
    assert.equal(status.results[0].viruses[0], 'Eicar-Test-Signature')
  })
})

test('full scan reports partial results when ClamAV encounters unreadable files', async () => {
  await withServer({
    execute: async () => ({
      exitCode: 2,
      stdout: 'Scanned files: 5\n',
      stderr: 'Permission denied',
    }),
  }, async (baseUrl) => {
    const started = await fetch(`${baseUrl}/api/v1/clamav/scan/full`, {
      method: 'POST',
      headers: { origin: 'http://127.0.0.1:5173' },
    })
    assert.equal(started.status, 202)
    let status
    for (let attempt = 0; attempt < 20; attempt += 1) {
      const response = await fetch(`${baseUrl}/api/v1/clamav/scan/full`)
      status = await response.json()
      if (status.status !== 'running') break
      await new Promise((resolve) => setTimeout(resolve, 5))
    }
    assert.equal(status.status, 'partial')
    assert.equal(status.scannedFiles, 5)
    assert.match(status.error, /podem não ter sido verificados/)
  })
})

test('local antivirus status reports missing scanner clearly', async () => {
  await withServer({ execute: async () => { throw new Error('clamscan não está instalado') } }, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/v1/clamav/status`)
    const status = await response.json()
    assert.equal(response.status, 200)
    assert.equal(status.available, false)
    assert.match(status.error, /clamscan não está instalado/)
  })
})

test('ClamAV API exposes status, version, scan result, and scan history', async () => {
  await withServer({
    execute: async (_command, args) => {
      if (args[0] === '--version') {
        return { exitCode: 0, stdout: 'ClamAV 1.5.5/28216/today\n', stderr: '' }
      }
      return { exitCode: 0, stdout: 'Scanned files: 3\n', stderr: '' }
    },
  }, async (baseUrl) => {
    const status = await fetch(`${baseUrl}/api/clamav/status`)
    assert.equal(status.status, 200)
    assert.equal((await status.json()).available, true)

    const version = await fetch(`${baseUrl}/api/clamav/version`)
    assert.deepEqual(
      Object.fromEntries(Object.entries(await version.json()).filter(([key]) => key !== 'checkedAt')),
      { version: 'ClamAV 1.5.5/28216/today', signatureCount: 28216 },
    )

    const started = await fetch(`${baseUrl}/api/clamav/scan`, { method: 'POST' })
    const job = await started.json()
    assert.equal(started.status, 202)
    assert.equal(job.status, 'running')

    let result
    for (let attempt = 0; attempt < 20; attempt += 1) {
      const response = await fetch(`${baseUrl}/api/clamav/scan/result`)
      result = await response.json()
      if (result.status !== 'running') break
      await new Promise((resolve) => setTimeout(resolve, 5))
    }
    assert.equal(result.status, 'completed')
    assert.equal(result.scannedFiles, 3)

    const history = await fetch(`${baseUrl}/api/clamav/history`)
    const entries = await history.json()
    assert.ok(Array.isArray(entries))
    assert.ok(entries.some((entry) => entry.id === job.id && entry.fullSystem))
  })
})

test('ClamAV update endpoint runs freshclam and rejects untrusted origins', async () => {
  const calls = []
  await withServer({
    updaterPath: 'freshclam-test',
    execute: async (command, args, options) => {
      calls.push({ command, args, options })
      if (command === 'clamscan') {
        return { exitCode: 0, stdout: 'ClamAV 1.5.5/28216/today\n', stderr: '' }
      }
      return { exitCode: 0, stdout: 'Database is up-to-date\n', stderr: '' }
    },
  }, async (baseUrl) => {
    const unauthorized = await fetch(`${baseUrl}/api/clamav/update`, {
      method: 'POST',
      headers: { origin: 'https://untrusted.example' },
    })
    assert.equal(unauthorized.status, 403)
    assert.equal(calls.length, 0)

    const response = await fetch(`${baseUrl}/api/clamav/update`, {
      method: 'POST',
      headers: { origin: 'http://127.0.0.1:5173' },
    })
    const payload = await response.json()
    assert.equal(response.status, 200)
    assert.equal(payload.success, true)
    assert.equal(payload.output, 'Database is up-to-date')
    assert.deepEqual(calls[0], {
      command: 'freshclam-test',
      args: ['--stdout'],
      options: { timeout: 120_000 },
    })
  })
})

test('ClamAV update endpoint reports updater failures', async () => {
  await withServer({
    execute: async (command) => {
      if (command === 'clamscan') {
        return { exitCode: 0, stdout: 'ClamAV 1.5.5/28216/today\n', stderr: '' }
      }
      return { exitCode: 1, stdout: '', stderr: 'Permission denied' }
    },
  }, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/clamav/update`, { method: 'POST' })
    assert.equal(response.status, 502)
    assert.match((await response.json()).error, /Permission denied/)
  })
})

test('ClamAV update endpoint prevents concurrent signature updates', async () => {
  let resolveUpdate
  let markUpdateStarted
  const updateStarted = new Promise((resolve) => { markUpdateStarted = resolve })
  await withServer({
    execute: async () => {
      markUpdateStarted()
      return new Promise((resolve) => { resolveUpdate = resolve })
    },
  }, async (baseUrl) => {
    const firstUpdate = fetch(`${baseUrl}/api/clamav/update`, { method: 'POST' })
    await updateStarted
    const duplicate = await fetch(`${baseUrl}/api/clamav/update`, { method: 'POST' })
    assert.equal(duplicate.status, 409)

    resolveUpdate({ exitCode: 0, stdout: 'Updated\n', stderr: '' })
    assert.equal((await firstUpdate).status, 200)
  })
})

test('firewall API blocks and removes only Sentinela-managed IP rules', async () => {
  await withServer({ execute: firewallCommandStub(), hasNetAdmin: async () => true }, async (baseUrl) => {
    const blocked = await fetch(`${baseUrl}/api/v1/firewall/block`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'http://127.0.0.1:5173' },
      body: JSON.stringify({ address: '203.0.113.8' }),
    })
    assert.equal(blocked.status, 200)
    assert.deepEqual((await blocked.json()).rules.map((rule) => rule.address), ['203.0.113.8'])

    const removed = await fetch(`${baseUrl}/api/v1/firewall/block/203.0.113.8`, {
      method: 'DELETE',
      headers: { origin: 'http://127.0.0.1:5173' },
    })
    assert.equal(removed.status, 200)
    assert.deepEqual((await removed.json()).rules, [])
  })
})

test('firewall API supports incoming, outgoing, and combined unblocking', async () => {
  await withServer({ execute: firewallCommandStub(), hasNetAdmin: async () => true }, async (baseUrl) => {
    for (const direction of ['incoming', 'outgoing']) {
      const response = await fetch(`${baseUrl}/api/v1/firewall/block`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'http://127.0.0.1:5173' },
        body: JSON.stringify({ address: '203.0.113.8', direction }),
      })
      assert.equal(response.status, 200)
    }

    const status = await fetch(`${baseUrl}/api/v1/firewall/status`)
    const rules = (await status.json()).rules
    assert.deepEqual(rules.map((rule) => rule.direction), ['incoming', 'outgoing'])

    const invalidDirection = await fetch(`${baseUrl}/api/v1/firewall/block`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'http://127.0.0.1:5173' },
      body: JSON.stringify({ address: '203.0.113.8', direction: 'both' }),
    })
    assert.equal(invalidDirection.status, 400)

    const removed = await fetch(`${baseUrl}/api/v1/firewall/block/203.0.113.8?direction=both`, {
      method: 'DELETE',
      headers: { origin: 'http://127.0.0.1:5173' },
    })
    assert.equal(removed.status, 200)
    assert.deepEqual((await removed.json()).rules, [])
  })
})

test('firewall API blocks a protocol port for all outbound IPs and removes it', async () => {
  await withServer({ execute: firewallCommandStub(), hasNetAdmin: async () => true }, async (baseUrl) => {
    const blocked = await fetch(`${baseUrl}/api/v1/firewall/ports`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'http://127.0.0.1:5173' },
      body: JSON.stringify({ protocol: 'TCP', port: 443 }),
    })
    assert.equal(blocked.status, 200)
    assert.deepEqual(
      ((await blocked.json()).rules.find((rule) => rule.type === 'port')),
      { type: 'port', protocol: 'tcp', port: 443, direction: 'outgoing', handle: 1 },
    )

    const duplicate = await fetch(`${baseUrl}/api/v1/firewall/ports`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'http://127.0.0.1:5173' },
      body: JSON.stringify({ protocol: 'tcp', port: 443 }),
    })
    assert.equal((await duplicate.json()).alreadyBlocked, true)

    const invalid = await fetch(`${baseUrl}/api/v1/firewall/ports`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'http://127.0.0.1:5173' },
      body: JSON.stringify({ protocol: 'icmp', port: 443 }),
    })
    assert.equal(invalid.status, 400)

    const removed = await fetch(`${baseUrl}/api/v1/firewall/ports/tcp/443`, {
      method: 'DELETE',
      headers: { origin: 'http://127.0.0.1:5173' },
    })
    assert.equal(removed.status, 200)
    assert.equal((await removed.json()).removed, true)
  })
})

test('firewall API rejects invalid IPs and non-local browser origins', async () => {
  await withServer({ execute: firewallCommandStub(), hasNetAdmin: async () => true }, async (baseUrl) => {
    const remote = await fetch(`${baseUrl}/api/v1/firewall/block`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://untrusted.example' },
      body: JSON.stringify({ address: '203.0.113.8' }),
    })
    assert.equal(remote.status, 403)

    const invalid = await fetch(`${baseUrl}/api/v1/firewall/block`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address: 'not-an-ip' }),
    })
    assert.equal(invalid.status, 400)

    const loopback = await fetch(`${baseUrl}/api/v1/firewall/block`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address: '127.0.0.1' }),
    })
    assert.equal(loopback.status, 400)
  })
})

test('firewall API refuses mutations without CAP_NET_ADMIN', async () => {
  await withServer({
    execute: firewallCommandStub(),
    hasNetAdmin: async () => false,
    hasPolkitHelper: async () => false,
  }, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/v1/firewall/block`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address: '203.0.113.8' }),
    })
    assert.equal(response.status, 403)
    assert.match((await response.json()).error, /CAP_NET_ADMIN/)
  })
})

test('firewall API delegates to the Polkit helper when direct privileges are unavailable', async () => {
  const calls = []
  const execute = async (command, args) => {
    if (command === 'nft') return { exitCode: 0, stdout: '', stderr: '' }
    if (command === 'iptables') return { exitCode: 0, stdout: '', stderr: '' }
    if (command === '/usr/bin/pkexec') {
      calls.push(args)
      const action = args[1]
      const parameters = args.slice(2)
      const result = action === 'block'
        ? { address: parameters[0], direction: parameters[1], alreadyBlocked: false, rules: [] }
        : action === 'unblock'
          ? { address: parameters[0], direction: parameters[1], removed: true, rules: [] }
          : action === 'block-port'
            ? { protocol: parameters[0], port: Number(parameters[1]), alreadyBlocked: false, rules: [] }
            : { protocol: parameters[0], port: Number(parameters[1]), removed: true, rules: [] }
      return { exitCode: 0, stdout: JSON.stringify(result), stderr: '' }
    }
    throw new Error(`Unexpected command: ${command}`)
  }

  await withServer({
    execute,
    hasNetAdmin: async () => false,
    hasPolkitHelper: async () => true,
  }, async (baseUrl) => {
    const blocked = await fetch(`${baseUrl}/api/v1/firewall/block`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'http://127.0.0.1:5173' },
      body: JSON.stringify({ address: '203.0.113.8', direction: 'incoming' }),
    })
    assert.equal(blocked.status, 200)
    assert.equal((await blocked.json()).address, '203.0.113.8')

    const removed = await fetch(`${baseUrl}/api/v1/firewall/block/203.0.113.8?direction=both`, {
      method: 'DELETE',
      headers: { origin: 'http://127.0.0.1:5173' },
    })
    assert.equal(removed.status, 200)
    assert.equal((await removed.json()).removed, true)

    const portBlocked = await fetch(`${baseUrl}/api/v1/firewall/ports`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'http://127.0.0.1:5173' },
      body: JSON.stringify({ protocol: 'tcp', port: 443 }),
    })
    assert.equal(portBlocked.status, 200)
    assert.deepEqual(await portBlocked.json(), { protocol: 'tcp', port: 443, alreadyBlocked: false, rules: [] })

    const portUnblocked = await fetch(`${baseUrl}/api/v1/firewall/ports/tcp/443`, {
      method: 'DELETE',
      headers: { origin: 'http://127.0.0.1:5173' },
    })
    assert.equal(portUnblocked.status, 200)
    assert.equal((await portUnblocked.json()).removed, true)
  })

  assert.deepEqual(calls.map((args) => args.slice(1)), [
    ['block', '203.0.113.8', 'incoming'],
    ['unblock', '203.0.113.8', 'both'],
    ['block-port', 'tcp', '443'],
    ['unblock-port', 'tcp', '443'],
  ])
})

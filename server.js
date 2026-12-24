import { createServer } from 'node:http'
import { randomUUID } from 'node:crypto'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { constants as fsConstants } from 'node:fs'
import { access, mkdtemp, readdir, readFile, readlink, rm, statfs, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { isIP } from 'node:net'
import { pathToFileURL } from 'node:url'
import { tmpdir } from 'node:os'
import { createIpIntelligence, normalizePublicIp } from './ip-intelligence.js'
import { createFirewallOperations } from './firewall-operations.js'

const DEFAULT_MAX_UPLOAD_BYTES = 25 * 1024 * 1024
const FULL_SCAN_TIMEOUT_MS = 60 * 60 * 1000
const MAX_RECORDED_DETECTIONS = 500
const MAX_FILES_PER_SCAN = 10
const execFileAsync = promisify(execFile)
const scanHistory = []

class ApiError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

function isExpectedProcError(error) {
  return ['EACCES', 'ENOENT', 'EPERM', 'ENOTDIR'].includes(error?.code)
}

async function readProcessNames() {
  if (process.platform !== 'linux') return new Map()

  const owners = new Map()
  let pids
  try {
    pids = await readdir('/proc')
  } catch (error) {
    if (isExpectedProcError(error)) return owners
    throw error
  }

  const numericPids = pids.filter((pid) => /^\d+$/.test(pid))
  for (let offset = 0; offset < numericPids.length; offset += 32) {
    await Promise.all(numericPids.slice(offset, offset + 32).map(async (pid) => {
      let descriptors
      try {
        descriptors = await readdir(`/proc/${pid}/fd`)
      } catch (error) {
        if (isExpectedProcError(error)) return
        throw error
      }

      let processOwner
      for (const descriptor of descriptors) {
        let target
        try {
          target = await readlink(`/proc/${pid}/fd/${descriptor}`)
        } catch (error) {
          if (isExpectedProcError(error)) continue
          throw error
        }

        const inode = target.match(/^socket:\[(\d+)\]$/)?.[1]
        if (!inode || owners.has(inode)) continue

        if (!processOwner) {
          try {
            processOwner = {
              name: (await readFile(`/proc/${pid}/comm`, 'utf8')).trim(),
              pid: Number(pid),
            }
          } catch (error) {
            if (isExpectedProcError(error)) processOwner = { name: `PID ${pid}`, pid: Number(pid) }
            else throw error
          }
        }
        owners.set(inode, processOwner)
      }
    }))
  }

  return owners
}

function decodeAddress(value, ipv6) {
  const [hexAddress, hexPort] = value.split(':')
  const addressBytes = hexAddress.match(/.{2}/g) ?? []
  let address

  if (ipv6) {
    const bytes = []
    for (let index = 0; index < addressBytes.length; index += 4) {
      bytes.push(...addressBytes.slice(index, index + 4).reverse())
    }
    if (bytes.length === 16 && bytes.slice(0, 10).every((byte) => byte === '00')
      && bytes[10] === 'FF' && bytes[11] === 'FF') {
      address = `::ffff:${bytes.slice(12).map((byte) => Number.parseInt(byte, 16)).join('.')}`
    } else {
      address = Array.from({ length: 8 }, (_, index) => {
        const segment = bytes.slice(index * 2, index * 2 + 2).join('')
        return Number.parseInt(segment || '0', 16).toString(16)
      }).join(':')
    }
  } else {
    address = addressBytes.reverse().map((byte) => Number.parseInt(byte, 16)).join('.')
  }

  return { address, port: Number.parseInt(hexPort, 16) }
}

export function getConnectionRisk(port) {
  return 'Não avaliado'
}

const tcpStates = {
  '01': 'Estabelecida',
  '02': 'Conectando',
  '03': 'Aguardando',
  '08': 'Fechando',
}

async function readConnections() {
  if (process.platform !== 'linux') return { items: [], total: 0 }

  const owners = await readProcessNames()
  const connections = []

  for (const [file, protocol, ipv6] of [
    ['/proc/net/tcp', 'TCP', false],
    ['/proc/net/tcp6', 'TCP', true],
    ['/proc/net/udp', 'UDP', false],
    ['/proc/net/udp6', 'UDP', true],
  ]) {
    let contents
    try {
      contents = await readFile(file, 'utf8')
    } catch (error) {
      if (isExpectedProcError(error)) continue
      throw error
    }

    for (const line of contents.trim().split('\n').slice(1)) {
      const columns = line.trim().split(/\s+/)
      if (columns.length < 10) continue

      const local = decodeAddress(columns[1], ipv6)
      const remote = decodeAddress(columns[2], ipv6)
      const state = columns[3]
      const inode = columns[9]
      if (protocol === 'TCP' && state !== '01') continue
      if (!remote.port || remote.address === '0.0.0.0' || remote.address === '::') continue

      const owner = owners.get(inode)
      const ipIntelAvailable = Boolean(normalizePublicIp(remote.address))
      connections.push({
        process: owner?.name ?? 'Processo não identificado',
        pid: owner?.pid ?? null,
        destination: remote.address,
        ipIntelAvailable,
        scope: ipIntelAvailable ? 'external' : 'local',
        port: remote.port,
        protocol,
        status: protocol === 'TCP' ? tcpStates[state] : 'Ativa',
        localAddress: local.address,
        localPort: local.port,
        risk: getConnectionRisk(remote.port),
      })
    }
  }

  const sorted = connections.sort((a, b) => a.process.localeCompare(b.process))
  return { items: sorted.slice(0, 100), total: sorted.length }
}

async function readSystemSnapshot() {
  const memoryTotal = os.totalmem()
  const memoryFree = os.freemem()
  let processCount = null
  let disk = null
  let systemName = `${os.type()} ${os.release()}`

  if (process.platform === 'linux') {
    try {
      const release = await readFile('/etc/os-release', 'utf8')
      const prettyName = release.match(/^PRETTY_NAME=(.*)$/m)?.[1]
      if (prettyName) systemName = prettyName.replace(/^["']|["']$/g, '')
    } catch (error) {
      if (!isExpectedProcError(error)) throw error
    }

    try {
      processCount = (await readdir('/proc')).filter((entry) => /^\d+$/.test(entry)).length
    } catch (error) {
      if (!isExpectedProcError(error)) throw error
    }
  }

  try {
    const filesystem = await statfs('/')
    const total = filesystem.blocks * filesystem.bsize
    const available = filesystem.bavail * filesystem.bsize
    disk = {
      totalBytes: total,
      availableBytes: available,
      usedPercent: total > 0 ? Math.round(((total - available) / total) * 100) : null,
    }
  } catch (error) {
    if (!isExpectedProcError(error)) throw error
  }

  return {
    os: systemName,
    platform: os.platform(),
    processes: processCount,
    memory: {
      totalBytes: memoryTotal,
      availableBytes: memoryFree,
      usedPercent: memoryTotal > 0 ? Math.round(((memoryTotal - memoryFree) / memoryTotal) * 100) : null,
    },
    disk,
  }
}

function sanitizeFilename(name) {
  const safeName = name.replace(/[\\/]/g, '_').replace(/[\u0000-\u001f\u007f]/g, '').trim()
  return safeName.slice(0, 200) || 'arquivo'
}

async function runCommand(command, args, { timeout = 10_000, maxBuffer = 1024 * 1024 } = {}) {
  try {
    const { stdout, stderr } = await execFileAsync(command, args, {
      timeout,
      maxBuffer,
      encoding: 'utf8',
      windowsHide: true,
    })
    return { exitCode: 0, stdout, stderr }
  } catch (error) {
    if (error.code === 'ENOENT') throw new ApiError(503, `${command} não está instalado`)
    if (error.killed || error.signal) throw new ApiError(504, `${command} excedeu o tempo limite`)
    if (Number.isInteger(error.code)) {
      return { exitCode: error.code, stdout: error.stdout ?? '', stderr: error.stderr ?? '' }
    }
    throw new ApiError(502, error.message || `Falha ao executar ${command}`)
  }
}

function createLocalAntivirus({
  scannerPath = process.env.CLAMSCAN_PATH || 'clamscan',
  updaterPath = process.env.FRESHCLAM_PATH || 'freshclam',
  execute = runCommand,
} = {}) {
  let fullScanJob = null
  let updateInProgress = false

  async function getVersion() {
    const result = await execute(scannerPath, ['--version'])
    if (result.exitCode !== 0) {
      throw new ApiError(503, result.stderr.trim() || 'ClamAV não conseguiu carregar as assinaturas')
    }
    const version = result.stdout.trim()
    return {
      version,
      signatureCount: Number(version.match(/\/(\d+)\//)?.[1]) || null,
      checkedAt: new Date().toISOString(),
    }
  }

  async function getStatus() {
    try {
      return {
        available: true,
        engine: 'ClamAV local',
        ...await getVersion(),
      }
    } catch (error) {
      return {
        available: false,
        engine: 'ClamAV local',
        version: null,
        signatureCount: null,
        error: error.message,
        checkedAt: new Date().toISOString(),
      }
    }
  }

  function getHistory() {
    return scanHistory
  }

  async function updateSignatures() {
    if (fullScanJob?.status === 'running') {
      throw new ApiError(409, 'Não é possível atualizar assinaturas durante uma varredura')
    }
    if (updateInProgress) {
      throw new ApiError(409, 'Uma atualização de assinaturas já está em andamento')
    }

    updateInProgress = true
    try {
      const result = await execute(updaterPath, ['--stdout'], { timeout: 120_000 })
      if (result.exitCode !== 0) {
        throw new ApiError(502, result.stderr.trim() || 'O ClamAV não conseguiu atualizar as assinaturas')
      }
      return {
        success: true,
        message: 'Assinaturas do ClamAV atualizadas',
        output: result.stdout.trim(),
        updatedAt: new Date().toISOString(),
      }
    } finally {
      updateInProgress = false
    }
  }

  async function scan(files) {
    const directory = await mkdtemp(path.join(tmpdir(), 'sentinela-ai-scan-'))
    try {
      const paths = []
      for (const [index, file] of files.entries()) {
        const name = `${index}-${randomUUID()}-${sanitizeFilename(file.name)}`
        const filePath = path.join(directory, name)
        await writeFile(filePath, Buffer.from(await file.arrayBuffer()), { flag: 'wx', mode: 0o600 })
        paths.push(filePath)
      }

      const result = await execute(scannerPath, ['--no-summary', '--infected', ...paths], { timeout: 120_000 })
      if (![0, 1].includes(result.exitCode)) {
        throw new ApiError(502, result.stderr.trim() || 'ClamAV falhou ao verificar os arquivos')
      }

      const detections = new Map()
      for (const line of result.stdout.split(/\r?\n/)) {
        const match = line.match(/^(.*): (.+) FOUND$/)
        if (match) detections.set(match[1], match[2])
      }

      const filesByPath = new Map(paths.map((filePath, index) => [filePath, files[index]]))
      const results = paths.map((filePath) => {
        const signature = detections.get(filePath)
        return {
          name: filesByPath.get(filePath).name,
          is_infected: Boolean(signature),
          viruses: signature ? [signature] : [],
        }
      })

      if (result.exitCode === 1 && results.every((file) => !file.is_infected)) {
        throw new ApiError(502, 'ClamAV encontrou uma ameaça, mas não informou o arquivo')
      }
      return { success: true, data: { result: results } }
    } finally {
      await rm(directory, { recursive: true, force: true })
    }
  }

  function getFullScanStatus() {
    if (!fullScanJob) return { status: 'idle' }
    return {
      id: fullScanJob.id,
      status: fullScanJob.status,
      startedAt: fullScanJob.startedAt,
      completedAt: fullScanJob.completedAt,
      scannedFiles: fullScanJob.scannedFiles,
      detectionCount: fullScanJob.detectionCount,
      results: fullScanJob.results,
      truncated: fullScanJob.truncated,
      error: fullScanJob.error,
    }
  }

  async function runFullScan(job) {
    try {
      const scanRoot = path.parse(process.cwd()).root || '/'
      const args = ['--recursive', '--infected', '--cross-fs=yes']
      if (process.platform === 'linux') {
        args.push('--exclude-dir=^/(proc|sys|dev|run)(/|$)')
      }
      args.push(scanRoot)

      const result = await execute(scannerPath, args, {
        timeout: FULL_SCAN_TIMEOUT_MS,
        maxBuffer: 64 * 1024 * 1024,
      })
      const detections = []
      for (const line of result.stdout.split(/\r?\n/)) {
        const match = line.match(/^(.*): (.+) FOUND$/)
        if (!match) continue
        job.detectionCount += 1
        if (detections.length < MAX_RECORDED_DETECTIONS) {
          detections.push({ name: match[1], is_infected: true, viruses: [match[2]] })
        }
      }
      job.results = detections
      job.truncated = job.detectionCount > detections.length
      const scannedFiles = result.stdout.match(/Scanned files:\s*(\d+)/i)?.[1]
      job.scannedFiles = scannedFiles === undefined ? null : Number(scannedFiles)

      if (result.exitCode === 0 || result.exitCode === 1 || result.exitCode === 2) {
        if (result.exitCode === 1 && job.detectionCount === 0) {
          job.status = 'failed'
          job.error = 'ClamAV informou uma detecção sem identificar o arquivo'
        } else if (result.exitCode === 2) {
          job.status = 'partial'
          job.error = 'ClamAV terminou com erros; arquivos sem permissão ou inacessíveis podem não ter sido verificados'
        } else {
          job.status = 'completed'
        }
      } else {
        job.status = 'failed'
        job.error = result.stderr.trim() || `ClamAV terminou com código ${result.exitCode}`
      }
    } catch (error) {
      job.status = 'failed'
      job.error = error.message || 'Falha ao executar a varredura completa com ClamAV'
    }

    job.completedAt = new Date().toISOString()
    scanHistory.unshift({
      id: job.id,
      createdAt: job.startedAt,
      completedAt: job.completedAt,
      results: job.results,
      scannedFiles: job.scannedFiles,
      detectionCount: job.detectionCount,
      fullSystem: true,
      status: job.status,
      error: job.error,
    })
    scanHistory.splice(20)
  }

  function startFullScan() {
    if (fullScanJob?.status === 'running') {
      throw new ApiError(409, 'Uma varredura completa já está em andamento')
    }
    fullScanJob = {
      id: randomUUID(),
      status: 'running',
      startedAt: new Date().toISOString(),
      completedAt: null,
      scannedFiles: null,
      detectionCount: 0,
      results: [],
      truncated: false,
      error: null,
    }
    void runFullScan(fullScanJob)
    return getFullScanStatus()
  }

  return { getStatus, getVersion, getHistory, updateSignatures, scan, getFullScanStatus, startFullScan }
}

function parseFirewallRules(backend, output) {
  if (backend === 'nftables') {
    const rulesCount = (output.match(/^\s*rule\s+/gm) ?? []).length
    const enabled = rulesCount > 0 || /\bpolicy\s+(drop|reject)\b/i.test(output)
    return { enabled, rulesCount }
  }
  const activeRules = output.split(/\r?\n/).filter((line) => /^-A\s/.test(line))
  const defaultDeny = /^-P\s+\S+\s+(DROP|REJECT)$/im.test(output)
  return { enabled: activeRules.length > 0 || defaultDeny, rulesCount: activeRules.length }
}

async function hasNetworkAdminCapability() {
  if (process.platform !== 'linux') return false
  try {
    const status = await readFile('/proc/self/status', 'utf8')
    const effectiveCapabilities = status.match(/^CapEff:\s*([0-9a-f]+)$/mi)?.[1]
    return effectiveCapabilities
      ? (BigInt(`0x${effectiveCapabilities}`) & (1n << 12n)) !== 0n
      : false
  } catch (error) {
    if (isExpectedProcError(error)) return false
    throw error
  }
}

async function hasPolkitFirewallHelper() {
  if (process.platform !== 'linux') return false
  const helperDir = '/usr/local/libexec/sentinela-ai'
  try {
    await Promise.all([
      access('/usr/bin/pkexec', fsConstants.X_OK),
      access(path.join(helperDir, 'firewall-helper.js'), fsConstants.X_OK),
      access(path.join(helperDir, 'firewall-operations.js'), fsConstants.R_OK),
      access('/usr/share/polkit-1/actions/com.sentinelaai.firewall.policy', fsConstants.R_OK),
    ])
    return true
  } catch (error) {
    if (isExpectedProcError(error)) return false
    throw error
  }
}

function createLocalFirewall({
  nftPath = process.env.NFT_PATH || 'nft',
  iptablesPath = process.env.IPTABLES_PATH || 'iptables',
  execute = runCommand,
  hasNetAdmin = hasNetworkAdminCapability,
  hasPolkitHelper = hasPolkitFirewallHelper,
  pkexecPath = process.env.PKEXEC_PATH || '/usr/bin/pkexec',
  firewallHelperPath = process.env.FIREWALL_HELPER_PATH || '/usr/local/libexec/sentinela-ai/firewall-helper.js',
} = {}) {
  const firewallOperations = createFirewallOperations((args) => execute(nftPath, args, {
    timeout: 5000,
    maxBuffer: 256 * 1024,
  }))

  async function inspect(command, args, backend) {
    try {
      const result = await execute(command, args, { timeout: 5000, maxBuffer: 2 * 1024 * 1024 })
      if (result.exitCode !== 0) {
        return { available: false, backend, error: result.stderr.trim() || `${backend} retornou código ${result.exitCode}` }
      }
      const state = parseFirewallRules(backend, result.stdout)
      return { available: true, backend, ...state }
    } catch (error) {
      return { available: false, backend, error: error.message }
    }
  }

  async function getStatus() {
    const [nft, iptables, netAdmin, polkitAvailable] = await Promise.all([
      inspect(nftPath, ['list', 'ruleset'], 'nftables'),
      inspect(iptablesPath, ['-S'], 'iptables'),
      hasNetAdmin(),
      hasPolkitHelper(),
    ])
    const selected = [nft, iptables].find((item) => item.available && item.enabled)
      ?? [nft, iptables].find((item) => item.available)
    const directActionsAvailable = nft.available && netAdmin
    const needsPolkit = polkitAvailable && !directActionsAvailable
    let rules = []
    let rulesError = null
    if (nft.available) {
      try {
        rules = await firewallOperations.listManagedRules()
      } catch (error) {
        rulesError = error.message
      }
    }
    return {
      available: Boolean(selected || polkitAvailable),
      backend: needsPolkit ? 'nftables' : selected?.backend ?? null,
      enabled: selected?.enabled ?? null,
      rulesCount: selected?.rulesCount ?? null,
      actionsAvailable: directActionsAvailable || polkitAvailable,
      directActionsAvailable,
      polkitAvailable,
      needsPolkit,
      rules,
      notice: needsPolkit
        ? 'As alterações solicitarão autenticação do sistema; regras existentes podem não aparecer sem autorização.'
        : null,
      error: selected
        ? (needsPolkit ? null : rulesError || (!nft.available
          ? 'Bloqueio por IP requer acesso ao nftables'
          : !netAdmin ? 'Bloqueio requer a capacidade de sistema CAP_NET_ADMIN' : null))
        : polkitAvailable
          ? null
          : [nft.error, iptables.error].filter(Boolean).join('; ') || 'Nenhuma API de firewall local disponível',
    }
  }

  async function runPolkitAction(action, ...parameters) {
    const result = await execute(pkexecPath, [firewallHelperPath, action, ...parameters], {
      timeout: 120_000,
      maxBuffer: 2 * 1024 * 1024,
    })
    if (result.exitCode !== 0) {
      const status = result.exitCode === 126 ? 403
        : result.exitCode === 127 ? 503
          : result.exitCode === 2 ? 400
            : result.exitCode === 4 ? 404
              : result.exitCode === 5 ? 409 : 403
      const message = result.exitCode === 126
        ? 'Autorização do sistema cancelada'
        : result.stderr.trim() || 'A operação de firewall autorizada pelo sistema falhou'
      throw new ApiError(status, message)
    }
    try {
      return JSON.parse(result.stdout)
    } catch {
      throw new ApiError(502, 'O helper de firewall retornou uma resposta inválida')
    }
  }

  async function blockAddress(address, direction = 'outgoing') {
    if (typeof address !== 'string') throw new ApiError(400, 'Informe um endereço IPv4 ou IPv6 válido')
    if (!['incoming', 'outgoing'].includes(direction)) {
      throw new ApiError(400, 'A direção deve ser incoming ou outgoing')
    }
    const family = isIP(address)
    if (!family) throw new ApiError(400, 'Informe um endereço IPv4 ou IPv6 válido')
    const normalizedAddress = address.toLowerCase()
    if ((family === 4 && normalizedAddress.startsWith('127.'))
      || (family === 6 && ['::1', '0:0:0:0:0:0:0:1', '::ffff:127.0.0.1'].includes(normalizedAddress))) {
      throw new ApiError(400, 'O endereço de loopback não pode ser bloqueado')
    }

    const status = await getStatus()
    if (!status.actionsAvailable) {
      throw new ApiError(403, status.error || 'Acesso de administração ao nftables indisponível')
    }
    if (status.needsPolkit) return runPolkitAction('block', address, direction)
    try {
      return await firewallOperations.blockAddress(address, direction)
    } catch (error) {
      if (Number.isInteger(error.status)) throw new ApiError(error.status, error.message)
      throw error
    }
  }

  async function unblockAddress(address, direction = 'outgoing') {
    if (typeof address !== 'string') throw new ApiError(400, 'Informe um endereço IPv4 ou IPv6 válido')
    if (!isIP(address)) throw new ApiError(400, 'Informe um endereço IPv4 ou IPv6 válido')
    if (!['incoming', 'outgoing', 'both'].includes(direction)) {
      throw new ApiError(400, 'A direção deve ser incoming, outgoing ou both')
    }
    const status = await getStatus()
    if (!status.actionsAvailable) {
      throw new ApiError(403, status.error || 'Acesso de administração ao nftables indisponível')
    }
    if (status.needsPolkit) return runPolkitAction('unblock', address, direction)
    try {
      return await firewallOperations.unblockAddress(address, direction)
    } catch (error) {
      if (Number.isInteger(error.status)) throw new ApiError(error.status, error.message)
      throw error
    }
  }

  function validatePort(protocol, port) {
    if (typeof protocol !== 'string' || !['tcp', 'udp'].includes(protocol.toLowerCase())) {
      throw new ApiError(400, 'O protocolo deve ser TCP ou UDP')
    }
    if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new ApiError(400, 'Informe uma porta entre 1 e 65535')
    }
    return { protocol: protocol.toLowerCase(), port }
  }

  async function blockPort(protocol, port) {
    const validated = validatePort(protocol, port)
    const status = await getStatus()
    if (!status.actionsAvailable) {
      throw new ApiError(403, status.error || 'Acesso de administração ao nftables indisponível')
    }
    if (status.needsPolkit) {
      return runPolkitAction('block-port', validated.protocol, String(validated.port))
    }
    try {
      return await firewallOperations.blockPort(validated.protocol, validated.port)
    } catch (error) {
      if (Number.isInteger(error.status)) throw new ApiError(error.status, error.message)
      throw error
    }
  }

  async function unblockPort(protocol, port) {
    const validated = validatePort(protocol, port)
    const status = await getStatus()
    if (!status.actionsAvailable) {
      throw new ApiError(403, status.error || 'Acesso de administração ao nftables indisponível')
    }
    if (status.needsPolkit) {
      return runPolkitAction('unblock-port', validated.protocol, String(validated.port))
    }
    try {
      return await firewallOperations.unblockPort(validated.protocol, validated.port)
    } catch (error) {
      if (Number.isInteger(error.status)) throw new ApiError(error.status, error.message)
      throw error
    }
  }

  return { getStatus, blockAddress, unblockAddress, blockPort, unblockPort }
}

function createAlerts() {
  return scanHistory.flatMap((scan) => scan.results.map((result) => ({
    id: `${scan.id}-${result.name}`,
    type: result.is_infected ? 'warning' : 'success',
    title: result.is_infected ? 'Ameaça detectada' : 'Arquivo verificado',
    detail: result.is_infected
      ? `${result.name}: ${(Array.isArray(result.viruses) ? result.viruses : []).join(', ') || 'ameaça identificada'}`
      : `${result.name}: nenhuma ameaça encontrada`,
    createdAt: scan.createdAt,
  }))).slice(0, 10)
}

function sendJson(response, status, body) {
  const payload = JSON.stringify(body)
  response.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  })
  response.end(payload)
}

function assertLocalOrigin(request) {
  const origin = request.headers.origin
  if (!origin) return

  let hostname
  try {
    hostname = new URL(origin).hostname
  } catch {
    throw new ApiError(403, 'Origem da solicitação não autorizada')
  }
  if (!['localhost', '127.0.0.1', '[::1]'].includes(hostname)) {
    throw new ApiError(403, 'A API local aceita apenas origens locais')
  }
}

async function readRequestBody(request, limit) {
  const chunks = []
  let size = 0
  let overLimit = false
  for await (const chunk of request) {
    size += chunk.length
    if (size > limit) overLimit = true
    else if (!overLimit) chunks.push(chunk)
  }
  if (overLimit) throw new ApiError(413, 'O envio ultrapassa o limite permitido')
  return Buffer.concat(chunks, size)
}

export function createApiServer({
  scannerPath = process.env.CLAMSCAN_PATH || 'clamscan',
  updaterPath = process.env.FRESHCLAM_PATH || 'freshclam',
  whoisPath = process.env.WHOIS_PATH || 'whois',
  nftPath = process.env.NFT_PATH || 'nft',
  iptablesPath = process.env.IPTABLES_PATH || 'iptables',
  maxUploadBytes = Number(process.env.MAX_UPLOAD_BYTES) || DEFAULT_MAX_UPLOAD_BYTES,
  hasNetAdmin = hasNetworkAdminCapability,
  hasPolkitHelper = hasPolkitFirewallHelper,
  execute = runCommand,
  fetchImpl = fetch,
  ip2LocationApiKey = process.env.IP2LOCATION_API_KEY,
} = {}) {
  if (!Number.isSafeInteger(maxUploadBytes) || maxUploadBytes < 1) {
    throw new Error('MAX_UPLOAD_BYTES precisa ser um inteiro positivo')
  }
  const antivirus = createLocalAntivirus({ scannerPath, updaterPath, execute })
  const firewall = createLocalFirewall({ nftPath, iptablesPath, execute, hasNetAdmin, hasPolkitHelper })
  const ipIntelligence = createIpIntelligence({ ip2LocationApiKey, fetchImpl })

  return createServer(async (request, response) => {
    try {
      const url = new URL(request.url, 'http://localhost')

      if (request.method === 'GET' && url.pathname === '/api/v1/health') {
        sendJson(response, 200, { status: 'ok', timestamp: new Date().toISOString() })
        return
      }

      if (request.method === 'GET' && url.pathname === '/api/v1/connections') {
        sendJson(response, 200, await readConnections())
        return
      }

      if (request.method === 'GET' && url.pathname === '/api/v1/dashboard') {
        const [system, connections, antivirusStatus, firewallStatus] = await Promise.all([
          readSystemSnapshot(),
          readConnections(),
          antivirus.getStatus(),
          firewall.getStatus(),
        ])
        sendJson(response, 200, {
          generatedAt: new Date().toISOString(),
          system: { ...system, connectionCount: connections.total },
          connections: connections.items,
          alerts: createAlerts(),
          lastScan: scanHistory[0] ?? null,
          antivirus: { ...antivirusStatus, fullScan: antivirus.getFullScanStatus() },
          firewall: firewallStatus,
        })
        return
      }

      if (request.method === 'GET' && url.pathname === '/api/v1/clamav/status') {
        sendJson(response, 200, await antivirus.getStatus())
        return
      }

      if (request.method === 'GET' && url.pathname === '/api/clamav/status') {
        sendJson(response, 200, await antivirus.getStatus())
        return
      }

      if (request.method === 'GET' && url.pathname === '/api/clamav/version') {
        try {
          sendJson(response, 200, await antivirus.getVersion())
        } catch (error) {
          if (error instanceof ApiError) {
            sendJson(response, error.status, { error: error.message })
            return
          }
          throw error
        }
        return
      }

      if (request.method === 'GET' && url.pathname === '/api/clamav/history') {
        sendJson(response, 200, antivirus.getHistory())
        return
      }

      if (request.method === 'GET' && url.pathname === '/api/clamav/scan/result') {
        sendJson(response, 200, antivirus.getFullScanStatus())
        return
      }

      if (request.method === 'POST' && url.pathname === '/api/clamav/scan') {
        assertLocalOrigin(request)
        sendJson(response, 202, antivirus.startFullScan())
        return
      }

      if (request.method === 'POST' && url.pathname === '/api/clamav/update') {
        assertLocalOrigin(request)
        sendJson(response, 200, await antivirus.updateSignatures())
        return
      }

      if (request.method === 'GET' && url.pathname === '/api/v1/clamav/scan/full') {
        sendJson(response, 200, antivirus.getFullScanStatus())
        return
      }

      if (request.method === 'POST' && url.pathname === '/api/v1/clamav/scan/full') {
        assertLocalOrigin(request)
        sendJson(response, 202, antivirus.startFullScan())
        return
      }

      if (request.method === 'GET' && url.pathname === '/api/v1/firewall/status') {
        sendJson(response, 200, await firewall.getStatus())
        return
      }

      const ipLookup = url.pathname.match(/^\/api\/v1\/ip\/([^/]+)\/location$/)
      if (request.method === 'GET' && ipLookup) {
        let address
        try {
          address = decodeURIComponent(ipLookup[1])
        } catch {
          throw new ApiError(400, 'O endereço IP não é válido')
        }
        const result = await ipIntelligence.getIpLocation(address)
        sendJson(response, 200, result)
        return
      }

      const whoisLookup = url.pathname.match(/^\/api\/v1\/ip\/([^/]+)\/whois$/)
      if (request.method === 'GET' && whoisLookup) {
        assertLocalOrigin(request)
        let address
        try {
          address = decodeURIComponent(whoisLookup[1])
        } catch {
          throw new ApiError(400, 'O endereço IP não é válido')
        }
        const ip = normalizePublicIp(address)
        if (!ip) throw new ApiError(400, 'A consulta WHOIS aceita apenas IPs públicos válidos')

        const result = await execute(whoisPath, [ip], { timeout: 15_000, maxBuffer: 1024 * 1024 })
        const output = [result.stdout, result.stderr].filter(Boolean).join('\n').trim()
        if (result.exitCode !== 0) {
          throw new ApiError(502, result.stderr.trim() || `O whois terminou com código ${result.exitCode}`)
        }
        if (!output) throw new ApiError(502, 'O comando whois não retornou informações')
        sendJson(response, 200, { ip, output })
        return
      }

      if (request.method === 'POST' && url.pathname === '/api/v1/clamav/scan') {
        assertLocalOrigin(request)
        const contentType = request.headers['content-type'] ?? ''
        if (!contentType.toLowerCase().startsWith('multipart/form-data;')) {
          throw new ApiError(415, 'Envie os arquivos como multipart/form-data')
        }

        const contentLength = Number(request.headers['content-length'])
        if (Number.isFinite(contentLength) && contentLength > maxUploadBytes + 1024 * 1024) {
          throw new ApiError(413, 'O envio ultrapassa o limite permitido')
        }
        const body = await readRequestBody(request, maxUploadBytes + 1024 * 1024)
        let formData
        try {
          formData = await new Request('http://localhost', {
            method: 'POST',
            headers: { 'content-type': contentType },
            body,
          }).formData()
        } catch {
          throw new ApiError(400, 'O formulário multipart não é válido')
        }
        const files = [...formData.values()].filter((value) => (
          value && typeof value === 'object' && typeof value.arrayBuffer === 'function' && typeof value.name === 'string'
        ))

        if (!files.length) throw new ApiError(400, 'Selecione pelo menos um arquivo para verificar')
        if (files.length > MAX_FILES_PER_SCAN) throw new ApiError(400, `O limite é de ${MAX_FILES_PER_SCAN} arquivos por verificação`)
        if (files.some((file) => file.size > maxUploadBytes)) throw new ApiError(413, 'Um dos arquivos ultrapassa o limite permitido')

        const result = await antivirus.scan(files)
        const completedAt = new Date().toISOString()
        scanHistory.unshift({
          id: randomUUID(),
          createdAt: completedAt,
          completedAt,
          results: result.data.result,
          scannedFiles: result.data.result.length,
          detectionCount: result.data.result.filter((file) => file.is_infected).length,
          fullSystem: false,
          status: 'completed',
          error: null,
        })
        scanHistory.splice(20)
        sendJson(response, 200, result)
        return
      }

      if (request.method === 'POST' && url.pathname === '/api/v1/firewall/block') {
        assertLocalOrigin(request)
        if (!request.headers['content-type']?.toLowerCase().startsWith('application/json')) {
          throw new ApiError(415, 'Envie o endereço IP como application/json')
        }
        const body = await readRequestBody(request, 2048)
        let payload
        try {
          payload = JSON.parse(body.toString('utf8'))
        } catch {
          throw new ApiError(400, 'O corpo JSON não é válido')
        }
        const result = await firewall.blockAddress(payload.address, payload.direction ?? 'outgoing')
        sendJson(response, 200, result)
        return
      }

      if (request.method === 'POST' && url.pathname === '/api/v1/firewall/ports') {
        assertLocalOrigin(request)
        if (!request.headers['content-type']?.toLowerCase().startsWith('application/json')) {
          throw new ApiError(415, 'Envie o protocolo e a porta como application/json')
        }
        const body = await readRequestBody(request, 2048)
        let payload
        try {
          payload = JSON.parse(body.toString('utf8'))
        } catch {
          throw new ApiError(400, 'O corpo JSON não é válido')
        }
        const result = await firewall.blockPort(payload.protocol, payload.port)
        sendJson(response, 200, result)
        return
      }

      const unblockMatch = url.pathname.match(/^\/api\/v1\/firewall\/block\/([^/]+)$/)
      if (request.method === 'DELETE' && unblockMatch) {
        assertLocalOrigin(request)
        let address
        try {
          address = decodeURIComponent(unblockMatch[1])
        } catch {
          throw new ApiError(400, 'O endereço IP não é válido')
        }
        const result = await firewall.unblockAddress(address, url.searchParams.get('direction') ?? 'outgoing')
        sendJson(response, 200, result)
        return
      }

      const unblockPortMatch = url.pathname.match(/^\/api\/v1\/firewall\/ports\/(tcp|udp)\/(\d+)$/i)
      if (request.method === 'DELETE' && unblockPortMatch) {
        assertLocalOrigin(request)
        const result = await firewall.unblockPort(unblockPortMatch[1], Number(unblockPortMatch[2]))
        sendJson(response, 200, result)
        return
      }

      sendJson(response, 404, { error: 'Endpoint não encontrado' })
    } catch (error) {
      const status = error instanceof ApiError
        ? error.status
        : Number.isInteger(error?.status) && error.status >= 400 && error.status < 600 ? error.status : 500
      if (status >= 500) console.error(error)
      sendJson(response, status, { error: status === 500 ? 'Erro interno ao processar a solicitação' : error.message })
    }
  })
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.API_PORT) || 3001
  const host = process.env.API_HOST || '127.0.0.1'
  const server = createApiServer()
  server.listen(port, host, () => {
    console.log(`Sentinela AI API disponível em http://${host}:${port}`)
  })
}

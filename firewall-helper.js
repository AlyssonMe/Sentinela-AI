#!/usr/bin/node
import { execFileSync } from 'node:child_process'
import { pathToFileURL } from 'node:url'
import { createFirewallOperations } from './firewall-operations.js'

const NFT_PATH = '/usr/sbin/nft'
const firewall = createFirewallOperations((args) => {
  try {
    const stdout = execFileSync(NFT_PATH, args, {
      encoding: 'utf8',
      timeout: 5000,
      maxBuffer: 256 * 1024,
      windowsHide: true,
    })
    return { exitCode: 0, stdout, stderr: '' }
  } catch (error) {
    return {
      exitCode: Number.isInteger(error.status) ? error.status : 1,
      stdout: error.stdout ?? '',
      stderr: error.stderr ?? error.message ?? '',
    }
  }
})

async function main() {
  const [action, ...parameters] = process.argv.slice(2)
  let result
  if (action === 'block' || action === 'unblock') {
    const [address, direction = 'outgoing', ...extra] = parameters
    if (extra.length) throw Object.assign(new Error('Ação inválida para o helper de firewall'), { status: 400 })
    result = action === 'block'
      ? await firewall.blockAddress(address, direction)
      : await firewall.unblockAddress(address, direction)
  } else if (action === 'block-port' || action === 'unblock-port') {
    const [protocol, port, ...extra] = parameters
    if (extra.length) throw Object.assign(new Error('Ação inválida para o helper de firewall'), { status: 400 })
    result = action === 'block-port'
      ? await firewall.blockPort(protocol, port)
      : await firewall.unblockPort(protocol, port)
  } else {
    throw Object.assign(new Error('Ação inválida para o helper de firewall'), { status: 400 })
  }
  process.stdout.write(`${JSON.stringify(result)}\n`)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    process.stderr.write(`${error.message || 'Falha ao executar a operação de firewall'}\n`)
    process.exitCode = error.status === 400 ? 2 : error.status === 404 ? 4 : error.status === 409 ? 5 : 1
  })
}

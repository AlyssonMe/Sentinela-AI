import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { createWebServer } from './web-server.js'

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  return `http://127.0.0.1:${server.address().port}`
}

async function close(server) {
  await new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve())
  })
}

test('serves static assets and falls back to the app entry point', async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'sentinela-web-'))
  await mkdir(path.join(directory, 'assets'))
  await writeFile(path.join(directory, 'index.html'), '<main>Sentinela</main>')
  await writeFile(path.join(directory, 'assets', 'app.js'), 'window.ready = true')
  const server = createWebServer({ distDirectory: directory })
  const baseUrl = await listen(server)

  try {
    const page = await fetch(`${baseUrl}/firewall/settings`)
    assert.equal(page.status, 200)
    assert.equal(await page.text(), '<main>Sentinela</main>')
    const asset = await fetch(`${baseUrl}/assets/app.js`)
    assert.equal(await asset.text(), 'window.ready = true')
    assert.equal((await fetch(`${baseUrl}/assets/missing.js`)).status, 404)
  } finally {
    await close(server)
    await rm(directory, { recursive: true, force: true })
  }
})

test('proxies API paths to the configured backend ports', async () => {
  const nodeApi = createServer((_request, response) => response.end('node-api'))
  const firewallApi = createServer((_request, response) => response.end('firewall-api'))
  const nodeUrl = await listen(nodeApi)
  const firewallUrl = await listen(firewallApi)
  const previousNodePort = process.env.NODE_API_PORT
  const previousFirewallPort = process.env.FIREWALL_API_PORT
  let server

  try {
    process.env.NODE_API_PORT = String(new URL(nodeUrl).port)
    process.env.FIREWALL_API_PORT = String(new URL(firewallUrl).port)
    server = createWebServer()
  } finally {
    if (previousNodePort === undefined) delete process.env.NODE_API_PORT
    else process.env.NODE_API_PORT = previousNodePort
    if (previousFirewallPort === undefined) delete process.env.FIREWALL_API_PORT
    else process.env.FIREWALL_API_PORT = previousFirewallPort
  }

  const baseUrl = await listen(server)
  try {
    assert.equal(await (await fetch(`${baseUrl}/api/v1/health`)).text(), 'node-api')
    assert.equal(await (await fetch(`${baseUrl}/api/iptables/rules`)).text(), 'firewall-api')
  } finally {
    await Promise.all([server, nodeApi, firewallApi].map(close))
  }
})

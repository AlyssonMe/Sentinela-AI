import { createReadStream } from 'node:fs'
import { stat } from 'node:fs/promises'
import { createServer, request as httpRequest } from 'node:http'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const defaultDistDirectory = fileURLToPath(new URL('../frontend/dist/', import.meta.url))
const contentTypes = {
  '.css': 'text/css; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.ico': 'image/x-icon',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
}
const hopByHopHeaders = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

function portFromEnvironment(name, fallback) {
  const raw = process.env[name]
  if (raw === undefined || raw === '') return fallback
  const port = Number(raw)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`${name} precisa ser uma porta entre 1 e 65535`)
  }
  return port
}

function sendText(response, status, message) {
  response.writeHead(status, { 'content-type': 'text/plain; charset=utf-8' })
  response.end(`${message}\n`)
}

function findApiTarget(pathname, targets) {
  return targets
    .slice()
    .sort((left, right) => right.prefix.length - left.prefix.length)
    .find(({ prefix }) => pathname === prefix || pathname.startsWith(`${prefix}/`))
}

function proxyRequest(request, response, target, url) {
  const headers = { ...request.headers }
  for (const header of hopByHopHeaders) delete headers[header]
  headers.host = `${target.host}:${target.port}`

  const proxy = httpRequest({
    hostname: target.host,
    port: target.port,
    path: `${url.pathname}${url.search}`,
    method: request.method,
    headers,
  }, (upstream) => {
    const responseHeaders = { ...upstream.headers }
    for (const header of hopByHopHeaders) delete responseHeaders[header]
    response.writeHead(upstream.statusCode || 502, responseHeaders)
    upstream.pipe(response)
  })

  proxy.on('error', (error) => {
    if (response.headersSent) response.destroy(error)
    else sendText(response, 502, 'API local indisponível')
  })
  request.on('aborted', () => proxy.destroy())
  request.pipe(proxy)
}

async function serveStatic(request, response, url, distDirectory) {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    sendText(response, 405, 'Método não permitido')
    return
  }

  let pathname
  try {
    pathname = decodeURIComponent(url.pathname)
  } catch {
    sendText(response, 400, 'Caminho inválido')
    return
  }
  if (pathname.includes('\0')) {
    sendText(response, 400, 'Caminho inválido')
    return
  }

  const root = path.resolve(distDirectory)
  let filePath = path.resolve(root, `.${pathname}`)
  if (filePath !== root && !filePath.startsWith(`${root}${path.sep}`)) {
    sendText(response, 404, 'Arquivo não encontrado')
    return
  }

  let fileInfo
  try {
    fileInfo = await stat(filePath)
    if (fileInfo.isDirectory()) {
      filePath = path.join(filePath, 'index.html')
      fileInfo = await stat(filePath)
    }
  } catch (error) {
    if (!['ENOENT', 'ENOTDIR'].includes(error.code)) throw error
    if (path.extname(pathname)) {
      sendText(response, 404, 'Arquivo não encontrado')
      return
    }
    filePath = path.join(root, 'index.html')
    try {
      fileInfo = await stat(filePath)
    } catch (indexError) {
      if (['ENOENT', 'ENOTDIR'].includes(indexError.code)) {
        sendText(response, 404, 'Build da interface não encontrado')
        return
      }
      throw indexError
    }
  }

  if (!fileInfo.isFile()) {
    sendText(response, 404, 'Arquivo não encontrado')
    return
  }

  response.writeHead(200, {
    'content-length': fileInfo.size,
    'content-type': contentTypes[path.extname(filePath).toLowerCase()] || 'application/octet-stream',
    'x-content-type-options': 'nosniff',
  })
  if (request.method === 'HEAD') {
    response.end()
    return
  }
  const stream = createReadStream(filePath)
  stream.on('error', (error) => {
    if (response.headersSent) response.destroy(error)
    else sendText(response, 500, 'Não foi possível ler o arquivo')
  })
  stream.pipe(response)
}

export function createWebServer({
  distDirectory = defaultDistDirectory,
  apiTargets = [
    { prefix: '/api/iptables', host: '127.0.0.1', port: portFromEnvironment('FIREWALL_API_PORT', 3002) },
    { prefix: '/api', host: '127.0.0.1', port: portFromEnvironment('NODE_API_PORT', 3001) },
  ],
} = {}) {
  return createServer((request, response) => {
    let url
    try {
      url = new URL(request.url || '/', 'http://127.0.0.1')
    } catch {
      sendText(response, 400, 'URL inválida')
      return
    }

    const apiTarget = findApiTarget(url.pathname, apiTargets)
    if (apiTarget) {
      proxyRequest(request, response, apiTarget, url)
      return
    }

    serveStatic(request, response, url, distDirectory).catch((error) => {
      console.error(error)
      if (response.headersSent) response.destroy(error)
      else sendText(response, 500, 'Falha ao servir a interface')
    })
  })
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const host = process.env.WEB_HOST || '127.0.0.1'
  const port = portFromEnvironment('WEB_PORT', 5173)
  createWebServer().listen(port, host, () => {
    console.log(`Sentinela AI disponível em http://${host}:${port}`)
  })
}

import { readdir, readFile, writeFile } from 'node:fs/promises'
import { join, extname } from 'node:path'
import { brotliCompressSync, gzipSync, constants } from 'node:zlib'

const root = process.argv[2]
if (!root) throw new Error('Specify the generated assets directory')
const extensions = new Set(['.js', '.mjs', '.css', '.html', '.json', '.svg', '.txt', '.xml'])
let files = 0, original = 0, compressed = 0
async function compress(dir) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) { await compress(path); continue }
    if (!entry.isFile() || !extensions.has(extname(entry.name))) continue
    const data = await readFile(path)
    const br = brotliCompressSync(data, { params: {
      [constants.BROTLI_PARAM_MODE]: constants.BROTLI_MODE_TEXT,
      [constants.BROTLI_PARAM_QUALITY]: 11,
      [constants.BROTLI_PARAM_SIZE_HINT]: data.length,
    } })
    await writeFile(path + '.br', br)
    await writeFile(path + '.gz', gzipSync(data, { level: 9 }))
    files++; original += data.length; compressed += br.length
  }
}
await compress(root)
console.log(`Precompressed ${files} text assets: ${original} bytes -> ${compressed} bytes Brotli (${Math.round(100 * (1 - compressed / Math.max(original, 1)))}% smaller).`)

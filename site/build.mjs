import { mkdir, readFile, writeFile, copyFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import { join } from 'node:path'

const require = createRequire(new URL('../ui/package.json', import.meta.url))
const { transform } = require('esbuild')
const source = fileURLToPath(new URL('.', import.meta.url))
const out = process.argv[2] || join(source, '../dist/pages')
await mkdir(join(out, 'assets'), { recursive: true })
await copyFile(join(source, 'index.html'), join(out, 'index.html'))
await copyFile(join(source, 'sitemap.xml'), join(out, 'sitemap.xml'))
await copyFile(join(source, '../docs/screenshots/ui-dashboard-light.png'), join(out, 'assets/dashboard.png'))
for (const extension of ['css', 'js']) {
  const { code } = await transform(await readFile(join(source, 'site.' + extension), 'utf8'), {loader:extension, minify:true, legalComments:'none', target:'es2020'})
  await writeFile(join(out, 'assets/site.' + extension), code)
}
await writeFile(join(out, '.nojekyll'), '')
console.log(`Built GitHub Pages site in ${out}`)

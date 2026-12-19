import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { generateClientJS, generateClientDTS } from '../scripts/gen-api-client.mjs'

const __dirname = dirname(fileURLToPath(import.meta.url))

test('generated API client matches gen-api-client.mjs output', () => {
  const read = (file) => readFileSync(resolve(__dirname, file), 'utf8').replace(/\r\n/g, '\n')
  const js = read('../src/api/client.js')
  const dts = read('../src/api/client.d.ts')
  assert.equal(js, generateClientJS())
  assert.equal(dts, generateClientDTS())
})

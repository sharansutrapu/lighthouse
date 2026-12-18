import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { generateClientJS, generateClientDTS } from '../scripts/gen-api-client.mjs'

const __dirname = dirname(fileURLToPath(import.meta.url))

test('generated API client matches gen-api-client.mjs output', () => {
  const js = readFileSync(resolve(__dirname, '../src/api/client.js'), 'utf8')
  const dts = readFileSync(resolve(__dirname, '../src/api/client.d.ts'), 'utf8')
  assert.equal(js, generateClientJS())
  assert.equal(dts, generateClientDTS())
})

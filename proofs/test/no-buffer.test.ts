// The proofs as a browser runs them: with no Buffer. Node's global is taken away before the client
// and keys/ load; then a verifier signs a stamp, the device proves for one profile, and a reader
// checks the proof, from its 256 bytes too; a facts proof, from its JSON; and a reports proof and a
// trust proof, from an index's lists.

import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

// To this client and keys/, Buffer is undefined. Node's internals and the dependencies still see
// it: Node loads the dependencies' Node builds, where a browser's bundler takes their browser builds.
const buffer = globalThis.Buffer
Object.defineProperty(globalThis, 'Buffer', { configurable: true, get: () => (/\(node:|at node:|\/node_modules\//.test(new Error().stack?.split('\n')[2] ?? '') ? buffer : undefined) })
const { hexToBytes } = await import('@noble/hashes/utils.js')
const { sha256 } = await import('@noble/hashes/sha2.js')
const { mainKey, packSignature, seedNumber, serviceKey, signBytes } = await import('@foundationforest/keys')
const {
  REPORTS_WIDTH,
  TRUST_WIDTH,
  buildList,
  checkFacts,
  checkReports,
  checkTrust,
  checkVerification,
  factsNumber,
  factsProofFromJson,
  factsProofToJson,
  fieldHash,
  newFact,
  proofBytes,
  proveFacts,
  proveReports,
  proveTrust,
  proveVerification,
  signStamp,
  signedBytes,
  stampNumberOf,
} = await import('../src/index.ts')

const here = dirname(fileURLToPath(import.meta.url))
const artifacts = { wasm: join(here, '../verification/setup/verification.wasm'), zkey: join(here, '../verification/setup/verification.zkey') }
const factsArtifacts = { wasm: join(here, '../facts/setup/facts.wasm'), zkey: join(here, '../facts/setup/facts.zkey') }
const setup = (c: string) => ({ wasm: join(here, `../${c}/setup/${c}.wasm`), zkey: join(here, `../${c}/setup/${c}.zkey`) })
const seed = hexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')
const NAME = 'verifier-a.example'
const LABEL = 'tutoring/seller'

// snarkjs keeps its BN254 curve, and the curve's worker threads, alive in a global of
// ffjavascript's: stopping them lets this file's process end, so every result is reported.
after(() => (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate())

test('with no Buffer: a verifier signs a stamp, the device proves, a reader checks', async () => {
  assert.equal(typeof Buffer, 'undefined')
  const stamp = signStamp(sha256(new TextEncoder().encode('forest stamp fixture: verifier A')), {
    stampNumber: stampNumberOf(seedNumber(seed), NAME),
    facts: fieldHash('forest example facts', 'verifier-a'),
    verifierName: NAME,
  })
  const r = await proveVerification({ seed, stamp, label: LABEL, artifacts })
  const main = await mainKey(seed, LABEL)
  assert.equal(r.address, main.address)
  const shown = { verifier: r.verifier, verifierName: NAME, label: LABEL, profile: main.address }
  assert.equal(await checkVerification({ ...shown, proof: r.proof }), true)
  assert.equal(await checkVerification({ ...shown, proof: proofBytes(r.proof) }), true, 'from its 256 bytes')
})

test('with no Buffer: a verifier signs a list of facts, the device shows one to a reader, the reader checks it from its JSON', async () => {
  assert.equal(typeof Buffer, 'undefined')
  const list = [newFact('given name', 'Ana'), newFact('nationality', 'ES')]
  const stamp = signStamp(sha256(new TextEncoder().encode('forest stamp fixture: verifier A')), {
    stampNumber: stampNumberOf(seedNumber(seed), NAME),
    facts: factsNumber(list),
    verifierName: NAME,
    factList: list,
  })
  const time = 1_791_072_000_000
  const made = await proveFacts({ seed, stamp, label: LABEL, show: [{ name: 'nationality', value: 'ES' }], time, to: 'a reader', artifacts: factsArtifacts })
  const json = JSON.parse(JSON.stringify(factsProofToJson(made)))
  const main = await mainKey(seed, LABEL)
  const expect = { verifier: stamp.verifier, verifierName: NAME, label: LABEL, profile: main.address, to: 'a reader', oldest: time }
  assert.equal(await checkFacts({ ...expect, proof: factsProofFromJson(json) }), true)
})

test("with no Buffer: an index signs its lists' roots, the device proves its reports and copies its numbers, a reader checks both", async () => {
  assert.equal(typeof Buffer, 'undefined')
  const index = serviceKey(sha256(new TextEncoder().encode('forest example index')))
  const time = 1_791_072_000_000
  const mine = (label: string) => mainKey(seed, label).then((k) => k.publicKey)
  const profile = await mainKey(seed, LABEL)

  const reports = buildList([{ profile: await mine('tutoring/buyer'), numbers: [2n] }], REPORTS_WIDTH)
  const labels = ['tutoring/seller', 'tutoring/buyer']
  const r = await proveReports({ seed, labels, list: reports, profileLabel: LABEL, artifacts: setup('reports') })
  const rSigned = { root: r.root, time, signature: packSignature(signBytes(index.scalar, signedBytes(r.root, time))), index: index.address, profile: profile.address }
  const slices = r.slices.map((s) => ({ ...s, proof: proofBytes(s.proof) }))
  assert.equal(await checkReports({ ...rSigned, slices, total: r.total, labels }), true)
  assert.equal(r.total, 2n)

  const trust = buildList([{ profile: await mine('tutoring/buyer'), numbers: [70n, 3n, 1n] }], TRUST_WIDTH)
  const t = await proveTrust({ seed, label: 'tutoring/buyer', list: trust, profileLabel: LABEL, artifacts: setup('trust') })
  const tSigned = { root: t.root, time, signature: packSignature(signBytes(index.scalar, signedBytes(t.root, time))), index: index.address, profile: profile.address }
  assert.equal(await checkTrust({ ...tSigned, proof: proofBytes(t.proof), label: 'tutoring/buyer', numbers: t.numbers }), true)
})

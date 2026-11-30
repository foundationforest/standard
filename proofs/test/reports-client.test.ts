// The reports client without the setup's files: the labels' number, what the client refuses before
// any proof is made, the input it gives the circuit, the constants the circuit shares with keys/,
// and the verification key it checks with. The proofs themselves are reports.test.ts's.

import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { poseidon2 } from 'poseidon-lite/poseidon2'
import { poseidon4 } from 'poseidon-lite/poseidon4'

import { BN254_R, keyScalar, mainKey, publicKeyOf, scopeOf, seedNumber } from '@foundationforest/keys'
import { DEPTH, REPORTS_LABELS, REPORTS_WIDTH, TRUST_WIDTH, buildList, keyNumber, labelsNumber, proveReports, reportsInput, type ListLeaf } from '../src/index.ts'
import { REPORTS_KEY } from '../src/reports-key.ts'

const here = dirname(fileURLToPath(import.meta.url))
const keysVectors = JSON.parse(readFileSync(join(here, '../../keys/test/vectors.json'), 'utf8'))
const seed = Uint8Array.from(Buffer.from(keysVectors.seed, 'hex'))

// Six labels, two of the person's profiles reported, among made-up profiles.
const labels = ['tutoring/seller', 'tutoring/buyer', 'cleaning/seller', 'cleaning/buyer', 'moving/seller', 'moving/buyer']
const field = () => BigInt('0x' + randomBytes(32).toString('hex')) % BN254_R
const madeUp: ListLeaf[] = Array.from({ length: 40 }, (_, i) => ({ profile: publicKeyOf(keyScalar(field())), numbers: [BigInt(i % 5)] }))
const leaves = [...madeUp, { profile: (await mainKey(seed, labels[1]!)).publicKey, numbers: [3n] }, { profile: (await mainKey(seed, labels[2]!)).publicKey, numbers: [2n] }]
const list = buildList(leaves, REPORTS_WIDTH)
const profileLabel = 'tutoring/new'
const artifacts = { wasm: '/nowhere.wasm', zkey: '/nowhere.zkey' }

test("a slice's labels as one number: Poseidon of their scopes, in order, then 0s", () => {
  assert.equal(REPORTS_LABELS, 4)
  assert.equal(labelsNumber(labels.slice(0, 4)), poseidon4(labels.slice(0, 4).map(scopeOf)))
  assert.equal(labelsNumber(labels.slice(4)), poseidon4([...labels.slice(4).map(scopeOf), 0n, 0n]))
  assert.notEqual(labelsNumber(['a', 'b']), labelsNumber(['b', 'a']), 'in order')
  assert.throws(() => labelsNumber([]), /one to 4/)
  assert.throws(() => labelsNumber(labels.slice(0, 5)), /one to 4/)
  assert.throws(() => labelsNumber(['a', 'a']), /twice/)
  assert.throws(() => labelsNumber(['\ud800']), /text/)
})

test("the circuit's input: each label's key from the seed, the leaf that answers for it, and only a listed key's reports", async () => {
  const { input, publicSignals } = reportsInput({ seed, labels: labels.slice(0, 4), list, profileLabel })
  const profile = await mainKey(seed, profileLabel)
  assert.deepEqual(publicSignals, [5n, labelsNumber(labels.slice(0, 4)), list.root, ...profile.publicKey], 'total, labels, root, profile x, profile y')
  assert.deepEqual(input.scopes, labels.slice(0, 4).map(scopeOf))
  const leafReports = input.leafReports as bigint[]
  assert.deepEqual([leafReports[1], leafReports[2]], [3n, 2n], 'the listed keys: their own leaves; the others, the leaf below, whose reports count 0')
  for (const [i, label] of labels.slice(0, 4).entries()) {
    const number = keyNumber((await mainKey(seed, label)).publicKey)
    const leafNumbers = input.leafNumbers as bigint[]
    const leafNexts = input.leafNexts as bigint[]
    assert.ok(leafNumbers[i]! <= number && number < leafNexts[i]!, `${label}: the leaf that answers for its key`)
  }
  assert.equal(input.profileScope, scopeOf(profileLabel))
  assert.ok((input.pathSiblings as bigint[][]).every((s) => s.length === DEPTH))

  // A slice of two: two blank slots, scope 0, each looked up with the key the seed gives at 0, and
  // counting 0.
  const two = reportsInput({ seed, labels: labels.slice(4), list, profileLabel })
  assert.deepEqual((two.input.scopes as bigint[]).slice(2), [0n, 0n])
  const blank = keyNumber(publicKeyOf(keyScalar(poseidon2([seedNumber(seed), 0n]))))
  assert.ok((two.input.leafNumbers as bigint[])[2]! <= blank && blank < (two.input.leafNexts as bigint[])[2]!)
  assert.equal(two.publicSignals[0], 0n)
})

test('the client refuses what the circuit would, before proving anything', async () => {
  const one = { seed, list, profileLabel }
  assert.throws(() => reportsInput({ ...one, labels: [] }), /one to 4/)
  assert.throws(() => reportsInput({ ...one, labels: labels.slice(0, 5) }), /one to 4/)
  assert.throws(() => reportsInput({ ...one, labels: ['a', 'a'] }), /twice/)
  assert.throws(() => reportsInput({ ...one, labels: ['a'], list: buildList([], TRUST_WIDTH) }), /reports list/)
  assert.throws(() => reportsInput({ ...one, labels: ['a'], seed: seed.subarray(1) }), /32 bytes/)
  await assert.rejects(proveReports({ ...one, labels: [], artifacts }), /at least one label/)
  await assert.rejects(proveReports({ ...one, labels: [...labels, labels[0]!], artifacts }), /twice/)
  await assert.rejects(proveReports({ ...one, labels, list: buildList([], TRUST_WIDTH), artifacts }), /reports list/)
})

test("the circuit's one constant is keys/'s Base8; it mixes no prefix; its main is four labels at depth 20", () => {
  const circuit = readFileSync(join(here, '../reports/reports.circom'), 'utf8')
  const [x, y] = publicKeyOf(1n)
  assert.ok(circuit.includes(`${x},\n        ${y}\n    ];`))
  assert.ok(!/PREFIX|forest\//.test(circuit), 'no prefix and no text: the scope carries its text')
  assert.ok(circuit.includes(`Reports(${REPORTS_LABELS}, ${DEPTH});`))
})

test("the verification key is the circuit setup's, value for value", () => {
  const committed = JSON.parse(readFileSync(join(here, '../reports/setup/verification-key.json'), 'utf8'))
  assert.deepEqual(REPORTS_KEY, committed)
  assert.equal(REPORTS_KEY.nPublic, 5)
})

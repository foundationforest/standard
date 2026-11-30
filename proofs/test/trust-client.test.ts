// The trust client without the setup's files: what the client refuses before any proof is made,
// the input it gives the circuit, the constants the circuit shares with keys/, and the verification
// key it checks with. The proofs themselves are trust.test.ts's.

import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { BN254_R, keyScalar, mainKey, publicKeyOf, scopeOf } from '@foundationforest/keys'
import { DEPTH, REPORTS_WIDTH, TRUST_WIDTH, buildList, keyNumber, proveTrust, trustInput, type ListLeaf } from '../src/index.ts'
import { TRUST_KEY } from '../src/trust-key.ts'

const here = dirname(fileURLToPath(import.meta.url))
const keysVectors = JSON.parse(readFileSync(join(here, '../../keys/test/vectors.json'), 'utf8'))
const seed = Uint8Array.from(Buffer.from(keysVectors.seed, 'hex'))

// The person's tutoring/buyer profile in an index's trust list, among made-up profiles.
const label = 'tutoring/buyer'
const profileLabel = 'tutoring/seller'
const field = () => BigInt('0x' + randomBytes(32).toString('hex')) % BN254_R
const madeUp: ListLeaf[] = Array.from({ length: 40 }, (_, i) => ({ profile: publicKeyOf(keyScalar(field())), numbers: [BigInt(i), 2n, 1n] }))
const list = buildList([...madeUp, { profile: (await mainKey(seed, label)).publicKey, numbers: [71n, 4n, 1n] }], TRUST_WIDTH)
const artifacts = { wasm: '/nowhere.wasm', zkey: '/nowhere.zkey' }

test("the circuit's input: the leaf with the key's own number, and the numbers it holds, copied", async () => {
  const { input, publicSignals } = trustInput({ seed, label, list, profileLabel })
  const profile = await mainKey(seed, profileLabel)
  assert.deepEqual(publicSignals, [71n, 4n, 1n, scopeOf(label), list.root, ...profile.publicKey], 'the numbers, scope, root, profile x, profile y')
  assert.equal(input.next, list.lookup((await mainKey(seed, label)).publicKey).leaf.next)
  assert.ok(input.next as bigint > keyNumber((await mainKey(seed, label)).publicKey))
  assert.equal(input.profileScope, scopeOf(profileLabel))
  assert.equal((input.pathSiblings as bigint[]).length, DEPTH)
})

test('the client refuses what the circuit would, before proving anything', async () => {
  const one = { seed, label, list, profileLabel }
  assert.throws(() => trustInput({ ...one, label: 'tutoring/other' }), /no leaf for tutoring\/other/, 'a profile the list does not hold')
  assert.throws(() => trustInput({ ...one, seed: randomBytes(32) }), /no leaf/, 'another seed')
  assert.throws(() => trustInput({ ...one, profileLabel: label }), /another profile/, 'the profile it copies from')
  assert.throws(() => trustInput({ ...one, list: buildList([], REPORTS_WIDTH) }), /trust list/)
  assert.throws(() => trustInput({ ...one, seed: seed.subarray(1) }), /32 bytes/)
  assert.throws(() => trustInput({ ...one, label: '\ud800' }), /text/)
  await assert.rejects(proveTrust({ ...one, profileLabel: label, artifacts }), /another profile/)
})

test("the circuit's one constant is keys/'s Base8; it mixes no prefix; its main is three numbers at depth 20", () => {
  const circuit = readFileSync(join(here, '../trust/trust.circom'), 'utf8')
  const [x, y] = publicKeyOf(1n)
  assert.ok(circuit.includes(`${x},\n        ${y}\n    ];`))
  assert.ok(!/PREFIX|forest\//.test(circuit), 'no prefix and no text: the scope carries its text')
  assert.ok(circuit.includes(`Trust(${TRUST_WIDTH}, ${DEPTH});`))
})

test("the verification key is the circuit setup's, value for value", () => {
  const committed = JSON.parse(readFileSync(join(here, '../trust/setup/verification-key.json'), 'utf8'))
  assert.deepEqual(TRUST_KEY, committed)
  assert.equal(TRUST_KEY.nPublic, 7)
})

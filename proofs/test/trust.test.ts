// The trust proof, end to end: an index's trust list of made-up profiles around keys/'s test
// person, the numbers its tutoring/buyer profile holds copied onto its tutoring/seller profile, and
// every way the proof must fail: someone else's profile, another label, a changed number, root or
// profile, and the profile it copies from. What the client refuses on its own is
// trust-client.test.ts's.
//
// They need the setup's files, committed in trust/setup/: `npm run fetch` checks their hashes first.
// A missing file fails; nothing skips.

import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { groth16 } from 'snarkjs'

import { BN254_R, keyScalar, mainKey, packSignature, publicKeyOf, scopeOf, seedNumber, serviceKey, signBytes } from '@foundationforest/keys'
import { BN254_P, DEPTH, TRUST_WIDTH, buildList, checkTrust, fromBytes32, proofBytes, proofFromBytes, proveTrust, signedBytes, toBytes32, trustInput, type ListLeaf } from '../src/index.ts'

// snarkjs keeps its BN254 curve, and the curve's worker threads, alive in a global of
// ffjavascript's: stopping them lets this file's process end, so every result is reported.
after(() => (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate())

const here = dirname(fileURLToPath(import.meta.url))
const artifacts = { wasm: join(here, '../trust/setup/trust.wasm'), zkey: join(here, '../trust/setup/trust.zkey') }
const keysVectors = JSON.parse(readFileSync(join(here, '../../keys/test/vectors.json'), 'utf8'))
const seed = Uint8Array.from(Buffer.from(keysVectors.seed, 'hex'))
const S = seedNumber(seed)
const otherSeed = randomBytes(32)

// The person's tutoring/buyer and cleaning/seller profiles in the list, the stranger's
// tutoring/buyer too, among made-up profiles.
const label = 'tutoring/buyer'
const profileLabel = 'tutoring/seller'
const leafOf = async (s: Uint8Array, l: string, numbers: bigint[]): Promise<ListLeaf> => ({ profile: (await mainKey(s, l)).publicKey, numbers })
const field = () => BigInt('0x' + randomBytes(32).toString('hex')) % BN254_R
const madeUp: ListLeaf[] = Array.from({ length: 60 }, (_, i) => ({ profile: publicKeyOf(keyScalar(field())), numbers: [BigInt(i), BigInt(i % 9), BigInt(i % 2)] }))
const theirs = await leafOf(otherSeed, label, [99n, 9n, 1n])
const leaves = [...madeUp, await leafOf(seed, label, [71n, 4n, 1n]), await leafOf(seed, 'cleaning/seller', [12n, 0n, 0n]), theirs]
const list = buildList(leaves, TRUST_WIDTH)

const sign = (key: { scalar: bigint }, root: bigint, at: bigint) => packSignature(signBytes(key.scalar, signedBytes(root, at)))
const indexKey = serviceKey(randomBytes(32))
const index = indexKey.address
const time = 1_791_072_000_000n
const signature = sign(indexKey, list.root, time)

const profile = await mainKey(seed, profileLabel)
const stranger = await mainKey(otherSeed, profileLabel)

// The proof, made once: the tests below only read it.
const made = await proveTrust({ seed, label, list, profileLabel, artifacts })
const shown = { proof: made.proof, label, numbers: made.numbers, root: made.root, profile: profile.address, index, time, signature }

test("the numbers the list holds for one of the person's profiles, copied onto another of theirs", async () => {
  assert.deepEqual(made.numbers, [71n, 4n, 1n])
  assert.equal(made.address, profile.address)
  assert.equal(await checkTrust(shown), true)
  assert.equal(await checkTrust({ ...shown, profile: profile.publicKey }), true, 'the profile as its key')
  assert.equal(await checkTrust({ ...shown, index: indexKey.publicKey }), true, 'the index as its key')
  assert.equal(await checkTrust({ ...shown, proof: proofBytes(made.proof) }), true, 'from its 256 bytes')
  const { pi_a, pi_b, pi_c } = made.proof
  assert.deepEqual(proofFromBytes(proofBytes(made.proof)), { pi_a, pi_b, pi_c })
})

test("someone else's profile fails: shown on theirs, or copied from theirs", async () => {
  assert.equal(await checkTrust({ ...shown, profile: stranger.address }), false, "shown on someone else's profile")
  // The stranger's leaf under the same label, with my seed: my seed gives another key there.
  const input = good()
  const found = list.lookup(theirs.profile)
  input.next = found.leaf.next
  input.numbers = found.leaf.numbers
  input.pathLength = found.path.length
  input.pathIndex = found.path.index
  input.pathSiblings = [...found.path.siblings, ...Array(DEPTH - found.path.siblings.length).fill(0n)]
  await refused(input)
  // My leaf and profile with the stranger's seed: neither key is theirs.
  const borrowed = good()
  borrowed.seed = seedNumber(otherSeed)
  await refused(borrowed)
})

test('another label, a changed number, root or profile fails', async () => {
  assert.equal(await checkTrust({ ...shown, label: 'cleaning/seller' }), false, 'another label, even one of mine in the list')
  for (let i = 0; i < TRUST_WIDTH; i++) {
    const numbers = [...made.numbers]
    numbers[i]! += 1n
    assert.equal(await checkTrust({ ...shown, numbers }), false, `number ${i} changed`)
  }
  assert.equal(await checkTrust({ ...shown, numbers: made.numbers.slice(0, 2) }), false, 'two numbers')
  assert.equal(await checkTrust({ ...shown, numbers: [71n + 2n ** 32n, 4n, 1n] }), false, 'a number out of range')
  const otherList = buildList([...leaves, { profile: publicKeyOf(keyScalar(field())), numbers: [1n, 1n, 1n] }], TRUST_WIDTH)
  assert.equal(await checkTrust({ ...shown, root: otherList.root, signature: sign(indexKey, otherList.root, time) }), false, 'another root, even one the index signed')
  assert.equal(await checkTrust({ ...shown, time: time + 1n }), false, 'a time the index did not sign')
  const flipped = signature.slice()
  flipped[40]! ^= 1
  assert.equal(await checkTrust({ ...shown, signature: flipped }), false, 'a changed signature')
  assert.equal(await checkTrust({ ...shown, index: serviceKey(randomBytes(32)).address }), false, 'a root this index did not sign')
  assert.equal(await checkTrust({ ...shown, profile: (await mainKey(seed, 'cleaning/seller')).address }), false, 'my other profile')
  assert.equal(await checkTrust({ ...shown, profile: (await mainKey(seed, label)).address }), false, 'the profile it copies from')
  for (let i = 0; i < 8; i++) {
    const bytes = proofBytes(made.proof)
    const plusModulus = bytes.slice()
    plusModulus.set(toBytes32(fromBytes32(bytes.subarray(i * 32, i * 32 + 32)) + BN254_P), i * 32)
    assert.equal(await checkTrust({ ...shown, proof: plusModulus }), false, `number ${i}, the modulus added`)
  }
})

// The circuit itself refuses: each case starts from a good input and breaks one thing, past the
// client's own checks.
const good = () => trustInput({ seed, label, list, profileLabel }).input as Record<string, any>
/** What circom's witness generator says when a constraint does not hold: there is nothing to prove. */
const refused = (input: Record<string, unknown>) => assert.rejects(groth16.fullProve(input, artifacts.wasm, artifacts.zkey), /Assert Failed/)

test('the circuit refuses changed numbers, another seed, a root of 0, and the profile it copies from', async () => {
  const numbers = good()
  numbers.numbers = [72n, 4n, 1n]
  await refused(numbers)
  const seedChanged = good()
  seedChanged.seed = S + 1n
  await refused(seedChanged)
  const zero = good()
  zero.root = 0n
  await refused(zero)
  const itself = good()
  const source = await mainKey(seed, label)
  itself.profileScope = scopeOf(label)
  itself.profileX = source.publicKey[0]
  itself.profileY = source.publicKey[1]
  await refused(itself)
})

test("the circuit refuses a main key that is not the prover's for its label", async () => {
  const otherLabel = good()
  otherLabel.profileScope = scopeOf('tutoring/other')
  await refused(otherLabel)
  const lent = good()
  lent.profileX = stranger.publicKey[0]
  lent.profileY = stranger.publicKey[1]
  await refused(lent)
})

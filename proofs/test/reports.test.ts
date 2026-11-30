// The reports proof, end to end: an index's reports list of made-up profiles around keys/'s test
// person, a whole list of six labels proved in two slices and shown on another profile of the
// person's own, and every way the proofs must fail: another seed, a label left out or walked twice,
// a reported profile shown as not in the list, a wrong total, a changed root or list of labels, and
// proofs lent to someone else's profile. The list, the labels' number and what the client refuses
// on its own are list.test.ts's and reports-client.test.ts's.
//
// They need the setup's files, committed in reports/setup/: `npm run fetch` checks their hashes
// first. A missing file fails; nothing skips.

import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { groth16 } from 'snarkjs'

import { BN254_R, type Point, keyScalar, mainKey, packSignature, publicKeyOf, scopeOf, seedNumber, serviceKey, signBytes } from '@foundationforest/keys'
import {
  BN254_P,
  DEPTH,
  REPORTS_WIDTH,
  buildList,
  checkReports,
  fromBytes32,
  keyNumber,
  proofBytes,
  proofFromBytes,
  proveReports,
  reportsInput,
  signedBytes,
  toBytes32,
  type ListLeaf,
} from '../src/index.ts'

// snarkjs keeps its BN254 curve, and the curve's worker threads, alive in a global of
// ffjavascript's: stopping them lets this file's process end, so every result is reported.
after(() => (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate())

const here = dirname(fileURLToPath(import.meta.url))
const artifacts = { wasm: join(here, '../reports/setup/reports.wasm'), zkey: join(here, '../reports/setup/reports.zkey') }
const keysVectors = JSON.parse(readFileSync(join(here, '../../keys/test/vectors.json'), 'utf8'))
const seed = Uint8Array.from(Buffer.from(keysVectors.seed, 'hex'))
const S = seedNumber(seed)

// Someone else, with their own seed.
const otherSeed = randomBytes(32)

// The reader's list of six labels. The person's tutoring/buyer has 3 reports and cleaning/seller 2;
// the stranger's cleaning/buyer has 9; made-up profiles have some.
const labels = ['tutoring/seller', 'tutoring/buyer', 'cleaning/seller', 'cleaning/buyer', 'moving/seller', 'moving/buyer']
const leafOf = async (s: Uint8Array, label: string, reports: bigint): Promise<ListLeaf> => ({ profile: (await mainKey(s, label)).publicKey, numbers: [reports] })
const field = () => BigInt('0x' + randomBytes(32).toString('hex')) % BN254_R
const madeUp = (n: number): ListLeaf[] => Array.from({ length: n }, (_, i) => ({ profile: publicKeyOf(keyScalar(field())), numbers: [BigInt(1 + (i % 6))] }))
const theirs = await leafOf(otherSeed, 'cleaning/buyer', 9n)
const mineByLabel = new Map(await Promise.all(labels.map(async (l) => [l, (await mainKey(seed, l)).publicKey] as const)))
const mineOf = (slot: number) => mineByLabel.get(labels[slot]!)!
const leaves = [...madeUp(97), await leafOf(seed, labels[1]!, 3n), await leafOf(seed, labels[2]!, 2n), theirs]
const list = buildList(leaves, REPORTS_WIDTH)

// The index signs the root with a time, with its key on Baby Jubjub.
const sign = (key: { scalar: bigint }, root: bigint, at: bigint) => packSignature(signBytes(key.scalar, signedBytes(root, at)))
const indexKey = serviceKey(randomBytes(32))
const index = indexKey.address
const time = 1_791_072_000_000n
const signature = sign(indexKey, list.root, time)

// The person shows the proofs on another profile of theirs. The stranger has a profile under the
// same label, from their own seed.
const profileLabel = 'tutoring/new'
const profile = await mainKey(seed, profileLabel)
const stranger = await mainKey(otherSeed, profileLabel)

// The whole list, proved once in two slices: the tests below only read it.
const made = await proveReports({ seed, labels, list, profileLabel, artifacts })
const shown = { slices: made.slices, total: made.total, root: made.root, profile: profile.address, index, time, signature, labels }

test("a whole list in slices of four: every label walked once, the person's reports added up, on the prover's own profile", async () => {
  assert.deepEqual(made.slices.map((s) => s.labels), [labels.slice(0, 4), labels.slice(4)])
  assert.deepEqual(made.slices.map((s) => s.total), [5n, 0n])
  assert.equal(made.total, 5n, "3 and 2: the stranger's 9 under one of the same labels is theirs")
  assert.equal(made.address, profile.address, 'the key of the profile it is shown on')
  assert.equal(await checkReports(shown), true)
  assert.equal(await checkReports({ ...shown, profile: profile.publicKey }), true, 'the profile as its key')
  assert.equal(await checkReports({ ...shown, index: indexKey.publicKey }), true, 'the index as its key')
  assert.equal(await checkReports({ ...shown, labels: [...labels].reverse() }), true, "the reader's list in any order")
  assert.equal(await checkReports({ ...shown, slices: [...made.slices].reverse() }), true, 'the slices in any order')
})

test('a label left out fails: from the slices, or from a proof that does not walk it', async () => {
  assert.equal(await checkReports({ ...shown, labels: [...labels, 'repairs/seller'] }), false, "a label on the reader's list no slice walks")
  assert.equal(await checkReports({ ...shown, slices: [made.slices[0]!], total: 5n }), false, 'a slice left out')
  // A proof made for three of the first four labels, shown as walking all four.
  const three = await proveReports({ seed, labels: [labels[0]!, labels[2]!, labels[3]!], list, profileLabel, artifacts })
  const claimed = { ...three.slices[0]!, labels: labels.slice(0, 4) }
  assert.equal(await checkReports({ ...shown, slices: [claimed, made.slices[1]!], total: 2n }), false, 'its labels number is not these labels')
  // The same proof, honest about its three labels: tutoring/buyer is walked by none.
  assert.equal(await checkReports({ ...shown, slices: [three.slices[0]!, made.slices[1]!], total: 2n }), false, 'tutoring/buyer left out')
})

test('a label walked twice, or one the reader did not ask for, fails', async () => {
  const again = await proveReports({ seed, labels: [labels[4]!, labels[1]!], list, profileLabel, artifacts })
  assert.equal(await checkReports({ ...shown, slices: [...made.slices, again.slices[0]!], total: 8n }), false, 'tutoring/buyer twice')
  assert.equal(await checkReports({ ...shown, labels: labels.slice(0, 5), total: 5n }), false, 'moving/buyer, which the reader did not ask for')
  assert.equal(await checkReports({ ...shown, labels: [...labels, labels[0]!] }), false, "a reader's list with a label twice")
})

test("a wrong total fails: the item's, or a slice's", async () => {
  assert.equal(await checkReports({ ...shown, total: 4n }), false, "the item's")
  assert.equal(await checkReports({ ...shown, total: 6n }), false, "the item's")
  const lower = [{ ...made.slices[0]!, total: 4n }, made.slices[1]!]
  assert.equal(await checkReports({ ...shown, slices: lower, total: 4n }), false, "a slice's, added up right")
  const out = [{ ...made.slices[0]!, total: 5n + 4n * 2n ** 32n }, made.slices[1]!]
  assert.equal(await checkReports({ ...shown, slices: out, total: 5n + 4n * 2n ** 32n }), false, "a slice's, out of range")
})

test('a changed root, time, signature or list of labels fails, and so does a slice from another root', async () => {
  const otherList = buildList([...leaves, ...madeUp(1)], REPORTS_WIDTH)
  const otherSigned = { root: otherList.root, signature: sign(indexKey, otherList.root, time) }
  assert.equal(await checkReports({ ...shown, ...otherSigned }), false, 'another root, even one the index signed')
  assert.equal(await checkReports({ ...shown, time: time + 1n }), false, 'a time the index did not sign')
  const flipped = signature.slice()
  flipped[40]! ^= 1
  assert.equal(await checkReports({ ...shown, signature: flipped }), false, 'a changed signature')
  assert.equal(await checkReports({ ...shown, signature: signature.subarray(1) }), false, 'not 64 bytes')
  const otherKey = serviceKey(randomBytes(32))
  assert.equal(await checkReports({ ...shown, index: otherKey.address }), false, 'a root this index did not sign')
  assert.equal(await checkReports({ ...shown, index: otherKey.address, signature: sign(otherKey, made.root, time) }), true, 'any index may sign a root; the reader picks whom to trust')

  const swapped = [{ ...made.slices[0]!, labels: [labels[1]!, labels[0]!, labels[2]!, labels[3]!] }, made.slices[1]!]
  assert.equal(await checkReports({ ...shown, slices: swapped }), false, "a slice's labels in another order")
  const renamed = [{ ...made.slices[0]!, labels: [...labels.slice(0, 3), 'repairs/seller'] }, made.slices[1]!]
  assert.equal(await checkReports({ ...shown, slices: renamed, labels: [...labels.slice(0, 3), 'repairs/seller', ...labels.slice(4)] }), false, 'another label in its place')

  const elsewhere = await proveReports({ seed, labels: labels.slice(4), list: otherList, profileLabel, artifacts })
  assert.equal(await checkReports({ ...shown, slices: [made.slices[0]!, elsewhere.slices[0]!] }), false, 'a slice made under another root')
})

test("the proofs land only on the prover's own profile: they cannot be lent", async () => {
  assert.equal(await checkReports({ ...shown, profile: stranger.address }), false, "someone else's profile")
  assert.equal(await checkReports({ ...shown, profile: (await mainKey(seed, labels[0]!)).address }), false, 'my other profile')
  // Straight to the circuit: my slice with the stranger's key has no witness. Only the seed that
  // gives both the slots' keys and the profile's key makes one.
  const lent = good()
  lent.profileX = stranger.publicKey[0]
  lent.profileY = stranger.publicKey[1]
  await refused(lent)
})

test('the 256 bytes a profile entry stores: the same proof back, and it checks from them', async () => {
  const slices = made.slices.map((s) => ({ ...s, proof: proofBytes(s.proof) }))
  const { pi_a, pi_b, pi_c } = made.slices[0]!.proof
  assert.deepEqual(proofFromBytes(slices[0]!.proof), { pi_a, pi_b, pi_c })
  assert.equal(await checkReports({ ...shown, slices }), true)
  for (let i = 0; i < 8; i++) {
    const bytes = slices[0]!.proof
    const flipped = bytes.slice()
    flipped[i * 32 + 31] ^= 1
    assert.equal(await checkReports({ ...shown, slices: [{ ...slices[0]!, proof: flipped }, slices[1]!] }), false, `number ${i}, a byte changed`)
    const plusModulus = bytes.slice()
    plusModulus.set(toBytes32(fromBytes32(bytes.subarray(i * 32, i * 32 + 32)) + BN254_P), i * 32)
    assert.equal(await checkReports({ ...shown, slices: [{ ...slices[0]!, proof: plusModulus }, slices[1]!] }), false, `number ${i}, the modulus added`)
  }
})

// The circuit itself refuses: each case starts from a good input and breaks one thing, past the
// client's own checks.
const good = () => reportsInput({ seed, labels: labels.slice(0, 4), list, profileLabel }).input as Record<string, any>
/** What circom's witness generator says when a constraint does not hold: there is nothing to prove. */
const refused = (input: Record<string, unknown>) => assert.rejects(groth16.fullProve(input, artifacts.wasm, artifacts.zkey), /Assert Failed/)
/** A slot's leaf and path set to the leaf that answers for this key. */
function setLeaf(input: Record<string, any>, slot: number, profile: Point) {
  const found = list.lookup(profile)
  input.leafNumbers[slot] = found.leaf.number
  input.leafNexts[slot] = found.leaf.next
  input.leafReports[slot] = found.leaf.numbers[0]
  input.pathLengths[slot] = found.path.length
  input.pathIndices[slot] = found.path.index
  input.pathSiblings[slot] = [...found.path.siblings, ...Array(DEPTH - found.path.siblings.length).fill(0n)]
}

test("the circuit refuses another seed's number", async () => {
  const input = good()
  input.seed = S + 1n
  await refused(input)
})

test('the circuit refuses a reported profile shown as not in the list: the leaf below it does not answer for it', async () => {
  // tutoring/buyer, or cleaning/seller if tutoring/buyer's leaf is the lowest: the leaf just below
  // the reported profile's has its number as next, not above it.
  const input = good()
  const numbers = leaves.map((l) => keyNumber(l.profile))
  const slot = [1, 2].find((i) => numbers.some((n) => n < keyNumber(mineOf(i))))!
  const mine = keyNumber(mineOf(slot))
  assert.equal(input.leafNumbers[slot], mine, 'listed, with its own leaf')
  const below = leaves.reduce((best, l) => (keyNumber(l.profile) < mine && (best === undefined || keyNumber(l.profile) > keyNumber(best.profile)) ? l : best), undefined as ListLeaf | undefined)!
  setLeaf(input, slot, below.profile)
  assert.equal(input.leafNexts[slot], mine)
  await refused(input)
})

test('the circuit refuses a label left out of the labels it says it walked', async () => {
  const input = good()
  input.scopes[1] = 0n
  await refused(input)
})

test("the circuit refuses someone else's leaf in a slot", async () => {
  // The stranger's cleaning/buyer leaf, with its path: my seed gives another key for that label,
  // which another leaf answers for. Were theirs the one just below mine, by chance, it would answer
  // for mine, rightly: then any other leaf stands in for it.
  const input = good()
  const answers = input.leafNumbers[3]
  const other = [theirs, ...leaves].find((l) => keyNumber(l.profile) !== answers)!
  setLeaf(input, 3, other.profile)
  await refused(input)
})

test("the circuit refuses a main key that is not the prover's for its label, and a root of 0", async () => {
  const otherLabel = good()
  otherLabel.profileScope = scopeOf('tutoring/other')
  await refused(otherLabel)
  const zero = good()
  zero.root = 0n
  await refused(zero)
})

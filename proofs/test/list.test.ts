// The lists an index publishes, without the setups' files: their shape, the leaf that answers for
// a key in the list and for one that is not, what buildList refuses, and what an index signs. The
// proofs that read them are reports.test.ts's and trust.test.ts's.

import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { test } from 'node:test'

import { Group } from '@semaphore-protocol/group'
import { poseidon3 } from 'poseidon-lite/poseidon3'
import { poseidon5 } from 'poseidon-lite/poseidon5'

import { BN254_R, checkBytes, keyScalar, packSignature, publicKeyOf, serviceKey, signBytes } from '@foundationforest/keys'
import { BOUND, DEPTH, END, REPORTS_WIDTH, TRUST_WIDTH, buildList, keyNumber, leafHash, signedBytes, type ListLeaf } from '../src/index.ts'

const field = () => BigInt('0x' + randomBytes(32).toString('hex')) % BN254_R
const key = () => publicKeyOf(keyScalar(field()))
const leaves: ListLeaf[] = Array.from({ length: 50 }, (_, i) => ({ profile: key(), numbers: [BigInt(i)] }))
const list = buildList(leaves, REPORTS_WIDTH)
const sorted = leaves.map((l) => keyNumber(l.profile)).sort((a, b) => (a < b ? -1 : 1))

test("a key's number is the lowest 252 bits of its x", () => {
  const k = key()
  assert.equal(keyNumber(k), k[0] % 2n ** 252n)
  assert.equal(END, 2n ** 252n)
})

test('a list is sorted by key number, its first leaf below every key and its last next above, each leaf Poseidon(number, next, numbers)', () => {
  const hashes = [0n, ...sorted].map((number, i, all) => {
    const numbers = i === 0 ? [0n] : leaves.find((l) => keyNumber(l.profile) === number)!.numbers
    return poseidon3([number, all[i + 1] ?? END, ...numbers])
  })
  assert.equal(list.root, new Group(hashes).root, "Semaphore's tree over the leaves, the first leaf first")
  assert.equal(buildList([...leaves].reverse(), REPORTS_WIDTH).root, list.root, 'the order the index publishes them in does not matter')
  assert.equal(leafHash({ number: 1n, next: 2n, numbers: [3n, 4n, 5n] }), poseidon5([1n, 2n, 3n, 4n, 5n]), 'a trust list leaf: five inputs')
  assert.equal(buildList([], TRUST_WIDTH).root, poseidon5([0n, END, 0n, 0n, 0n]), 'an empty list: its first leaf alone')
})

test('the leaf that answers for a key: its own, or the one just below it, whose next is above', () => {
  for (const [i, leaf] of leaves.entries()) {
    const found = list.lookup(leaf.profile)
    assert.equal(found.listed, true)
    assert.equal(found.leaf.number, keyNumber(leaf.profile))
    assert.deepEqual(found.leaf.numbers, [BigInt(i)])
    assert.equal(found.leaf.next, sorted[sorted.indexOf(found.leaf.number) + 1] ?? END)
  }
  for (let i = 0; i < 50; i++) {
    const k = key()
    const found = list.lookup(k)
    assert.equal(found.listed, false)
    assert.ok(found.leaf.number < keyNumber(k) && keyNumber(k) < found.leaf.next, 'below, and its next above')
    assert.ok(found.path.length <= DEPTH && found.path.siblings.length === found.path.length)
  }
})

test('buildList refuses a width no circuit reads, a leaf of another width, a number out of range, a field out of range, and two leaves for one key number', () => {
  const one = leaves[0]!
  assert.throws(() => buildList([], 2), /1 or 3 numbers/)
  assert.throws(() => buildList([one], TRUST_WIDTH), /3 numbers/)
  assert.throws(() => buildList([{ ...one, numbers: [BOUND] }], REPORTS_WIDTH), /0 to 2\^32 - 1/)
  assert.throws(() => buildList([{ ...one, numbers: [-1n] }], REPORTS_WIDTH), /0 to 2\^32 - 1/)
  assert.throws(() => buildList([{ ...one, numbers: [1 as unknown as bigint] }], REPORTS_WIDTH), /0 to 2\^32 - 1/)
  assert.throws(() => buildList([{ ...one, profile: [BN254_R, one.profile[1]] }], REPORTS_WIDTH), /field element/)
  assert.throws(() => buildList([one, { ...one, numbers: [7n] }], REPORTS_WIDTH), /two leaves/)
  // Another x with the same lowest 252 bits: the same number. It keeps x's lowest 252 bits and adds
  // 2^252 only when x is below 2^252, so it is always another x and always in the field.
  const low = one.profile[0] % 2n ** 252n
  const sameNumber = low === one.profile[0] ? low + 2n ** 252n : low
  assert.ok(sameNumber !== one.profile[0] && sameNumber < BN254_R && keyNumber([sameNumber, 0n]) === keyNumber(one.profile))
  assert.throws(() => buildList([one, { profile: [sameNumber, one.profile[1]], numbers: [7n] }], REPORTS_WIDTH), /two leaves/)
  assert.throws(() => buildList([{ profile: [0n, 1n], numbers: [7n] }], REPORTS_WIDTH), /two leaves/, "number 0 is the first leaf's")
})

test('an index signs the canonical JSON of { root, time }, the root in decimal text, and nothing else', () => {
  const indexKey = serviceKey(randomBytes(32))
  const time = 1_791_072_000_000n
  const bytes = signedBytes(list.root, time)
  assert.equal(new TextDecoder().decode(bytes), `{"root":"${list.root}","time":${time}}`)
  assert.deepEqual(signedBytes(list.root, Number(time)), bytes, 'the time as a number or a bigint')
  const signature = signBytes(indexKey.scalar, bytes)
  assert.ok(checkBytes(indexKey.address, bytes, signature), "signed as an entry is: keys/'s signBytes")
  assert.equal(packSignature(signature).length, 64)
  assert.throws(() => signedBytes(BN254_R, time), /field element/)
  for (const bad of [-1, 1.5, 2 ** 53, 2n ** 53n]) assert.throws(() => signedBytes(list.root, bad), /whole ms/, String(bad))
})

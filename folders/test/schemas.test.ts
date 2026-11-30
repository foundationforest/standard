// The profile entry's schema (schemas/profile.json), checked with a standard JSON Schema validator:
// the example and the bodies the other tests write fit it; each of its rules still refuses what it
// refused; the example is a body a profile entry can carry. A listing's and a review's body is the
// market's, so the standard has no schema for them. The example's proofs are checked with their own
// proof checks (proofs/), for the profile's own address.

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { after, describe, test } from 'node:test'
import { Ajv2020 } from 'ajv/dist/2020.js'
import formats from 'ajv-formats'
import { accessKey, isEvmAddress, mainKey, payAddresses, pointOf, serviceKey } from '@foundationforest/keys'
import { checkReports, checkTrust, checkVerification } from '@foundationforest/proofs'
import { checkValue } from '../src/canonical.ts'
import { checkProfileBody } from '../src/profile.ts'
import { proofsOf, reportsCheck, trustCheck, verificationCheck } from '../src/proofs.ts'
import { checkEntry, decodeEntry, encodeEntry } from '../src/entry.ts'
import { entry } from '../src/write.ts'
import { SEED, T0, access, aliceOpening, alice, aliceBuyer, listed, profileBody } from './fixtures.ts'

// snarkjs keeps its BN254 curve, and the curve's worker threads, alive in a global of
// ffjavascript's: stopping them lets this file's process end, so every result is reported.
after(() => (globalThis as { curve_bn128?: { terminate(): Promise<void> } }).curve_bn128?.terminate())

const read = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'))
const KINDS = ['profile'] as const
type Kind = (typeof KINDS)[number]
const PATHS: { [kind in Kind]: string } = { profile: 'profile' }

const ajv = new Ajv2020({ strict: true, allErrors: true })
formats.default(ajv)
const validators = Object.fromEntries(KINDS.map((kind) => [kind, ajv.compile(read(`../schemas/${kind}.json`))]))
const fits = (kind: Kind, body: unknown) => validators[kind]!(body) === true
const example = (kind: Kind): { [key: string]: any } => read(`../schemas/examples/${kind}.json`)

/** The example with one field set (or removed, with undefined) at a path of keys. */
function edit(kind: Kind, path: Array<string | number>, value: unknown): { [key: string]: any } {
  const body = example(kind)
  let at: any = body
  for (const key of path.slice(0, -1)) at = at[key] ??= {}
  const last = path[path.length - 1]!
  if (value === undefined) delete at[last]
  else at[last] = value
  return body
}

/** Where each kind of proof sits in the example profile entry. */
const at = (circuit: string) => example('profile').proofs.findIndex((p: { circuit: string }) => p.circuit === circuit)

describe('schemas', () => {
  test('the example fits its schema, and so do the bodies the other tests write', () => {
    for (const kind of KINDS) assert.ok(fits(kind, example(kind)), `${kind}: ${ajv.errorsText(validators[kind]!.errors)}`)
    assert.ok(fits('profile', profileBody('maths', { keys: [listed(['read-inbox', 'write'])] })))
    const pinned = read('./vectors.json')
    assert.ok(fits('profile', JSON.parse(pinned.profileEntry.wire).body), 'the profile entry the test vectors pin')
    assert.ok(fits('profile', JSON.parse(pinned.profilesFolder.profileEntry.wire).body), 'and the Profiles folder’s')
  })

  test('the example is a body a profile entry carries: it signs, travels and checks, and a host reads its fields', () => {
    for (const kind of KINDS) {
      const body = example(kind)
      checkValue(example(kind))
      checkProfileBody(body)
      assert.deepEqual(decodeEntry(encodeEntry(entry(alice, PATHS[kind], body, T0))).entry.body, body)
    }
  })

  test('the profile entry stays open: a field nobody defined is not refused', () => {
    for (const kind of KINDS) assert.ok(fits(kind, { ...example(kind), anythingElse: 1 }), kind)
  })

  test('the required fields: hosts, and market and role together; the Profiles folder’s holds only hosts', async () => {
    assert.ok(!fits('profile', edit('profile', ['hosts'], undefined)), 'hosts')
    for (const field of ['market', 'role']) assert.ok(!fits('profile', edit('profile', [field], undefined)), `${field} without the other`)
    assert.ok(fits('profile', { market: 'tutoring', role: 'seller', hosts: ['https://host-a.example'] }), 'a profile entry can be its market, role and hosts alone')
    assert.ok(fits('profile', { hosts: ['https://host-a.example'] }), 'the Profiles folder’s, with no market')
    assert.equal(read('./vectors.json').profilesFolder.profile, (await mainKey(SEED, '')).address)
  })

  test('a label that is no market’s: any text, never beside market and role', () => {
    const own = { label: 'x', hosts: ['https://host-a.example'] }
    assert.ok(fits('profile', own), 'a profile entry can be its label and hosts alone')
    for (const label of ['x', 'two words', 'a/b', 'x'.repeat(128)]) assert.ok(fits('profile', { ...own, label }), label)
    for (const label of ['', 'x'.repeat(129), 7, null]) assert.ok(!fits('profile', { ...own, label }), String(label))
    assert.ok(!fits('profile', { ...example('profile'), label: 'x' }), 'beside market and role')
    assert.ok(!fits('profile', { ...own, market: 'tutoring' }), 'beside market')
    assert.ok(!fits('profile', { ...own, role: 'seller' }), 'beside role')
    checkProfileBody(own)
  })

  test('hosts: 1 to 8 distinct origins', () => {
    for (const hosts of [['https://a.example', 'https://b.example:8443'], ['http://127.0.0.1:8080']]) assert.ok(fits('profile', edit('profile', ['hosts'], hosts)), hosts.join())
    for (const hosts of [[], ['https://a.example', 'https://a.example'], ['http://a.example'], ['https://a.example/x'], ['HTTPS://A.EXAMPLE'], Array.from({ length: 9 }, (_, i) => `https://h${i}.example`)]) {
      assert.ok(!fits('profile', edit('profile', ['hosts'], hosts)), hosts.join())
    }
  })

  test('a role is any text: which roles exist is the market’s', () => {
    for (const role of ['seller', 'buyer', 'peer', 'driver', 'x']) assert.ok(fits('profile', edit('profile', ['role'], role)), role)
    for (const role of [7, null, 'x'.repeat(65)]) assert.ok(!fits('profile', edit('profile', ['role'], role)), String(role))
  })

  test('a profile’s pay is keys/’s payAddresses for its label, on any of its chains, unsigned: its Solana address in base58, its EVM address in EIP-55', async () => {
    const pay = example('profile').pay
    assert.deepEqual(pay, await payAddresses(SEED, 'tutoring/seller'))
    assert.equal(isEvmAddress(pay.evm), true)
    assert.ok(fits('profile', edit('profile', ['pay'], undefined)), 'optional')
    assert.ok(fits('profile', edit('profile', ['pay', 'bitcoin'], 'bc1q…')), 'a chain a reader does not know is ignored, not refused')
    assert.ok(!fits('profile', edit('profile', ['pay'], pay.solana)), 'not one address: an object of them')
    for (const chain of ['solana', 'evm']) assert.ok(fits('profile', edit('profile', ['pay', chain], undefined)), `one chain is enough: no ${chain}`)
    for (const bad of ['x', alice.address.replace(/^./, '0'), 'I'.repeat(44), 'a'.repeat(45), 7]) assert.ok(!fits('profile', edit('profile', ['pay', 'solana'], bad)), String(bad))
    for (const bad of [pay.evm.slice(2), pay.evm.slice(0, -1), pay.evm + '0', '0x' + 'g'.repeat(40), 7]) assert.ok(!fits('profile', edit('profile', ['pay', 'evm'], bad)), String(bad))
    assert.equal(isEvmAddress(pay.evm.toLowerCase()), false, 'the schema takes any case; the one spelling is keys/’s isEvmAddress')
  })

  test('a profile’s openKey is its main key’s opening half, an age post-quantum hybrid key', async () => {
    assert.equal(example('profile').openKey, aliceOpening.openKey, 'the example profile entry’s')
    assert.ok(fits('profile', edit('profile', ['openKey'], undefined)), 'optional: without it, the folder takes no inbox entries')
    for (const bad of ['age1pq1' + 'q'.repeat(60), alice.address, 'AGE1' + 'Q'.repeat(58), 'age1' + 'b'.repeat(58)]) assert.ok(!fits('profile', edit('profile', ['openKey'], bad)), bad)
  })

  test('a profile’s keys: each its address, what it can do, its open key when it can read and has not ended, and when it ended', async () => {
    const ended = await accessKey(new Uint8Array(64).fill(0x2f))
    assert.deepEqual(
      example('profile').keys,
      [{ key: access.address, open: access.openKey, can: ['read', 'write'] }, { key: ended.address, can: ['read', 'write'], until: 1_790_812_800_000 }],
      'keys/’s access key, and one that ended (scripts/example-profile.ts)',
    )
    assert.ok(example('profile').keys[1].until <= T0, 'it ended at or before the time the example is signed at')
    assert.ok(fits('profile', edit('profile', ['keys'], undefined)), 'optional')
    for (const can of [['write'], ['message'], [], ['write', 'pay']]) assert.ok(fits('profile', edit('profile', ['keys'], [{ key: access.address, can }])), can.join())
    for (const can of [['read'], ['read-inbox', 'write']]) {
      assert.ok(!fits('profile', edit('profile', ['keys'], [{ key: access.address, can }])), `${can.join()}, with no open key`)
      assert.ok(fits('profile', edit('profile', ['keys'], [listed(can)])), `${can.join()}, with its open key`)
    }
    for (const bad of [{ key: 'x', can: [] }, { can: [] }, { key: access.address }, { key: access.address, can: 'write' }, { key: access.address, open: 'x', can: ['write'] }]) {
      assert.ok(!fits('profile', edit('profile', ['keys'], [bad])), JSON.stringify(bad))
    }
    for (const until of [0, 2 ** 53 - 1]) assert.ok(fits('profile', edit('profile', ['keys'], [{ key: access.address, can: ['write'], until }])), `until ${until}`)
    for (const until of [-1, 1.5, 2 ** 53, '5']) assert.ok(!fits('profile', edit('profile', ['keys'], [{ key: access.address, can: ['write'], until }])), `until ${JSON.stringify(until)}`)
    assert.ok(fits('profile', edit('profile', ['keys'], [{ key: access.address, can: ['read', 'read-inbox'], until: 5 }])), 'ended, it needs no open key')
    assert.ok(fits('profile', edit('profile', ['keys'], [{ key: access.address, can: ['write'], limit: 5 }])), 'a field nobody defined: not refused, and the key counts for nothing')
  })

  test('a profile entry may carry files too, each exactly { sha256, type, size }', () => {
    const file = { sha256: 'a'.repeat(64), type: 'image/jpeg', size: 2000 }
    assert.ok(fits('profile', edit('profile', ['files'], [file])))
    for (const bad of [[{ ...file, sha256: 'A'.repeat(64) }], [{ ...file, type: 'Image/JPEG' }], [{ ...file, size: -1 }], [{ ...file, width: 3 }], file]) assert.ok(!fits('profile', edit('profile', ['files'], bad)), JSON.stringify(bad))
  })

  test('a profile’s proofs: up to four; another circuit’s fields are its own', () => {
    const one = example('profile').proofs[at('trust')]
    const proofs = (...items: unknown[]) => edit('profile', ['proofs'], items)
    assert.ok(fits('profile', edit('profile', ['proofs'], undefined)), 'optional')
    assert.ok(fits('profile', proofs(one, one, one, one)))
    assert.ok(!fits('profile', proofs(one, one, one, one, one)))
    const later = { circuit: 'kyc-age', over: 18, anything: { at: ['all'] } }
    assert.ok(fits('profile', proofs(later, one)), 'a circuit nobody defined yet is not refused, so an older app ignores it')
    assert.ok(checkEntry(entry(alice, 'profile', proofs(later, one), T0)), 'and a profile entry carries it')
    assert.deepEqual(proofsOf(proofs(later, one, 'x', null)).map((p) => p.circuit), ['kyc-age', 'trust'], 'what proofsOf hands on')
    for (const circuit of [undefined, '', 'Trust', '1x', 'x_y', 'x'.repeat(33), 7]) {
      assert.ok(!fits('profile', proofs({ ...later, circuit })), String(circuit))
    }
  })

  // The index's key, root, time and signature, as a trust proof and a reports item carry them.
  const signedBad = (shown: { [field: string]: any }) => ({
    index: ['x', alice.address.replace(/^./, '0'), 'I'.repeat(44)],
    root: [shown.root.toUpperCase(), shown.root.slice(1), '0x' + shown.root.slice(2), BigInt('0x' + shown.root).toString()],
    time: [-1, 1.5, 2 ** 53, '1790812800000'],
    signature: [shown.signature.slice(1), shown.signature + 'A', shown.signature.replace(/^./, '+'), shown.signature + '=='],
  })

  test('the example’s trust proof holds for the profile’s address, as checkTrust takes it; each field keeps its shape', async () => {
    const i = at('trust')
    const shown = example('profile').proofs[i]
    const set = (field: string, value: unknown) => edit('profile', ['proofs', i, field], value)
    assert.equal(shown.index, serviceKey(new Uint8Array(32).fill(0x2d)).address, 'the example index’s key (scripts/example-profile.ts)')
    const check = trustCheck(shown, alice.address)!
    assert.equal(await checkTrust(check), true)
    assert.equal(await checkTrust({ ...check, profile: aliceBuyer.address }), false, 'nor on the profile it copies from')
    assert.equal(await checkTrust({ ...check, label: 'cleaning/seller' }), false, 'nor from another label')
    assert.equal(await checkTrust({ ...check, numbers: [check.numbers[0]! + 1n, ...check.numbers.slice(1)] }), false, 'nor with another number')
    assert.equal(trustCheck({ ...shown, root: 'x' }, alice.address), null)
    assert.equal(trustCheck({ ...shown, numbers: [1, -1, 1] }, alice.address), null)

    for (const field of ['index', 'root', 'time', 'signature', 'label', 'numbers', 'proof']) assert.ok(!fits('profile', set(field, undefined)), field)
    assert.ok(!fits('profile', set('extra', 1)), 'a trust proof carries nothing its proof check does not take')
    assert.ok(!fits('profile', set('score', 87)), 'the score a proof once showed, too')
    const bad: { [field: string]: unknown[] } = {
      ...signedBad(shown),
      label: ['', 'x'.repeat(129), 1],
      numbers: [[1, 2], [1, 2, 3, 4], [1, 2, -1], [1, 2, 2 ** 32], [1, 2, 8.7], [1, 2, '3'], 3],
      proof: [shown.proof.slice(1), shown.proof + 'A', shown.proof.replace(/^./, '/')],
    }
    for (const [field, values] of Object.entries(bad)) {
      for (const value of values) assert.ok(!fits('profile', set(field, value)), `${field} ${JSON.stringify(value)}`)
    }
    assert.ok(fits('profile', set('numbers', [0, 2 ** 32 - 1, 0])), 'the largest number')
    assert.ok(fits('profile', set('time', 2 ** 53 - 1)), 'the latest time')
  })

  test('the example’s reports item holds for the profile’s address and the reader’s list, as checkReports takes it; each field keeps its shape', async () => {
    const i = at('reports')
    const shown = example('profile').proofs[i]
    const set = (field: string, value: unknown) => edit('profile', ['proofs', i, field], value)
    const setSlice = (field: string, value: unknown) => edit('profile', ['proofs', i, 'slices', 0, field], value)
    const labels = ['tutoring/seller', 'tutoring/buyer', 'cleaning/seller', 'cleaning/buyer', 'moving/seller', 'moving/buyer']
    assert.deepEqual(shown.slices.map((s: { labels: string[] }) => s.labels), [labels.slice(0, 4), labels.slice(4)], 'two slices (scripts/example-profile.ts)')
    const check = reportsCheck(shown, alice.address)!
    assert.equal(await checkReports({ ...check, labels }), true)
    assert.equal(await checkReports({ ...check, labels, profile: aliceBuyer.address }), false, 'nor on another profile')
    assert.equal(await checkReports({ ...check, labels: labels.slice(0, 5) }), false, 'nor for a reader whose list is other')
    assert.equal(await checkReports({ ...check, labels, total: check.total + 1n }), false, 'nor with another total')
    assert.equal(reportsCheck({ ...shown, slices: [] }, alice.address), null)
    assert.equal(reportsCheck({ ...shown, slices: [{ ...shown.slices[0], labels: [1] }] }, alice.address), null)

    for (const field of ['index', 'root', 'time', 'signature', 'total', 'slices']) assert.ok(!fits('profile', set(field, undefined)), field)
    for (const field of ['labels', 'total', 'proof']) assert.ok(!fits('profile', setSlice(field, undefined)), `a slice's ${field}`)
    assert.ok(!fits('profile', set('extra', 1)), 'a reports item carries nothing its proof check does not take')
    assert.ok(!fits('profile', setSlice('extra', 1)), 'nor does a slice')
    const bad: { [field: string]: unknown[] } = {
      ...signedBad(shown),
      total: [-1, 2 ** 53, 8.7, '3'],
      slices: [[], shown.slices[0]],
    }
    for (const [field, values] of Object.entries(bad)) {
      for (const value of values) assert.ok(!fits('profile', set(field, value)), `${field} ${JSON.stringify(value)}`)
    }
    const badSlice: { [field: string]: unknown[] } = {
      labels: [[], ['a', 'b', 'c', 'd', 'e'], ['a', 'a'], [''], ['x'.repeat(129)], [1], 'a'],
      total: [-1, 4 * (2 ** 32 - 1) + 1, 8.7, '3'],
      proof: [shown.slices[0].proof.slice(1), shown.slices[0].proof + 'A', shown.slices[0].proof.replace(/^./, '/')],
    }
    for (const [field, values] of Object.entries(badSlice)) {
      for (const value of values) assert.ok(!fits('profile', setSlice(field, value)), `a slice's ${field} ${JSON.stringify(value)}`)
    }
    const many = Array.from({ length: 50 }, () => shown.slices[0])
    assert.ok(fits('profile', set('slices', many)), 'as many slices as a list takes: fifty, for two hundred labels')
  })

  test('the example’s verification holds for the profile’s address, as checkVerification takes it; each field keeps its shape', async () => {
    const i = at('verification')
    const shown = example('profile').proofs[i]
    const set = (field: string, value: unknown) => edit('profile', ['proofs', i, field], value)
    assert.equal(`${example('profile').market}/${example('profile').role}`, shown.label, 'the profile’s own label')
    const check = verificationCheck(shown, alice.address)!
    assert.equal(await checkVerification(check), true)
    for (const [why, changed] of [
      ['another profile', { profile: aliceBuyer.address }],
      ['another verifier name', { verifierName: 'verifier-b.example' }],
      ['another label', { label: 'tutoring/buyer' }],
    ] as const) {
      assert.equal(await checkVerification({ ...check, ...changed }), false, why)
    }
    assert.equal(verificationCheck({ ...shown, proof: shown.proof.slice(1) }, alice.address), null)
    assert.equal(verificationCheck({ ...shown, verifier: shown.verifier.slice(1) }, alice.address), null, 'a verifier that is no address')

    for (const field of ['verifier', 'verifierName', 'label', 'proof']) assert.ok(!fits('profile', set(field, undefined)), field)
    assert.ok(!fits('profile', set('extra', 1)), 'nothing checkVerification does not take')
    assert.ok(!fits('profile', set('month', 202609)), 'the month a proof once showed, too')
    const bad: { [field: string]: unknown[] } = {
      verifier: [pointOf(shown.verifier).map((n) => n.toString(16).padStart(64, '0')).join(''), shown.verifier + '0', 'x', 7, pointOf(shown.verifier).map(String)],
      verifierName: ['', 'x'.repeat(257), 1],
      label: ['', 'x'.repeat(129), 1],
      proof: [shown.proof.slice(1), shown.proof + 'A', shown.proof.replace(/^./, '+')],
    }
    for (const [field, values] of Object.entries(bad)) {
      for (const value of values) assert.ok(!fits('profile', set(field, value)), `${field} ${JSON.stringify(value)}`)
    }
  })
})

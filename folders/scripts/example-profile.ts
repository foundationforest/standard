// The example profile entry (schemas/examples/profile.json): its hosts, its public encryption key,
// its pay addresses, keys/'s access key listed with read and write, a second access key that ended,
// and a verification, a trust proof and a reports item for keys/'s test person, tutoring/seller,
// made with the circuits' setups. The main way shows the reports item on the person's own profile
// outside any market; the example carries every kind on one profile, so one file checks them all. A
// proof is made with fresh randomness, so running this again gives other proofs for the same
// statements; the example keeps the ones made once, and test/schemas.test.ts checks them with their
// proof checks. The ended key was added to the example by hand, beside those proofs, since a key's
// row is no part of what a proof states.
//
//   node scripts/example-profile.ts
//
// It needs the setup files committed in proofs/verification/setup/, proofs/reports/setup/ and
// proofs/trust/setup/.

import { readFileSync, writeFileSync } from 'node:fs'
import { sha256 } from '@noble/hashes/sha2.js'
import { accessKey, fieldHash, keyScalar, mainKey, openingHalf, packSignature, payAddresses, publicKeyOf, seedNumber, serviceKey, signBytes } from '@foundationforest/keys'
import { REPORTS_WIDTH, TRUST_WIDTH, type ListLeaf, buildList, proofBytes, proveReports, proveTrust, proveVerification, signStamp, signedBytes, stampNumberOf, toBytes32 } from '@foundationforest/proofs'
import { b64u, hex } from '../src/bytes.ts'

const KEYS = JSON.parse(readFileSync(new URL('../../keys/test/vectors.json', import.meta.url), 'utf8'))
const seed = hex.decode(KEYS.seed)
const LABEL = 'tutoring/seller'
const VERIFIER = 'verifier-a.example'
const setup = (proof: string, file: string) => new URL(`../../proofs/${proof}/setup/${file}`, import.meta.url).pathname

const me = await mainKey(seed, LABEL)
const access = await accessKey(hex.decode(KEYS.accessKey.secret))
// An access key that ended, from 64 bytes of 0x2f: listed with until, it needs no public encryption
// key. Its until is at or before the time the tests sign the example at (test/fixtures.ts's T0).
const ended = await accessKey(new Uint8Array(64).fill(0x2f))
const ENDED = 1_790_812_800_000 // 2026-10-01T00:00:00Z

// The verification: an example verifier signed the person a stamp, with example facts, its key and
// the facts made from the texts below.
const verifierPrivate = sha256(new TextEncoder().encode(`forest example verifier: ${VERIFIER}`))
const stamp = signStamp(verifierPrivate, {
  stampNumber: stampNumberOf(seedNumber(seed), VERIFIER),
  facts: fieldHash('forest example facts', VERIFIER),
  verifierName: VERIFIER,
})
const verification = await proveVerification({ seed, stamp, label: LABEL, artifacts: { wasm: setup('verification', 'verification.wasm'), zkey: setup('verification', 'verification.zkey') } })

// An example index's lists, its key from 32 bytes of 0x2d: made-up leaves around the person's
// profiles. In its trust list, the person's tutoring/buyer profile holds three numbers, copied onto
// tutoring/seller; in its reports list, tutoring/buyer has 2 reports and cleaning/seller 1, walked
// with four other labels in two slices.
const madeUp = (width: number): ListLeaf[] =>
  Array.from({ length: 30 }, (_, i) => ({ profile: publicKeyOf(keyScalar(fieldHash('forest example leaf', String(i)))), numbers: Array.from({ length: width }, (_, j) => BigInt((i * 7 + j) % 51)) }))
const mine = async (label: string, numbers: bigint[]): Promise<ListLeaf> => ({ profile: (await mainKey(seed, label)).publicKey, numbers })
const index = serviceKey(new Uint8Array(32).fill(0x2d))
const time = 1_790_812_800_000
const signed = (root: bigint) => ({
  index: index.address,
  root: hex.encode(toBytes32(root)),
  time,
  signature: b64u.encode(packSignature(signBytes(index.scalar, signedBytes(root, time)))),
})

const trustList = buildList([...madeUp(TRUST_WIDTH), await mine('tutoring/buyer', [70n, 3n, 1n])], TRUST_WIDTH)
const trust = await proveTrust({ seed, label: 'tutoring/buyer', list: trustList, profileLabel: LABEL, artifacts: { wasm: setup('trust', 'trust.wasm'), zkey: setup('trust', 'trust.zkey') } })

const LABELS = ['tutoring/seller', 'tutoring/buyer', 'cleaning/seller', 'cleaning/buyer', 'moving/seller', 'moving/buyer']
const reportsList = buildList([...madeUp(REPORTS_WIDTH), await mine('tutoring/buyer', [2n]), await mine('cleaning/seller', [1n])], REPORTS_WIDTH)
const reports = await proveReports({ seed, labels: LABELS, list: reportsList, profileLabel: LABEL, artifacts: { wasm: setup('reports', 'reports.wasm'), zkey: setup('reports', 'reports.zkey') } })

const profile = {
  market: 'tutoring',
  role: 'seller',
  hosts: ['https://host-a.example'],
  openKey: (await openingHalf(me.secret)).openKey,
  pay: await payAddresses(seed, LABEL),
  keys: [
    { key: access.address, open: access.openKey, can: ['read', 'write'] },
    { key: ended.address, can: ['read', 'write'], until: ENDED },
  ],
  proofs: [
    {
      circuit: 'verification',
      verifier: verification.verifier,
      verifierName: VERIFIER,
      label: LABEL,
      proof: b64u.encode(proofBytes(verification.proof)),
    },
    {
      circuit: 'trust',
      ...signed(trust.root),
      label: 'tutoring/buyer',
      numbers: trust.numbers.map(Number),
      proof: b64u.encode(proofBytes(trust.proof)),
    },
    {
      circuit: 'reports',
      ...signed(reports.root),
      total: Number(reports.total),
      slices: reports.slices.map((s) => ({ labels: s.labels, total: Number(s.total), proof: b64u.encode(proofBytes(s.proof)) })),
    },
  ],
}
writeFileSync(new URL('../schemas/examples/profile.json', import.meta.url), JSON.stringify(profile, null, 2) + '\n')
console.log(`the example profile entry for ${me.address}: a verification from ${VERIFIER}, numbers ${trust.numbers.join(', ')} copied from tutoring/buyer, and ${reports.total} reports under ${LABELS.length} labels`)
process.exit(0)

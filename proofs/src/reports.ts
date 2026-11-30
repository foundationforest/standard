// The reports proof's client: the proofs an app makes on the device, a slice of labels each, to
// cover a whole list of labels, and the check any reader makes of them together. It talks to no
// network: the caller passes in the index's reports list, built from its published leaves, and its
// signature.
//
// The scopes and the keys come from keys/ unchanged, so the list names a profile by the key its
// entries are signed with, and a proof names the key of the profile it is shown on.

import { poseidon2 } from 'poseidon-lite/poseidon2'
import { poseidon4 } from 'poseidon-lite/poseidon4'
import { groth16 } from 'snarkjs'

import { type Point, addressOf, checkBytes, keyScalar, pointOf, profileScalarOf, publicKeyOf, scopeOf, unpackSignature } from '@foundationforest/keys'
import { type SnarkjsProof, proofFromBytes } from './bytes.ts'
import { seedNumber } from './field.ts'
import { BOUND, DEPTH, type List, REPORTS_WIDTH, signedBytes } from './list.ts'
import type { Artifacts } from './verification.ts'
import { REPORTS_KEY } from './reports-key.ts'

/** The circuit's slots: one proof walks up to this many labels. */
export const REPORTS_LABELS = 4

/** One proof: a slice of the labels, and the reports on the person's profiles under them, added up. */
export type ReportsSlice = {
  /** The labels it walked, in its slots' order. */
  labels: string[]
  /** The reports the list holds on the person's profiles under them, added up. */
  total: bigint
  /** The proof as snarkjs writes it, or its 256 bytes (`proofBytes`). */
  proof: SnarkjsProof | Uint8Array
}

/** The proofs that cover a whole list of labels, under one root, shown on one profile. */
export type ReportsProof = {
  /** Every slice's total, added up. */
  total: bigint
  root: bigint
  /** The key of the profile the proofs are shown on. */
  profile: Point
  /** Its address. */
  address: string
  slices: Array<ReportsSlice & { proof: SnarkjsProof }>
}

// Text with one UTF-8 spelling, as keys/ tests a label: one with a lone surrogate has none.
const isText = (value: unknown): value is string => typeof value === 'string' && new TextDecoder().decode(new TextEncoder().encode(value)) === value

/**
 * The labels of one slice as one number: Poseidon of their scopes, in order, then 0s to fill the
 * circuit's slots. Refuses no label, more than REPORTS_LABELS, a label twice, and one that is not
 * text.
 */
export function labelsNumber(labels: string[]): bigint {
  if (!Array.isArray(labels) || labels.length < 1 || labels.length > REPORTS_LABELS) throw new RangeError(`one to ${REPORTS_LABELS} labels a proof`)
  if (!labels.every(isText)) throw new Error('a label is text')
  if (new Set(labels).size !== labels.length) throw new Error('a label twice')
  return poseidon4(scopesOf(labels))
}

const scopesOf = (labels: string[]) => [...labels.map(scopeOf), ...Array<bigint>(REPORTS_LABELS - labels.length).fill(0n)]

/**
 * The circuit's input for one slice, and the public signals it must give. `proveReports` proves
 * each slice; it is exported for a caller that drives snarkjs itself.
 */
export function reportsInput(input: {
  /** The person's seed, its 32 bytes. It goes in as its number, and stays on the device. */
  seed: Uint8Array
  /** The labels of this slice, one to REPORTS_LABELS. */
  labels: string[]
  /** The index's reports list (`buildList` of its published leaves, one number each). */
  list: List
  /** The label of the profile the proof is shown on, one of the person's. The proof names its key. */
  profileLabel: string
}): { input: Record<string, unknown>; publicSignals: bigint[] } {
  const { list } = input
  const labels = labelsNumber(input.labels)
  if (list.width !== REPORTS_WIDTH) throw new RangeError(`a reports list holds ${REPORTS_WIDTH} number a leaf`)
  if (!isText(input.profileLabel)) throw new Error('a label is text')
  const seed = seedNumber(input.seed)

  // Each slot's key, as the circuit works it out from its scope, a blank's too: it is looked up
  // like any other, and counts 0.
  const slots = scopesOf(input.labels).map((scope) => {
    const { leaf, path, listed } = list.lookup(publicKeyOf(keyScalar(poseidon2([seed, scope]))))
    return { scope, leaf, path, counted: listed && scope !== 0n ? leaf.numbers[0]! : 0n }
  })
  const total = slots.reduce((sum, s) => sum + s.counted, 0n)
  const profile = publicKeyOf(profileScalarOf(seed, input.profileLabel))

  return {
    input: {
      seed,
      scopes: slots.map((s) => s.scope),
      leafNumbers: slots.map((s) => s.leaf.number),
      leafNexts: slots.map((s) => s.leaf.next),
      leafReports: slots.map((s) => s.leaf.numbers[0]),
      pathLengths: slots.map((s) => s.path.length),
      pathIndices: slots.map((s) => s.path.index),
      // The circuit walks `pathLengths` levels; the rest is padding it never reads.
      pathSiblings: slots.map((s) => [...s.path.siblings, ...Array<bigint>(DEPTH - s.path.siblings.length).fill(0n)]),
      profileScope: scopeOf(input.profileLabel),
      labels,
      root: list.root,
      profileX: profile[0],
      profileY: profile[1],
    },
    publicSignals: [total, labels, list.root, profile[0], profile[1]],
  }
}

/**
 * Make the proofs that cover these labels, on the device: one for each REPORTS_LABELS of them, in
 * the order given. Refuses no label, a label twice, and a list that is not a reports list, before
 * proving anything.
 */
export async function proveReports(input: {
  seed: Uint8Array
  /** Every label to walk: the reader's list. */
  labels: string[]
  list: List
  profileLabel: string
  artifacts: Artifacts
}): Promise<ReportsProof> {
  const { labels } = input
  if (!Array.isArray(labels) || labels.length < 1) throw new RangeError('at least one label')
  if (new Set(labels).size !== labels.length) throw new Error('a label twice')
  const slices: string[][] = []
  for (let i = 0; i < labels.length; i += REPORTS_LABELS) slices.push(labels.slice(i, i + REPORTS_LABELS))
  const made = slices.map((slice) => reportsInput({ ...input, labels: slice }))

  const proved: ReportsProof['slices'] = []
  for (const [i, { input: signals, publicSignals: want }] of made.entries()) {
    const { proof, publicSignals } = (await groth16.fullProve(signals, input.artifacts.wasm, input.artifacts.zkey)) as {
      proof: SnarkjsProof
      publicSignals: string[]
    }
    // The circuit's order: total, labels, root, profile x, profile y. Checked so a change in the
    // circuit or the setup files shows up here, and not as a proof every reader refuses.
    if (publicSignals.length !== 5 || publicSignals.some((s, j) => BigInt(s) !== want[j])) {
      throw new Error('the proof carries other public signals than the ones asked for')
    }
    proved.push({ labels: slices[i]!, total: want[0]!, proof })
  }
  const [, , root, x, y] = made[0]!.publicSignals as [bigint, bigint, bigint, bigint, bigint]
  const profile: Point = [x, y]
  return { total: proved.reduce((sum, s) => sum + s.total, 0n), root, profile, address: addressOf(profile), slices: proved }
}

/**
 * Do these proofs hold together, under a root this index signed with this time, on this profile,
 * for this reader's list of labels? Checks the index's signature (keys/'s checkBytes over
 * signedBytes), that the slices walk every label on the reader's list once and no other, that each
 * slice holds for its labels and total with the committed verification key, and that their totals
 * add up to `total`. Every key is derived inside each proof from the seed behind this profile's
 * key, so the proofs count only the prover's own profiles. Which indexes to trust, how old a time
 * to accept and which labels to ask for are the reader's choice. Anything that is not good proofs
 * for these inputs is false.
 */
export async function checkReports(input: {
  slices: ReportsSlice[]
  total: bigint
  root: bigint
  /** The profile that shows the proofs: its address, or its key. */
  profile: string | Point
  /** The index's key: its address, or its point on Baby Jubjub. */
  index: string | Point
  /** The time the index signed with the root, in ms. */
  time: bigint | number
  /** The index's signature over `signedBytes(root, time)`: its 64 bytes, R8 packed then S (keys/'s packSignature). */
  signature: Uint8Array
  /** The reader's list: every label it asks to be walked, each once. */
  labels: string[]
}): Promise<boolean> {
  try {
    const signature = unpackSignature(input.signature)
    if (signature === null || !checkBytes(input.index, signedBytes(input.root, input.time), signature)) return false
    const { slices } = input
    if (!Array.isArray(slices) || slices.length < 1) return false

    // Every label on the reader's list once, and no other.
    const asked = new Set(input.labels)
    if (asked.size !== input.labels.length) return false
    const walked = slices.flatMap((s) => s.labels)
    if (walked.length !== asked.size || new Set(walked).size !== walked.length || !walked.every((label) => asked.has(label))) return false

    // Each slice's total is below its labels times 2^32, so their sum is the circuit's sum.
    if (slices.some((s) => s.total < 0n || s.total >= BigInt(REPORTS_LABELS) * BOUND)) return false
    if (slices.reduce((sum, s) => sum + s.total, 0n) !== input.total) return false

    const profile = typeof input.profile === 'string' ? pointOf(input.profile) : pointOf(addressOf(input.profile))
    for (const slice of slices) {
      const publicSignals = [slice.total, labelsNumber(slice.labels), input.root, profile[0], profile[1]].map(String)
      const proof = slice.proof instanceof Uint8Array ? proofFromBytes(slice.proof) : slice.proof
      if (!(await groth16.verify(REPORTS_KEY, publicSignals, proof))) return false
    }
    return true
  } catch {
    return false
  }
}

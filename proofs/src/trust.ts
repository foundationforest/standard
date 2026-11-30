// The trust proof's client: the proof an app makes on the device, copying the numbers an index's
// trust list holds for one of the person's profiles onto another of theirs, and the check any
// reader makes. It talks to no network: the caller passes in the index's trust list, built from its
// published leaves, and its signature.
//
// The scopes and the keys come from keys/ unchanged, so the list names a profile by the key its
// entries are signed with, and a proof names the key of the profile it is shown on, never the key
// it copied from.

import { groth16 } from 'snarkjs'

import { type Point, addressOf, checkBytes, pointOf, profileScalarOf, publicKeyOf, scopeOf, unpackSignature } from '@foundationforest/keys'
import { type SnarkjsProof, proofFromBytes } from './bytes.ts'
import { seedNumber } from './field.ts'
import { BOUND, DEPTH, type List, TRUST_WIDTH, signedBytes } from './list.ts'
import type { Artifacts } from './verification.ts'
import { TRUST_KEY } from './trust-key.ts'

export type TrustProof = {
  /** The label of the profile the numbers were copied from. */
  label: string
  /** The numbers the list holds for it, as the index wrote them. */
  numbers: bigint[]
  root: bigint
  /** The key of the profile the proof is shown on. */
  profile: Point
  /** Its address. */
  address: string
  /** The proof as snarkjs wrote it. */
  proof: SnarkjsProof
  publicSignals: string[]
}

// Text with one UTF-8 spelling, as keys/ tests a label: one with a lone surrogate has none.
const isText = (value: unknown): value is string => typeof value === 'string' && new TextDecoder().decode(new TextEncoder().encode(value)) === value

/**
 * The circuit's input, and the public signals it must give. `proveTrust` proves it; it is exported
 * for a caller that drives snarkjs itself. Refuses a list that is not a trust list, a profile the
 * list does not hold, and the same label for both profiles.
 */
export function trustInput(input: {
  /** The person's seed, its 32 bytes. It goes in as its number, and stays on the device. */
  seed: Uint8Array
  /** The label of the person's profile whose numbers to copy. */
  label: string
  /** The index's trust list (`buildList` of its published leaves, three numbers each). */
  list: List
  /** The label of another profile of the person's, which the proof is shown on. The proof names its key. */
  profileLabel: string
}): { input: Record<string, unknown>; publicSignals: bigint[] } {
  const { label, list, profileLabel } = input
  if (list.width !== TRUST_WIDTH) throw new RangeError(`a trust list holds ${TRUST_WIDTH} numbers a leaf`)
  if (!isText(label) || !isText(profileLabel)) throw new Error('a label is text')
  if (label === profileLabel) throw new Error('a trust proof is shown on another profile than the one it copies from')
  const seed = seedNumber(input.seed)

  const { leaf, path, listed } = list.lookup(publicKeyOf(profileScalarOf(seed, label)))
  if (!listed) throw new Error(`the list has no leaf for ${label}`)
  const profile = publicKeyOf(profileScalarOf(seed, profileLabel))
  const scope = scopeOf(label)

  return {
    input: {
      seed,
      next: leaf.next,
      pathLength: path.length,
      pathIndex: path.index,
      // The circuit walks `pathLength` levels; the rest is padding it never reads.
      pathSiblings: [...path.siblings, ...Array<bigint>(DEPTH - path.siblings.length).fill(0n)],
      profileScope: scopeOf(profileLabel),
      numbers: leaf.numbers,
      scope,
      root: list.root,
      profileX: profile[0],
      profileY: profile[1],
    },
    publicSignals: [...leaf.numbers, scope, list.root, profile[0], profile[1]],
  }
}

/** Make the proof, on the device. Refuses what trustInput refuses, before proving anything. */
export async function proveTrust(input: Parameters<typeof trustInput>[0] & { artifacts: Artifacts }): Promise<TrustProof> {
  const { input: signals, publicSignals: want } = trustInput(input)
  const { proof, publicSignals } = (await groth16.fullProve(signals, input.artifacts.wasm, input.artifacts.zkey)) as {
    proof: SnarkjsProof
    publicSignals: string[]
  }
  // The circuit's order: the numbers, scope, root, profile x, profile y. Checked so a change in the
  // circuit or the setup files shows up here, and not as a proof every reader refuses.
  if (publicSignals.length !== want.length || publicSignals.some((s, i) => BigInt(s) !== want[i])) {
    throw new Error('the proof carries other public signals than the ones asked for')
  }
  const profile: Point = [want[TRUST_WIDTH + 2]!, want[TRUST_WIDTH + 3]!]
  return { label: input.label, numbers: want.slice(0, TRUST_WIDTH), root: want[TRUST_WIDTH + 1]!, profile, address: addressOf(profile), proof, publicSignals }
}

/**
 * Does this proof hold, under a root this index signed with this time, on this profile? Checks the
 * index's signature (keys/'s checkBytes over signedBytes), that every number is in range, and the
 * proof with the committed verification key for this label, these numbers and this profile's key.
 * Both keys are derived inside the proof from one seed, so the numbers come only from a profile of
 * the prover's own, and land only on another of theirs. Which indexes to trust, how old a time to
 * accept and which label to ask for are the reader's choice. Anything that is not a good proof for
 * these inputs is false.
 */
export async function checkTrust(input: {
  /** The proof as snarkjs writes it, `proveTrust`'s `proof`, or its 256 bytes (`proofBytes`). */
  proof: SnarkjsProof | Uint8Array
  /** The label of the profile the numbers were copied from. */
  label: string
  numbers: bigint[]
  root: bigint
  /** The profile that shows the proof: its address, or its key. */
  profile: string | Point
  /** The index's key: its address, or its point on Baby Jubjub. */
  index: string | Point
  /** The time the index signed with the root, in ms. */
  time: bigint | number
  /** The index's signature over `signedBytes(root, time)`: its 64 bytes, R8 packed then S (keys/'s packSignature). */
  signature: Uint8Array
}): Promise<boolean> {
  try {
    const signature = unpackSignature(input.signature)
    if (signature === null || !checkBytes(input.index, signedBytes(input.root, input.time), signature)) return false
    const { numbers } = input
    if (!Array.isArray(numbers) || numbers.length !== TRUST_WIDTH || numbers.some((n) => typeof n !== 'bigint' || n < 0n || n >= BOUND)) return false
    if (!isText(input.label)) return false
    const profile = typeof input.profile === 'string' ? pointOf(input.profile) : pointOf(addressOf(input.profile))
    const publicSignals = [...numbers, scopeOf(input.label), input.root, profile[0], profile[1]].map(String)
    const proof = input.proof instanceof Uint8Array ? proofFromBytes(input.proof) : input.proof
    return await groth16.verify(TRUST_KEY, publicSignals, proof)
  } catch {
    return false
  }
}

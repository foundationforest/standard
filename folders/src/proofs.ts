// The proofs a profile entry carries (README.md, Proofs), as their proof checks take them. Folders
// checks no proof itself: a verification's check is proofs/'s checkVerification, a reports item's
// its checkReports, and a trust proof's its checkTrust. These turn a profile entry's proof into what
// each one takes, for the profile that carries it, or null when the proof is not that shape. A
// reader calls the proof check itself, and gives checkReports its own list of labels.

import { b64u } from './bytes.ts'
import { publicKeyFromAddress } from './keys.ts'
import type { Body } from './entry.ts'

/** What checkVerification takes, for one verification on a profile entry. */
export type VerificationCheck = {
  proof: Uint8Array
  /** The verifier's key: its address. */
  verifier: string
  verifierName: string
  label: string
  /** The profile that carries the proof: its address. */
  profile: string
}

/** What a reports item and a trust proof both carry: the index's signed root, and the profile. */
type Signed = {
  root: bigint
  /** The profile that carries the proof: its address. */
  profile: string
  /** The index's key: its address. */
  index: string
  time: number
  signature: Uint8Array
}

/** What checkReports takes, for the reports item on a profile entry, but the reader's own list of labels. */
export type ReportsCheck = Signed & {
  total: bigint
  slices: Array<{ labels: string[]; total: bigint; proof: Uint8Array }>
}

/** What checkTrust takes, for one trust proof on a profile entry. */
export type TrustCheck = Signed & {
  proof: Uint8Array
  /** The label of the profile the numbers were copied from. */
  label: string
  numbers: bigint[]
}

const isObject = (v: unknown): v is { [key: string]: unknown } => v !== null && typeof v === 'object' && !Array.isArray(v)
const HEX64 = /^[0-9a-f]{64}$/
const PROOF = /^[A-Za-z0-9_-]{342}$/
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/
const isProof = (v: unknown): v is string => typeof v === 'string' && PROOF.test(v)

/** The proofs a profile entry's body carries, those that are objects with a circuit. */
export function proofsOf(body: Body | null | undefined): Array<{ [key: string]: unknown; circuit: string }> {
  const proofs = body?.proofs
  if (!Array.isArray(proofs)) return []
  return (proofs as unknown[]).filter((p): p is { [key: string]: unknown; circuit: string } => isObject(p) && typeof p.circuit === 'string')
}

/** A verification on a profile entry as checkVerification takes it, for the profile `profile`; null if it is not one. */
export function verificationCheck(proof: unknown, profile: string): VerificationCheck | null {
  if (!isObject(proof) || proof.circuit !== 'verification') return null
  const { verifier, verifierName, label } = proof
  if (!publicKeyFromAddress(verifier) || typeof verifierName !== 'string' || typeof label !== 'string') return null
  if (!isProof(proof.proof)) return null
  return {
    proof: b64u.decode(proof.proof),
    verifier: verifier as string,
    verifierName,
    label,
    profile,
  }
}

/** The index's signed root a proof names, for the profile `profile`; null if it is not that shape. */
function signedOf(proof: { [key: string]: unknown }, profile: string): Signed | null {
  const { root, index, time, signature } = proof
  if (typeof root !== 'string' || !HEX64.test(root) || !Number.isSafeInteger(time) || (time as number) < 0) return null
  if (typeof index !== 'string' || typeof signature !== 'string' || !SIGNATURE.test(signature)) return null
  return { root: BigInt('0x' + root), profile, index, time: time as number, signature: b64u.decode(signature) }
}

const isWhole = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0

/** The reports item on a profile entry as checkReports takes it, but the reader's list of labels, for the profile `profile`; null if it is not one. */
export function reportsCheck(proof: unknown, profile: string): ReportsCheck | null {
  if (!isObject(proof) || proof.circuit !== 'reports') return null
  const signed = signedOf(proof, profile)
  const { total, slices } = proof
  if (signed === null || !isWhole(total) || !Array.isArray(slices) || slices.length < 1) return null
  const read = (slices as unknown[]).map((slice) => {
    if (!isObject(slice) || !isWhole(slice.total) || !isProof(slice.proof)) return null
    if (!Array.isArray(slice.labels) || !slice.labels.every((l) => typeof l === 'string')) return null
    return { labels: slice.labels as string[], total: BigInt(slice.total), proof: b64u.decode(slice.proof) }
  })
  if (read.some((slice) => slice === null)) return null
  return { ...signed, total: BigInt(total), slices: read as ReportsCheck['slices'] }
}

/** A trust proof on a profile entry as checkTrust takes it, for the profile `profile`; null if it is not one. */
export function trustCheck(proof: unknown, profile: string): TrustCheck | null {
  if (!isObject(proof) || proof.circuit !== 'trust') return null
  const signed = signedOf(proof, profile)
  const { label, numbers } = proof
  if (signed === null || typeof label !== 'string' || !Array.isArray(numbers) || !numbers.every(isWhole) || !isProof(proof.proof)) return null
  return { ...signed, proof: b64u.decode(proof.proof), label, numbers: numbers.map((n) => BigInt(n)) }
}

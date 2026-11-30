// The lists an index publishes (../README.md, The lists an index publishes): the reports list, one
// number a profile, and the trust list, three, both the one shape built here; and what an index
// signs, a list's root with a time. It talks to no network: the caller passes in the index's
// published leaves.
//
// A list is sorted by each key's number, the lowest 252 bits of its x. Each leaf holds a key's
// number, the next key's number and the key's numbers, so a key that is in the list has a leaf
// whose number is its own, and a key that is not has the one leaf whose number is below its own and
// whose next is above: one path shows either. The first leaf, number 0, stands below every key, and
// the last leaf's next, 2^252, above every key.

import { Group } from '@semaphore-protocol/group'
import { poseidon3 } from 'poseidon-lite/poseidon3'
import { poseidon5 } from 'poseidon-lite/poseidon5'

import { type Point, isFieldElement } from '@foundationforest/keys'

/** The circuits' depth: a list holds at most 2^DEPTH leaves, its first among them. */
export const DEPTH = 20
/** Every number in a list is below this. */
export const BOUND = 2n ** 32n
/** A key's number is its x's lowest KEY_BITS bits: circomlib's LessThan compares numbers this wide. */
export const KEY_BITS = 252
/** The last leaf's next: above every key's number. */
export const END = 2n ** BigInt(KEY_BITS)
/** How many numbers each leaf of the reports list holds: the reports on its profile. */
export const REPORTS_WIDTH = 1
/** How many numbers each leaf of the trust list holds, each meaning what the index says. */
export const TRUST_WIDTH = 3

/** One profile as an index publishes it in a list. */
export type ListLeaf = {
  /** The profile's key, the point its address names (`keys/`'s `pointOf`). */
  profile: Point
  /** Its numbers: whole numbers below 2^32, as many as the list's width, whose meaning is the index's. */
  numbers: bigint[]
}

/** A leaf as the list holds it. */
export type Listed = { number: bigint; next: bigint; numbers: bigint[] }

/** Where a leaf sits: Semaphore's Merkle proof, as the circuits read it. */
export type Path = { length: number; index: number; siblings: bigint[] }

export type List = {
  /** What the index signs, with a time. */
  root: bigint
  /** How many numbers each leaf holds. */
  width: number
  /**
   * The leaf that answers for this key, its path, and whether the key is in the list: the leaf
   * whose number is the key's, or the one just below it, if there is none.
   */
  lookup(profile: Point): { leaf: Listed; path: Path; listed: boolean }
}

/**
 * A key's number: the lowest 252 bits of its x. Only one point of the prime-order subgroup has a
 * given x, so x alone names the key; and a number this wide is one circomlib's LessThan compares.
 */
export function keyNumber(profile: Point): bigint {
  return profile[0] & (END - 1n)
}

/** A leaf's hash: Poseidon of its number, its next and its numbers. Two widths, two hashes. */
export function leafHash(leaf: Listed): bigint {
  const inputs = [leaf.number, leaf.next, ...leaf.numbers]
  if (leaf.numbers.length === REPORTS_WIDTH) return poseidon3(inputs)
  if (leaf.numbers.length === TRUST_WIDTH) return poseidon5(inputs)
  throw new RangeError(`a leaf holds ${REPORTS_WIDTH} or ${TRUST_WIDTH} numbers`)
}

/**
 * The list an index publishes, from its leaves in any order: sorted by key number, with the first
 * leaf added. Refuses a width the circuits do not read, a leaf of another width, a number out of
 * range, two leaves for one key number, and more leaves than the circuits' depth holds. It does not
 * check that a key is a real profile key, so whoever builds a list gives it only keys read from
 * addresses with keys/'s pointOf, which refuses any other point.
 */
export function buildList(leaves: ListLeaf[], width: number): List {
  if (width !== REPORTS_WIDTH && width !== TRUST_WIDTH) throw new RangeError(`a list holds ${REPORTS_WIDTH} or ${TRUST_WIDTH} numbers a leaf`)
  if (leaves.length + 1 > 2 ** DEPTH) throw new RangeError(`a list holds at most 2^${DEPTH} - 1 profiles`)
  const keyed = leaves.map((leaf, i) => {
    // A key is not checked to be a real profile key: checking costs about 1 ms a key, keys/'s
    // pointOf, against about 0.3 ms a leaf for the whole build, so a million profiles would take
    // about 21 minutes instead of 5. Another point can share a real key's number: for a real key
    // (x, y), (x, -y) passes here with the same number. Alone in a list, its leaf answers for the
    // real key, whose proof then reads its numbers; beside the real key, this refuses two leaves
    // for one key number, and no list is built. So whoever builds a list gives it only keys read
    // from addresses with keys/'s pointOf, which refuses any other point.
    if (!isFieldElement(leaf.profile[0]) || !isFieldElement(leaf.profile[1])) throw new RangeError(`leaf ${i}: not a field element`)
    if (!Array.isArray(leaf.numbers) || leaf.numbers.length !== width) throw new RangeError(`leaf ${i}: ${width} numbers`)
    if (leaf.numbers.some((n) => typeof n !== 'bigint' || n < 0n || n >= BOUND)) throw new RangeError(`leaf ${i}: a number is from 0 to 2^32 - 1`)
    return { number: keyNumber(leaf.profile), numbers: leaf.numbers }
  })
  keyed.sort((a, b) => (a.number < b.number ? -1 : a.number > b.number ? 1 : 0))
  keyed.forEach((leaf, i) => {
    // 0 is the first leaf's: a key whose number is 0 could not be told from it.
    if (leaf.number === 0n || (i > 0 && keyed[i - 1]!.number === leaf.number)) throw new Error('two leaves for one key number')
  })

  const numbers = [0n, ...keyed.map((l) => l.number)]
  const listed: Listed[] = numbers.map((number, i) => ({
    number,
    next: numbers[i + 1] ?? END,
    numbers: i === 0 ? Array<bigint>(width).fill(0n) : keyed[i - 1]!.numbers,
  }))
  const group = new Group(listed.map(leafHash))

  return {
    root: group.root,
    width,
    lookup(profile) {
      const number = keyNumber(profile)
      // The last leaf whose number is at or below the key's: the first is 0, so there is one.
      let lo = 0
      let hi = numbers.length - 1
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1
        if (numbers[mid]! <= number) lo = mid
        else hi = mid - 1
      }
      const proof = group.generateMerkleProof(lo)
      return { leaf: listed[lo]!, path: { length: proof.siblings.length, index: proof.index, siblings: proof.siblings }, listed: numbers[lo] === number }
    },
  }
}

/**
 * What an index signs: the canonical JSON of `{ root, time }`, the root in decimal text and the time
 * in whole ms since 1970, in UTF-8. It signs it as an entry is signed: EdDSA-Poseidon on Baby
 * Jubjub, by keys/'s signBytes. Its fields say what it is, so the signature is never an entry's or
 * a message's. It does not say which list: a reports list's leaf hashes three numbers and a trust
 * list's five, so neither root holds a leaf of the other's.
 */
export function signedBytes(root: bigint, time: bigint | number): Uint8Array {
  if (!isFieldElement(root)) throw new RangeError('a root is a field element')
  const ms = typeof time === 'bigint' ? Number(time) : time
  if (!Number.isSafeInteger(ms) || ms < 0 || (typeof time === 'bigint' && BigInt(ms) !== time)) throw new RangeError('a time is whole ms, 0 to 2^53 - 1')
  // RFC 8785 for this one shape: its two keys in order, the root's digits, the time's.
  return new TextEncoder().encode(JSON.stringify({ root: root.toString(), time: ms }))
}

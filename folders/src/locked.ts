// Locked entries and inbox entries: bodies only chosen keys open. A locked body on a host is
// `{ private: <age file, base64url>, files? }`. The age file is the envelope: one random file key
// per body, locked once to each public encryption key, naming none of them. Each public encryption
// key is age's post-quantum hybrid (mlkem768x25519: ML-KEM-768 with X25519), `age1pq1…`, from an
// encryption key (keys/'s openingHalf). The entry around the envelope is signed as usual, so no
// reader can forge content for the others.
//
// A locked entry in a folder is locked to the main key's public encryption key and to each listed
// key that can read and has not ended (lockKeysOf); a note about an access key, to the main key's
// alone. The writer locks it: nobody can check, since an envelope names no key. What this does not
// hide: that a locked entry exists, its path, time and size, and how many keys it was locked to
// (one stanza each), though never which: a stanza holds only its encapsulation. A key ended or
// removed reads no new version; it keeps whatever it already opened. No forward secrecy: a key that
// leaks later opens every envelope ever locked to it.
//
// An inbox entry's `private` is one of these envelopes, holding one signed message, locked to the
// public encryption keys the folder's profile entry gives for its inbox (inboxLockKeysOf).
// inboxEntry() signs and locks one, inboxEntryOf() locks a message already signed; openInbox()
// opens one and checks its message.
//
// Locked files: a file's bytes as an age file, locked to one post-quantum hybrid key made for that
// file alone (lockFile; openFile opens it). A locked body names it outside by its hash and size
// alone, as application/octet-stream, and the object it locks names it in its own `files`, with its
// real type and its key: lock() writes the outside from the inside, and openLocked() checks that
// they match (files.ts). A message names its files inside only, beside `body`, and the inbox entry
// none: an entry in the sender's folder names them outside, the main way its locked copy of the
// message, so the file is stored once, on the sender's hosts, and nothing public links that folder
// to the inbox. The key is the file's own, so whoever opens any envelope that names it opens it.
//
// A Profiles folder's seed entry, at SEED_PATH, is one of these envelopes too, locked to that
// folder's own encryption key alone and holding the seed its own seed stands for; seedOf() opens
// one and checks it.

import { Decrypter, Encrypter, generateHybridIdentity, identityToRecipient } from 'age-encryption'
import { b64u } from './bytes.ts'
import { type Json, canonical, parseCanonical } from './canonical.ts'
import { type Body, isLocked } from './entry.ts'
import { FolderError, fail } from './fail.ts'
import { FILE_KEY, type FileName, LOCKED_FILE_TYPE, type LockedFile, checkLockedFiles, fileOf, isMediaType, lockedFileName } from './files.ts'
import { type InboxEntry, type SignedMessage, checkMessage, checkMessageShape, decodeInbox, encodeInbox, signMessage } from './inbox.ts'
import { inboxLockKeysOf } from './profile.ts'
import type { Writer } from './write.ts'

export { isLocked }

/**
 * A locked body: `body` in an envelope locked to these public encryption keys (`age1pq1…`), which
 * only their identities open. When `body` names locked files in its `files` (lockFile), the locked
 * body names them outside too, each by its hash and size alone, as LOCKED_FILE_TYPE.
 */
export async function lock(body: Body, openKeys: string[]): Promise<{ private: string; files?: FileName[] }> {
  const files = outside(body)
  return { private: await envelope(body, openKeys), ...(files && { files }) }
}

/** An envelope, base64url: `value` locked to these public encryption keys, and nothing outside it. */
async function envelope(value: Body, openKeys: string[]): Promise<string> {
  if (!openKeys.length) throw new Error('lock it to at least one key')
  const encrypter = new Encrypter()
  for (const openKey of openKeys) {
    // age checks the rest of the key when it is added.
    if (typeof openKey !== 'string' || !openKey.startsWith('age1pq1')) throw new Error('an open key is an age post-quantum hybrid key, age1pq1…')
    encrypter.addRecipient(openKey)
  }
  return b64u.encode(await encrypter.encrypt(canonical(value)))
}

/** The `files` an envelope holding `inside` is named by outside: none when it names none. Throws FolderError `files`. */
function outside(inside: { [key: string]: Json }): FileName[] | undefined {
  if (!('files' in inside)) return undefined
  checkLockedFiles(inside.files)
  return inside.files.map(lockedFileName)
}

/** That the files named outside an envelope are exactly the ones it holds the keys to. Throws FolderError `files`. */
function sameFiles(inside: { [key: string]: Json }, named: Json | undefined): void {
  const want = outside(inside)
  if ((want === undefined) !== (named === undefined) || (want !== undefined && canonical(want) !== canonical(named!))) {
    fail('files', 'the files named outside are not the ones the envelope holds the keys to')
  }
}

/**
 * Open a locked body with an encryption key's identity. Throws if the envelope was not locked to
 * it, and FolderError `files` when the files it names outside are not exactly the ones it holds
 * the keys to.
 */
export async function openLocked(body: Body, identity: string): Promise<Body> {
  if (!isLocked(body)) throw new Error('not a locked body')
  const value = await openEnvelope(body.private, identity)
  sameFiles(value, body.files)
  return value
}

/** The object an envelope, base64url, holds, opened with an encryption key's identity. Throws if it was not locked to it. */
async function openEnvelope(envelope: string, identity: string): Promise<Body> {
  const decrypter = new Decrypter()
  decrypter.addIdentity(identity)
  const value = parseCanonical(await decrypter.decrypt(b64u.decode(envelope), 'text'))
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('a locked body holds an object')
  return value
}

/**
 * A locked file: `bytes` as an age file, locked to one post-quantum hybrid key made for it alone.
 * `bytes` out is what is uploaded, as LOCKED_FILE_TYPE; `file` is how an envelope names it, its key
 * and real `type` among it: put it in the `files` of a body to lock (lock), or of a message
 * (signMessage), which an entry in the sender's folder then names.
 */
export async function lockFile(bytes: Uint8Array, type: string): Promise<{ bytes: Uint8Array; file: LockedFile }> {
  if (!isMediaType(type)) fail('files', 'type is type/subtype in lower case, at most 255 characters')
  const key = await generateHybridIdentity()
  const encrypter = new Encrypter()
  encrypter.addRecipient(await identityToRecipient(key))
  const locked = await encrypter.encrypt(bytes)
  const file = { ...fileOf(locked, LOCKED_FILE_TYPE), type, key }
  checkLockedFiles([file])
  return { bytes: locked, file }
}

/** A locked file's bytes, opened with its key. Throws if they were not locked to it. */
export async function openFile(bytes: Uint8Array, key: string): Promise<Uint8Array> {
  if (typeof key !== 'string' || !FILE_KEY.test(key)) throw new Error('a file’s key is an age hybrid identity, AGE-SECRET-KEY-PQ-1…')
  const decrypter = new Decrypter()
  decrypter.addIdentity(key)
  return decrypter.decrypt(bytes)
}

/** How many keys an envelope was locked to: visible to anyone, hosts included. */
export function lockCount(body: { private: string }): number {
  const bytes = b64u.decode(body.private)
  const header = new TextDecoder().decode(bytes.subarray(0, Math.min(bytes.length, 64 * 1024))).split('\n---')[0] ?? ''
  return header.split('\n').filter((line) => line.startsWith('-> ')).length
}

/** A Profiles folder's seed entry's path: one path, so a folder holds at most one. */
export const SEED_PATH = 'seed'

/**
 * The seed a seed entry's body holds, opened with the identity of its folder's own encryption key;
 * null when the body fails a check: it is locked to one key, opens with `identity` (so it is locked
 * to that alone), and holds `seed` and nothing else, 32 bytes in base64url without padding, the one
 * spelling `b64u` decodes. An app passes the current entry at SEED_PATH, or a body an app keeps the
 * same way. Who signed is not checked: a Profiles folder lists no access keys, so only its main
 * key's entries count there.
 */
export async function seedOf(body: Body | null | undefined, identity: string): Promise<Uint8Array | null> {
  if (!isLocked(body) || lockCount(body) !== 1) return null
  let held: Body
  try {
    held = await openLocked(body, identity)
  } catch {
    return null
  }
  if (Object.keys(held).length !== 1 || typeof held.seed !== 'string') return null
  try {
    const seed = b64u.decode(held.seed)
    return seed.length === 32 ? seed : null
  } catch {
    return null
  }
}

/**
 * An inbox entry for `to`'s folder: a message, signed by the writer (the sender's main key, or an
 * access key its profile entry lists with message), locked to the public encryption keys
 * `toProfile`, to's current profile entry's body, gives for its inbox, and nothing else. `host` is
 * one of the sender's hosts.
 */
export async function inboxEntry(writer: Writer, to: string, body: Body, time: number, toProfile: Body | null | undefined, host?: string): Promise<InboxEntry> {
  return inboxEntryOf(signMessage(writer, to, body, time, host), toProfile)
}

/**
 * An inbox entry holding a message already signed (signMessage), for the folder it is to: locked
 * to the public encryption keys `toProfile`, that folder's current profile entry's body, gives for
 * its inbox, and naming no file outside, whatever the message carries. A message with files goes
 * after the entry in the sender's folder that names them, the main way its locked copy of this
 * message, and after their upload to the sender's hosts.
 */
export async function inboxEntryOf(message: SignedMessage, toProfile: Body | null | undefined): Promise<InboxEntry> {
  checkMessageShape(message)
  return { v: 1, to: message.to, private: await envelope(message, inboxLockKeysOf(toProfile)) }
}

/**
 * An inbox entry, as wire text or as it is, opened with the identity of one of the keys it was
 * locked to, and its message checked: its shape, its files' among it, that it is to this folder,
 * and its signature, by its key or its sender's main key. Throws FolderError `to` when the message
 * is to another folder, and `signature` when its signature does not hold. Whether the sender's
 * profile entry lists the key that signed is senderCounts's; its files are fetched from the
 * sender's hosts (fetchFile), and opened with their keys (openFile).
 */
export async function openInbox(entry: InboxEntry | string, identity: string): Promise<{ id: string; to: string; message: SignedMessage }> {
  const { entry: e, id } = decodeInbox(typeof entry === 'string' ? entry : encodeInbox(entry))
  const message = await openEnvelope(e.private, identity)
  checkMessageShape(message)
  if (message.to !== e.to) throw new FolderError('to', 'the message is to another folder')
  if (!checkMessage(message)) throw new FolderError('signature', 'the message’s signature does not hold')
  return { id, to: e.to, message }
}

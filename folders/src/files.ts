// Files: bytes an entry names, such as a photo. Any body may carry
//
//   files: [{ sha256, type, size }, …]
//
// and the folder's hosts keep the bytes, uploaded by their hash, while a current entry names them.
// Anyone fetches them by hash and checks it.
//
// A locked body names locked files only: each an age file locked to a key made for it alone, named
// outside by its own hash and size and the type application/octet-stream, so nothing outside says
// what it is. Inside, the object the envelope holds names the same files in its own `files`, each
// with its real type and the key that opens it:
//
//   files: [{ sha256, type, size, key }, …]
//
// A locked body's outside list is exactly the inside one, each without its key and with
// LOCKED_FILE_TYPE (lockedFileName). A message names its files inside only, the same way, and an
// entry in its sender's folder names them outside. Locking and opening a file needs age, and is
// lockFile() and openFile() in locked.ts.

import { sha256 } from '@noble/hashes/sha2.js'
import { hex } from './bytes.ts'
import type { Json } from './canonical.ts'
import { fail } from './fail.ts'

/** A file's name: what a stranger needs to fetch it from a folder's hosts and check it. */
export type FileName = {
  /** SHA-256 of the bytes, lowercase hex. */
  sha256: string
  /** The bytes' media type, type/subtype in lower case, such as image/jpeg. */
  type: string
  /** How many bytes. */
  size: number
}

/**
 * A locked file, as the envelope that names it gives it: the locked bytes' hash and size, as
 * outside; the file's real type; and `key`, the age key that opens it.
 */
export type LockedFile = FileName & {
  /** The file's own age key, as age writes it: AGE-SECRET-KEY-PQ-1…, made for this file alone. */
  key: string
}

const SHA256 = /^[0-9a-f]{64}$/
/** A media type, type/subtype in lower case, at most 255 characters: what a host serves back as content-type. */
export const MEDIA_TYPE = /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/
/** The type every locked file is named by outside, whatever it is. */
export const LOCKED_FILE_TYPE = 'application/octet-stream'
/** A locked file's key: age's post-quantum hybrid identity, 32 bytes in upper-case bech32, its one spelling. */
export const FILE_KEY = /^AGE-SECRET-KEY-PQ-1[02-9AC-HJ-NP-Z]{58}$/
const FIELDS = ['sha256', 'type', 'size']
const LOCKED_FIELDS = ['sha256', 'type', 'size', 'key']
const isObject = (v: unknown): v is { [key: string]: unknown } => v !== null && typeof v === 'object' && !Array.isArray(v)

/** Whether text is a media type a file can carry. */
export function isMediaType(type: unknown): type is string {
  return typeof type === 'string' && type.length <= 255 && MEDIA_TYPE.test(type)
}

/** A file's name, from its bytes and their media type. */
export function fileOf(bytes: Uint8Array, type: string): FileName {
  const name = { sha256: hex.encode(sha256(bytes)), type, size: bytes.length }
  checkFiles([name])
  return name
}

/** One item's hash, type and size, the fields every file name has. */
function checkName(file: { [key: string]: unknown }): void {
  if (typeof file.sha256 !== 'string' || !SHA256.test(file.sha256)) fail('files', 'sha256 is 64 characters of lowercase hex')
  if (!isMediaType(file.type)) fail('files', 'type is type/subtype in lower case, at most 255 characters')
  if (!Number.isSafeInteger(file.size) || (file.size as number) < 0) fail('files', 'size is a whole number of bytes')
}

/**
 * A body's `files`: a list of file names, each exactly `{ sha256, type, size }`. `locked`, for a
 * locked body: each names a locked file, its type LOCKED_FILE_TYPE, so nothing outside says what it
 * is. Throws FolderError with code `files`.
 */
export function checkFiles(value: unknown, locked = false): asserts value is FileName[] {
  if (!Array.isArray(value)) fail('files', 'files is a list')
  for (const file of value as unknown[]) {
    if (!isObject(file) || Object.keys(file).some((f) => !FIELDS.includes(f))) fail('files', 'a file is { sha256, type, size } and nothing else')
    checkName(file)
    if (locked && file.type !== LOCKED_FILE_TYPE) fail('files', `a locked body names locked files only, each of type ${LOCKED_FILE_TYPE}`)
  }
}

/**
 * The `files` inside an envelope, a locked entry's or a message's: a list of locked files, each
 * exactly `{ sha256, type, size, key }`, the key age's hybrid identity in its one spelling. Throws
 * FolderError with code `files`.
 */
export function checkLockedFiles(value: unknown): asserts value is LockedFile[] {
  if (!Array.isArray(value)) fail('files', 'files is a list')
  for (const file of value as unknown[]) {
    if (!isObject(file) || Object.keys(file).some((f) => !LOCKED_FIELDS.includes(f))) fail('files', 'a locked file is { sha256, type, size, key } and nothing else')
    checkName(file)
    if (typeof file.key !== 'string' || !FILE_KEY.test(file.key)) fail('files', 'key is an age hybrid identity, AGE-SECRET-KEY-PQ-1…')
  }
}

/** A locked file's name outside: its hash and size, and LOCKED_FILE_TYPE; never its key or its real type. */
export function lockedFileName(file: LockedFile): FileName {
  return { sha256: file.sha256, type: LOCKED_FILE_TYPE, size: file.size }
}

/**
 * The files a body names, outside: what its folder's hosts keep. None for a delete, for a body with
 * no `files`, or when its `files` does not check.
 */
export function filesOf(value: { [key: string]: Json } | null | undefined): FileName[] {
  const files = value?.files
  if (!Array.isArray(files)) return []
  try {
    checkFiles(files)
    return files
  } catch {
    return []
  }
}

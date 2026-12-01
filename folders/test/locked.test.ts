// Locked entries: a body only chosen keys open, the main key's encryption key among them. Hosts
// check and store them like any entry, and read none. Notes about access keys and the Profiles
// folder's entries are locked entries at random paths; a backup's seed entry, at one path. Locked
// files: a file's bytes locked to a key of its own, which the envelope that names it carries.

import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { accessKey, mainKey, openingHalf } from '@foundationforest/keys'
import { stampFromJson, stampToJson } from '@foundationforest/proofs'
import { bech32 } from '@scure/base'
import { b64u, hex } from '../src/bytes.ts'
import { canonical } from '../src/canonical.ts'
import { fetchFile, readAll, readFolder, upload, write } from '../src/client.ts'
import type { Body } from '../src/entry.ts'
import { FolderError } from '../src/fail.ts'
import { FILE_KEY, LOCKED_FILE_TYPE, type LockedFile, fileOf, filesOf, lockedFileName } from '../src/files.ts'
import { SEED_PATH, isLocked, lock, lockCount, lockFile, openFile, openLocked, seedOf } from '../src/locked.ts'
import { lockKeysOf } from '../src/profile.ts'
import { entry } from '../src/write.ts'
import { BACKUP_SEED, KEYS, MINUTE, SEED, T0, access, alice, aliceBuyerOpening, aliceOpening, asAccess, bobOpening, listed, profileBody } from './fixtures.ts'
import { startHost } from './helpers.ts'

const strangerOpening = await openingHalf(new Uint8Array(32).fill(3))
const code = (c: string) => (err: unknown) => err instanceof FolderError && err.code === c

describe('keys an envelope is locked to', () => {
  test("keys/'s opening half, one per key: age's post-quantum hybrid, the pinned one", async () => {
    assert.equal(aliceOpening.identity, KEYS.mainKeys[0].opening.identity)
    assert.equal(aliceOpening.openKey, KEYS.mainKeys[0].opening.openKey)
    assert.equal(access.openKey, KEYS.accessKey.opening.openKey)
    assert.notEqual(aliceOpening.openKey, aliceBuyerOpening.openKey)
    assert.match(aliceOpening.openKey, /^age1pq1[02-9ac-hj-np-z]{1952}$/)
    assert.match(aliceOpening.identity, /^AGE-SECRET-KEY-PQ-1[02-9AC-HJ-NP-Z]+$/)
  })

  test('an envelope is made only for hybrid keys', async () => {
    const x25519 = 'age1stfaf43jlmcuwa5z5e69td3djjluwqvv9afe0nydnv2myuczqgmq9vd6u4' // a valid age X25519 key
    await assert.rejects(lock({ text: 'x' }, []), /at least one/)
    await assert.rejects(lock({ text: 'x' }, [x25519]), /hybrid key/)
    await assert.rejects(lock({ text: 'x' }, [aliceOpening.openKey, x25519]), /hybrid key/)
    await assert.rejects(lock({ text: 'x' }, [alice.address]), /hybrid key/)
    await assert.rejects(lock({ text: 'x' }, ['age1pq1' + 'q'.repeat(60)]), /checksum/)
  })
})

describe('locked entries', () => {
  test('locked to the main key and to each listed key that can read: each opens it; the host, a stranger, a key that only writes and the person’s other profile cannot', async () => {
    const host = await startHost({ now: () => T0 })
    try {
      const writer = await accessKey(new Uint8Array(64).fill(0x2d))
      const body = profileBody('maths', { hosts: [host.url], keys: [listed(['read']), listed(['write'], writer)] })
      const secret = { text: 'My phone is +00 555 0100; call after six.', createdAt: '2026-10-02T12:00:00Z' }
      assert.deepEqual(lockKeysOf(body), [aliceOpening.openKey, access.openKey])
      await write([host.url], [entry(alice, 'profile', body, T0), entry(alice, 'contact/1', await lock(secret, lockKeysOf(body)), T0)])

      // What the host holds: no plaintext, and not the keys it is locked to.
      assert.ok(!host.dump().join('\n').includes('555 0100'))
      const onHost = (await readFolder([host.url], alice.address, T0)).current.get('contact/1')!.entry.body!
      assert.ok(isLocked(onHost))
      assert.deepEqual(await openLocked(onHost, aliceOpening.identity), secret)
      assert.deepEqual(await openLocked(onHost, access.identity), secret)
      for (const other of [writer.identity, aliceBuyerOpening.identity, strangerOpening.identity]) await assert.rejects(openLocked(onHost, other))
      // What anyone can see: that it exists, its size, and how many keys it was locked to.
      assert.equal(lockCount(onHost as { private: string }), 2)
    } finally {
      await host.close()
    }
  })

  test('an access key that can write locks what it writes too, to the keys the profile entry gives', async () => {
    const body = profileBody('maths', { keys: [listed(['read', 'write'])] })
    const written = entry(asAccess, 'draft/1', await lock({ text: 'from the AI' }, lockKeysOf(body)), T0)
    assert.equal(written.key, access.address)
    assert.deepEqual(await openLocked(written.body!, aliceOpening.identity), { text: 'from the AI' }, 'the person opens what the key wrote')
  })

  test('a key removed reads no new version; the old one, while a host keeps it, it still can', async () => {
    const host = await startHost({ now: () => T0 })
    try {
      const v1 = entry(alice, 'contact/door', await lock({ text: 'first' }, [bobOpening.openKey, aliceOpening.openKey]), T0 + 1)
      const v2 = entry(alice, 'contact/door', await lock({ text: 'second' }, [aliceOpening.openKey]), T0 + 2)
      await write([host.url], [v1, v2])

      const current = host.view(alice.address).current.get('contact/door')!.entry.body as { private: string }
      assert.equal(lockCount(current), 1)
      assert.deepEqual(await openLocked(current, aliceOpening.identity), { text: 'second' })
      await assert.rejects(openLocked(current, bobOpening.identity), 'Bob cannot open the new version')
      // Removal reaches what comes next, not what a key already had: while a host keeps the old
      // version, Bob can open it there.
      const old = (await readAll(host.url, { profile: alice.address })).entries.find((c) => c.entry.time === T0 + 1)!
      assert.deepEqual(await openLocked(old.entry.body!, bobOpening.identity), { text: 'first' })
    } finally {
      await host.close()
    }
  })

  test('its keys are anonymous: each stanza holds only its encapsulation, no piece of a key is in the file, and two envelopes to the same keys share nothing but the count', async () => {
    const keys = [aliceOpening, bobOpening]
    const stanzas = (body: { private: string }) => {
      const header = Buffer.from(body.private, 'base64url').toString('latin1').split('\n---')[0]!
      return header.split('\n-> ').slice(1).map((s) => s.split('\n')[0]!.split(' '))
    }
    const one = await lock({ text: 'x' }, keys.map((r) => r.openKey))
    const two = await lock({ text: 'x' }, keys.map((r) => r.openKey))
    for (const body of [one, two]) {
      assert.deepEqual(stanzas(body).map((s) => [s[0], s.length - 1]), [['mlkem768x25519', 1], ['mlkem768x25519', 1]], 'one argument each')
      const file = Buffer.from(body.private, 'base64url')
      for (const r of keys) {
        // The public encryption key, its ML-KEM-768 half and its X25519 half: no 16 bytes of it are in the file.
        const key = bech32.fromWords(bech32.decode(r.openKey as `${string}1${string}`, false).words)
        assert.equal(key.length, 1216)
        for (let i = 0; i + 16 <= key.length; i++) assert.ok(!file.includes(Buffer.from(key.subarray(i, i + 16))), `bytes ${i} to ${i + 16} of a key`)
      }
    }
    const args = (body: { private: string }) => stanzas(body).map((s) => s[1])
    assert.ok(args(one).every((a) => !args(two).includes(a)), 'fresh encapsulations each time')
    assert.equal(lockCount(one), 2, 'what shows: how many')
  })

  test('an envelope’s stanzas say mlkem768x25519, to anyone', async () => {
    const body = await lock({ text: 'x' }, [aliceOpening.openKey])
    const header = Buffer.from(body.private, 'base64url').toString('latin1').split('\n---')[0]!
    assert.match(header, /^age-encryption\.org\/v1\n-> mlkem768x25519 /)
  })

  test('each key adds about 2 KB, so the largest entry a host takes bounds how many keys an envelope holds', async () => {
    const keys = await Promise.all(Array.from({ length: 3 }, (_, i) => openingHalf(new Uint8Array(32).fill(i + 1))))
    const size = async (n: number) => canonical({ ...entry(alice, 'contact/many', null, T0), body: await lock({ text: 'x' }, keys.slice(0, n).map((r) => r.openKey)) }).length
    const [one, two, three] = [await size(1), await size(2), await size(3)]
    assert.ok(two - one > 2000 && two - one < 2200, `${two - one} bytes a key`)
    assert.equal(three - two, two - one, 'the same for each')
  })
})

describe('locked files', () => {
  const photo = Uint8Array.from({ length: 3000 }, (_, i) => (i * 11 + 5) & 255)
  const filesIn = (body: Body) => body.files as LockedFile[]

  test('a locked file is its bytes as an age file locked to one hybrid key made for it alone: outside, its own hash and size as application/octet-stream; only its key opens it', async () => {
    const { bytes, file } = await lockFile(photo, 'image/jpeg')
    assert.deepEqual(await openFile(bytes, file.key), photo, 'bytes in, bytes out')
    assert.deepEqual(lockedFileName(file), fileOf(bytes, LOCKED_FILE_TYPE), 'named outside by the locked bytes alone')
    assert.deepEqual([file.type, Object.keys(file).sort()], ['image/jpeg', ['key', 'sha256', 'size', 'type']])
    assert.match(file.key, FILE_KEY)
    assert.match(new TextDecoder().decode(bytes.subarray(0, 64)), /^age-encryption\.org\/v1\n-> mlkem768x25519 /)
    assert.equal(lockCount({ private: b64u.encode(bytes) }), 1, 'locked to one key')
    const again = await lockFile(photo, 'image/jpeg')
    assert.notEqual(again.file.sha256, file.sha256, 'locked again, the same bytes are another file, under another key')
    for (const key of [again.file.key, aliceOpening.identity]) await assert.rejects(openFile(bytes, key))
    await assert.rejects(openFile(bytes, 'AGE-SECRET-KEY-1' + 'Q'.repeat(58)), /hybrid identity/)
    await assert.rejects(lockFile(photo, 'Image/JPEG'), code('files'))
  })

  test('a locked entry names locked files: its hosts take, keep and serve the bytes, and each key it is locked to opens them, with their real type; outside, nothing says what they are', async () => {
    const host = await startHost({ now: () => T0 })
    try {
      const body = profileBody('maths', { hosts: [host.url], keys: [listed(['read'])] })
      const { bytes, file } = await lockFile(photo, 'image/jpeg')
      const locked = await lock({ text: 'The door code is on the photo.', files: [file] }, lockKeysOf(body))
      assert.deepEqual(locked.files, [lockedFileName(file)], 'lock() names them outside from the inside')
      assert.equal((await upload([host.url], bytes, LOCKED_FILE_TYPE))[0]!.error, 'unnamed', 'nothing names them yet')
      await write([host.url], [entry(alice, 'profile', body, T0), entry(alice, 'door/1', locked, T0)])
      assert.deepEqual((await upload([host.url], bytes, LOCKED_FILE_TYPE)).map((o) => o.ok), [true])
      assert.equal((await upload([host.url], bytes, 'image/jpeg'))[0]!.error, 'shape', 'its real type is no name a host knows')
      for (const hidden of ['image/jpeg', file.key, 'door code']) assert.ok(!host.dump().join('\n').includes(hidden), hidden)

      const folder = await readFolder([host.url], alice.address, T0)
      const onHost = folder.current.get('door/1')!.entry.body!
      assert.ok(isLocked(onHost))
      assert.deepEqual(filesOf(onHost), [lockedFileName(file)])
      const got = await fetchFile(folder.hosts, file.sha256)
      assert.equal(got!.type, LOCKED_FILE_TYPE)
      for (const identity of [aliceOpening.identity, access.identity]) {
        const [inside] = filesIn(await openLocked(onHost, identity))
        assert.deepEqual([inside!.type, await openFile(got!.bytes, inside!.key)], ['image/jpeg', photo])
      }
      await assert.rejects(openLocked(onHost, bobOpening.identity), 'a key it is not locked to finds no file key')
    } finally {
      await host.close()
    }
  })

  test('a new version, locked to other keys, names the same file with no new upload; a key removed opens the file still, while a host keeps it: it kept the key', async () => {
    const host = await startHost({ now: () => T0 })
    try {
      const { bytes, file } = await lockFile(photo, 'image/jpeg')
      const v1 = entry(alice, 'door/1', await lock({ text: 'first', files: [file] }, [aliceOpening.openKey, bobOpening.openKey]), T0)
      await write([host.url], [v1])
      await upload([host.url], bytes, LOCKED_FILE_TYPE)
      const bobsKey = filesIn(await openLocked(v1.body!, bobOpening.identity))[0]!.key
      const v2 = entry(alice, 'door/1', await lock({ text: 'second', files: [file] }, [aliceOpening.openKey]), T0 + 1)
      await write([host.url], [v2])
      assert.equal((await upload([host.url], bytes, LOCKED_FILE_TYPE))[0]!.message, 'already here', 'stored once')
      await assert.rejects(openLocked(v2.body!, bobOpening.identity), 'Bob opens no new version')
      assert.deepEqual(await openFile((await fetchFile([host.url], file.sha256))!.bytes, bobsKey), photo, 'what a key opened, it keeps: the file too')
    } finally {
      await host.close()
    }
  })

  test('outside, a locked body names locked files only [files]; inside, each is { sha256, type, size, key } [files]; and whoever opens it checks the outside names exactly the files it holds the keys to [files]', async () => {
    const { file } = await lockFile(photo, 'image/jpeg')
    const other = (await lockFile(photo, 'image/png')).file
    const keys = [aliceOpening.openKey]
    const locked = await lock({ text: 'x', files: [file] }, keys)
    assert.deepEqual(await openLocked(locked, aliceOpening.identity), { text: 'x', files: [file] })

    assert.throws(() => entry(alice, 'door/1', { ...locked, files: [{ ...lockedFileName(file), type: 'image/jpeg' }] }, T0), code('files'), 'a host and every reader refuse it')
    assert.ok(entry(alice, 'door/1', { private: 'x', about: 'public', files: [fileOf(photo, 'image/jpeg')] }, T0), 'with any other field beside them, a body is not locked, and its files are public')

    for (const files of [[fileOf(photo, 'image/jpeg')], [{ ...file, key: 'x' }], [{ ...file, more: 1 }], [{ ...file, type: 'image' }], 'x']) {
      await assert.rejects(lock({ text: 'x', files } as Body, keys), code('files'), JSON.stringify(files))
    }
    const outsides = [undefined, [], [lockedFileName(other)], [lockedFileName(file), lockedFileName(other)], [{ ...lockedFileName(file), size: file.size + 1 }]]
    for (const files of outsides) await assert.rejects(openLocked({ private: locked.private, ...(files && { files }) }, aliceOpening.identity), code('files'), JSON.stringify(files))
    const bare = await lock({ text: 'x' }, keys)
    await assert.rejects(openLocked({ ...bare, files: [lockedFileName(file)] }, aliceOpening.identity), code('files'), 'naming a file it holds no key to')
    assert.equal(await seedOf({ ...(await lock({ seed: b64u.encode(SEED) }, keys)), files: [lockedFileName(file)] }, aliceOpening.identity), null, 'a seed entry that names a file names no seed')
  })
})

/** A random id, as an app makes one: 16 random bytes in hex. */
const randomId = () => Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('hex')

describe('notes and the Profiles folder: locked entries at random paths', () => {
  test('a note about an access key is locked to the main key alone and names its key inside: the key it is about cannot open it, nor find it; the app lists and opens', async () => {
    const host = await startHost({ now: () => T0 })
    try {
      const body = profileBody('maths', { hosts: [host.url], keys: [listed(['read', 'write'])] })
      const about = { key: access.address, holder: 'my tutoring AI', since: T0 }
      const note = entry(alice, `key/${randomId()}`, await lock(about, [aliceOpening.openKey]), T0)
      await write([host.url], [entry(alice, 'profile', body, T0), note])
      assert.match(note.path, /^key\/[0-9a-f]{32}$/)
      assert.ok(!note.path.includes(access.address.slice(0, 8)), 'the path names nothing')
      await assert.rejects(openLocked(note.body!, access.identity), 'a key that can read opens no note: a note is locked to the main key alone')
      // The app finds the note about a key by opening each entry under key/.
      const folder = await readFolder([host.url], alice.address, T0)
      const notes = await Promise.all([...folder.current].filter(([path]) => path.startsWith('key/')).map(async ([, c]) => openLocked(c.entry.body!, aliceOpening.identity)))
      assert.deepEqual(notes.filter((n) => n.key === access.address), [about])
    } finally {
      await host.close()
    }
  })

  test("the Profiles folder: the empty label's folder, its profile entry holding only hosts, a stamp in it locked to its own encryption key at a random path, and no entry for a profile; a new device finds each profile from the seed and the labels it knows, and reading writes nothing", async () => {
    const profiles = await mainKey(SEED, '')
    const opening = await openingHalf(profiles.secret)
    assert.equal(profiles.address, KEYS.mainKeys[2].address)
    const host = await startHost({ now: () => T0 })
    try {
      // A stamp whose verifier added fields an entry's narrowed JSON cannot spell, a fraction and a
      // key with `_`: kept as text, it fits whole.
      const added = { stampNumber: '7', facts: '9', verifier: KEYS.serviceKey.address, verifierName: 'verifier-a.example', signature: { r8: ['1', '2'], s: '3' }, score: 0.97, checked_at: '2026-10-01' }
      assert.throws(() => canonical(added), /whole|key/, 'not as JSON in a body')
      const text = JSON.stringify(stampToJson(stampFromJson(added)))
      const stamp = { stamp: text }
      // Making tutoring/seller writes its own folder alone: nothing goes in the Profiles folder for it.
      await write([host.url], [entry(alice, 'profile', profileBody('maths', { hosts: [host.url] }), T0)])
      await write([host.url], [
        entry(profiles, 'profile', { hosts: [host.url] }, T0),
        entry(profiles, `stamp/${randomId()}`, await lock(stamp, [opening.openKey]), T0),
      ])
      // A new device: the seed gives the Profiles folder's key, and its folder gives the stamp.
      const again = await mainKey(SEED, '')
      const folder = await readFolder([host.url], again.address, T0)
      assert.deepEqual(folder.hosts, [host.url])
      assert.equal(folder.current.get('profile')!.entry.body!.openKey, undefined, 'no openKey: it takes no inbox entries')
      const { identity } = await openingHalf(again.secret)
      const opened = await Promise.all([...folder.current].filter(([path]) => path !== 'profile').map(async ([path, c]) => [path.split('/')[0], await openLocked(c.entry.body!, identity)] as const))
      assert.deepEqual(Object.fromEntries(opened), { stamp }, 'its stamp, and no entry for a profile')
      const back = stampFromJson(JSON.parse(opened[0]![1].stamp as string))
      assert.deepEqual([back.score, back.checked_at], [0.97, '2026-10-01'], 'what the verifier added comes back as it wrote it')
      const stampEntry = [...folder.current].find(([path]) => path.startsWith('stamp/'))![1]
      for (const other of [aliceOpening.identity, access.identity]) await assert.rejects(openLocked(stampEntry.entry.body!, other), 'only its own encryption key opens it')
      // Nothing in the Profiles folder names a label or a profile.
      const inIt = (await readAll(host.url, { profile: profiles.address })).entries.map((c) => canonical(c.entry)).join('\n')
      for (const named of ['tutoring', alice.address]) assert.ok(!inIt.includes(named))

      // Its profiles: for each label it knows, the seed gives the address, and the host says
      // whether it holds that folder. The labels stand in for the markets repo's list.
      const held = host.dump()
      const found: string[] = []
      for (const label of ['personal', 'tutoring/tutor', 'tutoring/student', 'tutoring/seller', 'tutoring/buyer']) {
        const { address } = await mainKey(SEED, label)
        if ((await readFolder([host.url], address, T0)).current.has('profile')) found.push(label)
      }
      assert.deepEqual(found, ['tutoring/seller'])
      assert.deepEqual(host.dump(), held, 'reading writes nothing')
    } finally {
      await host.close()
    }
  })
})

const first = await mainKey(SEED, '')
const firstOpening = await openingHalf(first.secret)
const backup = await mainKey(BACKUP_SEED, '')
const backupOpening = await openingHalf(backup.secret)
/** A seed entry's body: the seed in base64url without padding, locked to the backup folder's own public encryption key alone. */
const seedBody = (seed: Uint8Array) => lock({ seed: b64u.encode(seed) }, [backupOpening.openKey])

describe('the seed entry: a backup, a second seed whose Profiles folder holds the first', () => {

  test("a device holding only the backup seed reaches the first seed and finds its profiles as usual; the first seed's folder is unchanged, and nothing in the backup's names it", async () => {
    const host = await startHost({ now: () => T0 + MINUTE })
    try {
      await write([host.url], [entry(first, 'profile', { hosts: [host.url] }, T0), entry(alice, 'profile', profileBody('maths', { hosts: [host.url] }), T0)])
      const firstSeeds = async () => Promise.all([first, alice].map(async (k) => (await readAll(host.url, { profile: k.address })).entries.map((c) => c.id)))
      const before = await firstSeeds()
      await write([host.url], [entry(backup, 'profile', { hosts: [host.url] }, T0 + MINUTE), entry(backup, SEED_PATH, await seedBody(SEED), T0 + MINUTE)])
      assert.deepEqual(await firstSeeds(), before, 'nothing moves in the first seed')

      // A new device, holding only the backup seed: its Profiles folder's seed entry gives the first.
      const again = await mainKey(BACKUP_SEED, '')
      const { identity } = await openingHalf(again.secret)
      const folder = await readFolder([host.url], again.address, T0 + MINUTE)
      const seed = await seedOf(folder.current.get(SEED_PATH)?.entry.body, identity)
      assert.deepEqual(seed, SEED)
      // Its profiles, as usual: for a label it knows, the seed gives the address, and the host
      // holds that folder.
      const seller = await mainKey(seed!, 'tutoring/seller')
      assert.equal(seller.address, alice.address)
      assert.ok((await readFolder([host.url], seller.address, T0 + MINUTE)).current.has('profile'))

      // Nothing in the backup's folder names the first: not its seed, in any spelling, nor an address.
      const held = (await readAll(host.url, { profile: again.address })).entries.map((c) => canonical(c.entry)).join('\n')
      for (const named of [b64u.encode(SEED), hex.encode(SEED), first.address, alice.address]) assert.ok(!held.includes(named))
      // Only the backup folder's own encryption key opens it.
      for (const other of [firstOpening.identity, aliceOpening.identity, access.identity]) assert.equal(await seedOf(folder.current.get(SEED_PATH)!.entry.body, other), null)
    } finally {
      await host.close()
    }
  })

  test("an app may keep each backup it made in the first seed's Profiles folder, so the first passkey lists and ends them; ending takes back nothing a host still keeps", async () => {
    const host = await startHost({ now: () => T0 + MINUTE })
    try {
      const kept = `backup/${randomId()}`
      await write([host.url], [
        entry(first, 'profile', { hosts: [host.url] }, T0),
        entry(first, kept, await lock({ seed: b64u.encode(BACKUP_SEED) }, [firstOpening.openKey]), T0),
        entry(backup, 'profile', { hosts: [host.url] }, T0),
        entry(backup, SEED_PATH, await seedBody(SEED), T0),
      ])
      // The first passkey lists its backups: each backup/ entry, checked as a seed entry is.
      const mine = await readFolder([host.url], first.address, T0)
      const backups = await Promise.all([...mine.current].filter(([path]) => path.startsWith('backup/')).map(([, c]) => seedOf(c.entry.body, firstOpening.identity)))
      assert.deepEqual(backups, [BACKUP_SEED])

      // It ends one: the backup's seed entry deleted, by the backup's own key, then its own entry for it.
      const ending = await mainKey(backups[0]!, '')
      await write([host.url], [entry(ending, SEED_PATH, null, T0 + MINUTE), entry(first, kept, null, T0 + MINUTE)])
      const after = await readFolder([host.url], backup.address, T0 + MINUTE)
      assert.equal(after.current.get(SEED_PATH)!.entry.body, null)
      assert.equal(await seedOf(after.current.get(SEED_PATH)!.entry.body, backupOpening.identity), null, 'the backup names no seed now')
      assert.equal((await readFolder([host.url], first.address, T0 + MINUTE)).current.get(kept)!.entry.body, null)

      // Ending takes back nothing: while the host keeps the old version, the backup still opens it.
      const old = (await readAll(host.url, { profile: backup.address })).entries.find((c) => c.entry.path === SEED_PATH && c.entry.body !== null)!
      assert.deepEqual(await seedOf(old.entry.body, backupOpening.identity), SEED)
    } finally {
      await host.close()
    }
  })

  test("seedOf names no seed unless the body is locked to the folder's own opening half alone and holds 32 bytes in base64url without padding, and nothing else", async () => {
    const id = backupOpening.identity
    const alone = [backupOpening.openKey]
    const spelled = b64u.encode(SEED)
    // The last character carries 4 bits and 2 zero bits: flip one of those, and the bytes are the same.
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    const flipped = spelled.slice(0, -1) + alphabet[alphabet.indexOf(spelled.at(-1)!) ^ 1]
    assert.deepEqual(await seedOf(await seedBody(SEED), id), SEED)
    const refused: Array<[string, Body | null | undefined]> = [
      ['no entry', undefined],
      ['a delete', null],
      ['not locked', { seed: spelled }],
      ['locked to two keys, its own among them', await lock({ seed: spelled }, [backupOpening.openKey, firstOpening.openKey])],
      ['locked to another key', await lock({ seed: spelled }, [firstOpening.openKey])],
      ['another field beside seed', await lock({ seed: spelled, time: T0 }, alone)],
      ['31 bytes', await lock({ seed: b64u.encode(SEED.subarray(1)) }, alone)],
      ['33 bytes', await lock({ seed: b64u.encode(new Uint8Array(33)) }, alone)],
      ['hex', await lock({ seed: hex.encode(SEED) }, alone)],
      ['padded', await lock({ seed: spelled + '=' }, alone)],
      ['a second spelling of the same bytes', await lock({ seed: flipped }, alone)],
      ['a number', await lock({ seed: 7 }, alone)],
    ]
    for (const [why, body] of refused) assert.equal(await seedOf(body, id), null, why)
  })
})

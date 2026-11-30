// The inbox: anyone leaves an inbox entry in a folder whose profile entry has openKey; the message
// inside is locked to openKey and to every key listed with read-inbox, and signed by the sender's
// main key or a key its profile entry lists with message, the folder it is to among its signed
// fields. Anyone lists an inbox; only the envelopes protect it. A message may carry locked files,
// each with its type and key beside its body; an entry in the sender's folder names them outside,
// and the inbox entry none. Here, the client's side, against the minimal host (host.ts); each
// check a host runs is the host check's (check.test.ts).

import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { accessKey } from '@foundationforest/keys'
import { fetchFile, leave, readAll, readFolder, readInbox, upload, write } from '../src/client.ts'
import { FolderError } from '../src/fail.ts'
import { LOCKED_FILE_TYPE, fileOf, filesOf, lockedFileName } from '../src/files.ts'
import { checkMessage, decodeInbox, encodeInbox, inboxId, messageSigningInput, senderCounts, signMessage } from '../src/inbox.ts'
import { canonical } from '../src/canonical.ts'
import { inboxEntry, inboxEntryOf, lock, lockFile, openFile, openInbox, openLocked } from '../src/locked.ts'
import { inboxLockKeysOf, lockKeysOf } from '../src/profile.ts'
import { signAs } from '../src/entry.ts'
import { entry } from '../src/write.ts'
import { MINUTE, T0, access, alice, aliceBuyer, aliceBuyerOpening, aliceOpening, bob, bobOpening, listed, profileBody, stranger } from './fixtures.ts'
import { startHost } from './helpers.ts'

const code = (c: string) => (err: unknown) => err instanceof FolderError && err.code === c
/** Alice's profile entry body: her public encryption key, and her access key able to read her inbox. */
const alicesProfile = profileBody('maths', { keys: [listed(['read-inbox', 'write'])] })
/** Bob's profile entry body: it lists a key of his own that can message as him. */
const bobsKey = await accessKey(new Uint8Array(64).fill(0x2e))
const bobsProfile = { market: 'tutoring', role: 'buyer', hosts: ['https://host-b.example'], openKey: bobOpening.openKey, keys: [listed(['message'], bobsKey)] }
const toAlice = (text: string, from: Parameters<typeof inboxEntry>[0] = bob, time = T0) => inboxEntry(from, alice.address, { text }, time, alicesProfile, 'https://host-b.example')

describe('messages', () => {
  test('an inbox entry names only the folder it is to, and no time; its message, locked inside, names its sender and its folder and is signed by it', async () => {
    const e = await toAlice('Is Tuesday at six free?')
    assert.deepEqual(Object.keys(e).sort(), ['private', 'to', 'v'])
    assert.ok(!encodeInbox(e).includes(bob.address), 'the sender is locked inside')
    const opened = await openInbox(e, aliceOpening.identity)
    assert.deepEqual([opened.to, opened.message.from, opened.message.to, opened.message.host, opened.message.time, opened.message.body.text], [alice.address, bob.address, alice.address, 'https://host-b.example', T0, 'Is Tuesday at six free?'])
    assert.equal(opened.id, inboxId(e))
    assert.match(opened.id, /^[0-9a-f]{64}$/, 'lowercase hex, as an entry’s id')
    assert.equal(opened.id, decodeInbox(encodeInbox(e)).id)
  })

  test('it is locked to the main key and to each key listed with read-inbox: each opens it; the person’s other profile and a key that only writes do not', async () => {
    const writer = await accessKey(new Uint8Array(64).fill(0x2f))
    const body = profileBody('maths', { keys: [listed(['read-inbox']), listed(['write', 'read'], writer)] })
    const e = await inboxEntry(bob, alice.address, { text: 'hi' }, T0, body)
    for (const identity of [aliceOpening.identity, access.identity]) assert.equal((await openInbox(e, identity)).message.body.text, 'hi')
    for (const identity of [aliceBuyerOpening.identity, writer.identity]) await assert.rejects(openInbox(e, identity))
  })

  test('a folder whose profile entry has no openKey takes no inbox entries: a sender locks nothing to it', async () => {
    await assert.rejects(inboxEntry(bob, alice.address, { text: 'hi' }, T0, profileBody('maths', { openKey: null })), code('no_inbox'))
    await assert.rejects(inboxEntry(bob, alice.address, { text: 'hi' }, T0, null), code('no_inbox'))
  })

  test('a message names its folder among its signed fields: moved to another inbox, it is no longer its sender’s', async () => {
    const e = await toAlice('for Alice only')
    const { message } = await openInbox(e, aliceOpening.identity)
    assert.equal(message.to, alice.address)
    assert.equal(checkMessage(message), true)
    assert.equal(checkMessage({ ...message, to: aliceBuyer.address }), false, 'to is signed')
    // Alice locks Bob's message to her other profile, as if Bob had written there: refused [to].
    const moved = { v: 1 as const, to: aliceBuyer.address, ...(await lock(message, [aliceBuyerOpening.openKey])) }
    await assert.rejects(openInbox(moved, aliceBuyerOpening.identity), code('to'))
    // And with its to changed to match: its signature no longer holds [signature].
    const rewritten = { v: 1 as const, to: aliceBuyer.address, ...(await lock({ ...message, to: aliceBuyer.address }, [aliceBuyerOpening.openKey])) }
    await assert.rejects(openInbox(rewritten, aliceBuyerOpening.identity), code('signature'))
  })

  test('a message is exact: its fields, a body that is an object, host an origin, key an access key; the key must be the one named', async () => {
    assert.throws(() => signMessage(bob, alice.address, 'hi' as never, T0), code('body'))
    assert.throws(() => signMessage(bob, 'not an address', { text: 'hi' }, T0), code('key'))
    assert.throws(() => signMessage(bob, alice.address, { text: 'hi' }, T0, 'https://a.example/inbox'), code('shape'))
    assert.throws(() => signMessage(bob, alice.address, { text: 'hi' }, T0, 'http://a.example'), code('shape'))
    assert.throws(() => signMessage({ ...bob, address: alice.address }, alice.address, { text: 'hi' }, T0), /not the one named to sign/)
    const m = signMessage(bob, alice.address, { text: 'hi' }, T0)
    const locked = async (value: object) => ({ v: 1 as const, to: alice.address, ...(await lock(value as never, [aliceOpening.openKey])) })
    await assert.rejects(openInbox(await locked({ ...m, path: 'x' }), aliceOpening.identity), code('shape'))
    await assert.rejects(openInbox(await locked({ ...m, key: bob.address }), aliceOpening.identity), code('key'), 'key is never from’s own main key')
    const unsigned = { from: bob.address, to: alice.address, time: T0, body: { text: 'hi' } }
    const posing = { ...unsigned, sig: signAs(stranger, stranger.address, messageSigningInput(unsigned)) }
    await assert.rejects(openInbox(await locked(posing), aliceOpening.identity), code('signature'), 'a key that is not from’s, unnamed')
  })

  test('an access key messages as its profile only while that profile’s entry lists it with message and it has not ended: the recipient’s app checks', async () => {
    const e = await toAlice('from Bob’s assistant', { profile: bob.address, key: bobsKey })
    const { message } = await openInbox(e, aliceOpening.identity)
    assert.deepEqual([message.from, message.key], [bob.address, bobsKey.address])
    assert.equal(senderCounts(message, bobsProfile), true)
    assert.equal(senderCounts(message, { ...bobsProfile, keys: [listed(['write'], bobsKey)] }), false, 'listed, but not with message')
    assert.equal(senderCounts(message, { ...bobsProfile, keys: [] }), false, 'removed')
    assert.equal(senderCounts(message, { ...bobsProfile, keys: [{ ...listed(['message'], bobsKey), until: message.time + MINUTE }] }), false, 'ended, even after the message’s time: nothing refuses the date its key wrote')
    assert.equal(senderCounts(message, null), false, 'no profile entry')
    const fromMain = (await openInbox(await toAlice('from Bob himself'), aliceOpening.identity)).message
    assert.equal(senderCounts(fromMain, null), true, 'the main key need not be listed')
  })
})

describe('leave and list', () => {
  test('a sender reads the profile entry, locks to its keys, leaves the entry with each host; anyone lists it; the main key and a read-inbox key open it; no host reads it, and no folder lists it', async () => {
    const h1 = await startHost({ now: () => T0 })
    const h2 = await startHost({ now: () => T0 })
    try {
      const body = { ...alicesProfile, hosts: [h1.url, h2.url] }
      await write([h1.url, h2.url], [entry(alice, 'profile', body, T0)])
      // Bob's app knows one host; the profile entry gives the rest, and the keys to lock to.
      const folder = await readFolder([h1.url], alice.address, T0)
      const e = await inboxEntry(bob, alice.address, { text: 'Is Tuesday at six free?' }, T0, folder.current.get('profile')!.entry.body!)
      assert.deepEqual((await leave(folder.hosts, [e])).map((o) => o.results.map((r) => r.error ?? 'ok')), [['ok'], ['ok']])
      for (const h of [h1, h2]) {
        const page = await readInbox(h.url, alice.address)
        assert.deepEqual(page.refused, [])
        assert.equal(page.entries.length, 1)
        for (const identity of [aliceOpening.identity, access.identity]) assert.equal((await openInbox(page.entries[0]!.entry, identity)).message.body.text, 'Is Tuesday at six free?')
        assert.ok(!h.dump().join('\n').includes('Tuesday'))
        assert.ok(!h.dump().join('\n').includes(bob.address), 'nor who wrote')
        assert.equal((await readAll(h.url)).entries.length, 1, 'an inbox entry is not an entry of a folder')
      }
    } finally {
      await h1.close()
      await h2.close()
    }
  })

  test('an inbox lists after the cursor, in arrival order, paged as the host chooses, one folder’s', async () => {
    const h = await startHost({ now: () => T0 })
    h.page = 2
    try {
      const buyerProfile = { market: 'tutoring', role: 'buyer', hosts: [h.url], openKey: aliceBuyerOpening.openKey }
      await write([h.url], [entry(alice, 'profile', { ...alicesProfile, hosts: [h.url] }, T0), entry(aliceBuyer, 'profile', buyerProfile, T0)])
      const texts = ['one', 'two', 'three', 'four', 'five']
      for (const [i, text] of texts.entries()) {
        const forBuyer = await inboxEntry(bob, aliceBuyer.address, { text: 'for the buyer' }, T0 + i, buyerProfile)
        await leave([h.url], i === 2 ? [forBuyer, await toAlice(text, bob, T0 + i)] : [await toAlice(text, i % 2 ? { profile: bob.address, key: bobsKey } : bob, T0 + i)])
      }
      const got: string[] = []
      let cursor = 0
      for (let pages = 0; ; pages++) {
        const page = await readInbox(h.url, alice.address, { after: cursor })
        assert.ok(page.entries.length <= 2)
        for (const c of page.entries) got.push((await openInbox(c.entry, aliceOpening.identity)).message.body.text as string)
        if (page.cursor === cursor) {
          assert.equal(pages, 3)
          break
        }
        cursor = page.cursor
      }
      assert.deepEqual(got, texts)
      assert.deepEqual((await readInbox(h.url, alice.address, { after: cursor })).entries, [], 'nothing new since the cursor')
      assert.equal((await readInbox(h.url, aliceBuyer.address)).entries.length, 1)
    } finally {
      await h.close()
    }
  })

  test('a host that slips in an inbox entry for another folder, or one not canonical: the reader refuses each', async () => {
    const h = await startHost({ now: () => T0 })
    try {
      await write([h.url], [entry(alice, 'profile', { ...alicesProfile, hosts: [h.url] }, T0)])
      const e = await toAlice('real')
      await leave([h.url], [e])
      const toBob = await inboxEntry(alice, bob.address, { text: 'x' }, T0, bobsProfile)
      const serve = h.readInbox.bind(h)
      h.readInbox = (to, after) => {
        const out = serve(to, after)
        return { lines: [...out.lines, encodeInbox(toBob), JSON.stringify(e, null, 1).replaceAll('\n', '')], cursor: out.cursor }
      }
      const page = await readInbox(h.url, alice.address)
      assert.equal(page.entries.length, 1)
      assert.deepEqual(page.refused.map((r) => r.reason), ['to', 'canonical'])
      assert.deepEqual(await openLocked({ private: page.entries[0]!.entry.private }, aliceOpening.identity).then((m) => m.body), { text: 'real' })
    } finally {
      await h.close()
    }
  })
})

describe('files in messages', () => {
  const photo = Uint8Array.from({ length: 3000 }, (_, i) => (i * 13 + 1) & 255)
  /** Bob's profile on his own host, which Alice's app reads for his hosts. */
  const bobOn = (url: string) => ({ ...bobsProfile, hosts: [url] })

  test('a message names its files inside only; the sender’s locked copy names them outside, on the sender’s hosts; the inbox shows no hash; the recipient fetches each from the sender’s host and opens it', async () => {
    const aliceHost = await startHost({ now: () => T0 })
    const bobHost = await startHost({ now: () => T0 })
    try {
      const body = profileBody('maths', { hosts: [aliceHost.url], keys: [listed(['read-inbox'])] })
      await write([aliceHost.url], [entry(alice, 'profile', body, T0)])
      await write([bobHost.url], [entry(bob, 'profile', bobOn(bobHost.url), T0)])

      // Bob: lock the photo once, sign the message, keep his locked copy, upload, then leave it.
      const locked = await lockFile(photo, 'image/jpeg')
      const message = signMessage(bob, alice.address, { text: 'This one?' }, T0, bobHost.url, [locked.file])
      const copy = await lock(message, [bobOpening.openKey])
      assert.deepEqual(copy.files, [lockedFileName(locked.file)], 'the copy names the file outside')
      await write([bobHost.url], [entry(bob, 'sent/1', copy, T0)])
      assert.deepEqual((await upload([bobHost.url], locked.bytes, LOCKED_FILE_TYPE)).map((o) => o.ok), [true])
      const left = await inboxEntryOf(message, body)
      assert.deepEqual(Object.keys(left).sort(), ['private', 'to', 'v'], 'the inbox entry names no file')
      await leave([aliceHost.url], [left])
      for (const hidden of [locked.file.sha256, locked.file.key, 'image/jpeg', bob.address]) assert.ok(!aliceHost.dump().join('\n').includes(hidden), hidden)
      assert.equal((await upload([aliceHost.url], locked.bytes, LOCKED_FILE_TYPE))[0]!.error, 'unnamed', 'Alice’s host keeps nothing for the message')

      // Alice's app, or her access key: the message gives the key; the sender's host, the bytes.
      const [listedEntry] = (await readInbox(aliceHost.url, alice.address)).entries
      for (const identity of [aliceOpening.identity, access.identity]) {
        const { message: got } = await openInbox(listedEntry!.entry, identity)
        assert.deepEqual([got.body, got.files], [{ text: 'This one?' }, [locked.file]])
        const fetched = await fetchFile([got.host!], got.files![0]!.sha256)
        assert.deepEqual(await openFile(fetched!.bytes, got.files![0]!.key), photo)
      }
      assert.deepEqual(await openLocked(copy, bobOpening.identity), message, 'Bob’s copy is the signed message itself')
    } finally {
      await aliceHost.close()
      await bobHost.close()
    }
  })

  test('the sender’s copy keeps the file: deleted, its host takes the bytes no more; a recipient keeps its own by locking it again into its own folder, a new key and a new hash', async () => {
    const aliceHost = await startHost({ now: () => T0 })
    const bobHost = await startHost({ now: () => T0 })
    try {
      const body = profileBody('maths', { hosts: [aliceHost.url] })
      await write([aliceHost.url], [entry(alice, 'profile', body, T0)])
      const locked = await lockFile(photo, 'image/jpeg')
      const message = signMessage(bob, alice.address, { text: 'This one?' }, T0, bobHost.url, [locked.file])
      await write([bobHost.url], [entry(bob, 'profile', bobOn(bobHost.url), T0), entry(bob, 'sent/1', await lock(message, [bobOpening.openKey]), T0)])
      await upload([bobHost.url], locked.bytes, LOCKED_FILE_TYPE)
      await leave([aliceHost.url], [await inboxEntryOf(message, body)])

      // Alice keeps her own: the photo locked again, into her folder, on her host.
      const { message: got } = await openInbox((await readInbox(aliceHost.url, alice.address)).entries[0]!.entry, aliceOpening.identity)
      const opened = await openFile((await fetchFile([got.host!], got.files![0]!.sha256))!.bytes, got.files![0]!.key)
      const kept = await lockFile(opened, got.files![0]!.type)
      assert.notEqual(kept.file.sha256, locked.file.sha256, 'a new hash: it links nothing')
      assert.notEqual(kept.file.key, locked.file.key, 'and a new key')
      await write([aliceHost.url], [entry(alice, 'kept/1', await lock({ text: got.body.text!, files: [kept.file] }, lockKeysOf(body)), T0)])
      assert.deepEqual((await upload([aliceHost.url], kept.bytes, LOCKED_FILE_TYPE)).map((o) => o.ok), [true])

      // Bob deletes his copy: no current entry names the file, so his host takes it no more, and
      // drops it after its keep days.
      await write([bobHost.url], [entry(bob, 'sent/1', null, T0 + 1)])
      assert.equal((await upload([bobHost.url], locked.bytes, LOCKED_FILE_TYPE))[0]!.error, 'unnamed')
      assert.deepEqual(filesOf(aliceHost.view(alice.address).current.get('kept/1')!.entry.body), [lockedFileName(kept.file)], 'Alice’s own stays named')
    } finally {
      await aliceHost.close()
      await bobHost.close()
    }
  })

  test('an inbox entry names no file [shape]; a message names each { sha256, type, size, key } [files], and signs each one’s type and key [signature]', async () => {
    const { file } = await lockFile(photo, 'image/jpeg')
    const left = await inboxEntryOf(signMessage(bob, alice.address, { text: 'x' }, T0, undefined, [file]), alicesProfile)
    assert.throws(() => decodeInbox(canonical({ ...left, files: [lockedFileName(file)] })), code('shape'))

    // Another type or key, changed after signing, breaks the message's signature.
    const signed = signMessage(bob, alice.address, { text: 'x' }, T0, undefined, [file])
    const forged = { ...signed, files: [{ ...file, type: 'image/png' }] }
    await assert.rejects(openInbox({ v: 1, to: alice.address, private: (await lock(forged, inboxLockKeysOf(alicesProfile))).private }, aliceOpening.identity), code('signature'))

    for (const files of [[{ ...file, key: 'nope' }], [fileOf(photo, 'image/jpeg')], [{ ...file, more: 1 }]]) {
      assert.throws(() => signMessage(bob, alice.address, { text: 'x' }, T0, undefined, files as never), code('files'), JSON.stringify(files))
    }
    await assert.rejects(inboxEntryOf({ ...signed, files: 'x' } as never, alicesProfile), code('files'))
  })
})

# proofs

Part of [Forest's standard](../README.md).

## What it is

Four zero-knowledge proofs a person's device makes from the seed and anyone checks. A
zero-knowledge proof shows that something is true of a secret without showing the secret. Each is
one statement with its own circuit and its own setup, in `verification/`, `reports/`, `trust/` and
`facts/`. All four are one package, `@foundationforest/proofs`, since they share their pieces:
`src/` is the one client, which talks to no network.

## How it works

| Proof | What it says | Who makes it | Where it is shown |
|---|---|---|---|
| The verification | A verifier signed a stamp for the seed behind this profile | The person's device, from the seed and a stamp | In the profile's own profile entry |
| The reports proof | For every label on this list, the reports on my profile under it are counted, and they add up to this | The person's device, from the seed and an index's reports list | In the profile entry of a profile of the same seed; the main way is the person's one profile outside any market |
| The trust proof | My profile under this label is in this index's trust list with these numbers | The person's device, from the seed and an index's trust list | In the profile entry of another profile of the same seed |
| The facts proof | These facts are in a stamp a verifier signed for my seed, and I made this for you at this time | The person's device, from the seed and a stamp with its list of facts | To the one reader it is made for; the main way is in a message |

Each needs the seed, so only the person's own device makes one.

- The device makes a proof from the seed's number ([keys](../keys/README.md#the-recipe)), so the
  seed never leaves it. Inside every proof, each profile's key is worked out from the seed as keys/
  derives it, so a proof holds only for profiles of the seed behind it, and a second key for the
  same label has no proof.
- No chain is touched: a profile shows its verifications, its reports proofs and its trust proofs in
  its profile entry ([folders](../folders/README.md#proofs)), and whoever reads them checks them.
  The entry takes any circuit's proofs, and a reader skips one it does not know: these three are
  ours, and anyone can add one. A facts proof goes to the one reader it is made for
  ([folders](../folders/README.md#the-inbox)).
- All four are built with circom 2.2.3, the circuit language; Groth16, a kind of proof that is
  small and quick to check, on BN254; and the Poseidon and Merkle pieces of Semaphore, a
  zero-knowledge identity library.
- A circuit never changes after its setup. A new version is a new circuit under a new name, with a
  setup of its own, and a profile can show a proof of each.

### The stamp and the verification

```
device ── its stamp number for the verifier ──▶ verifier
verifier ── a stamp signed for that stamp number ──▶ device
device ── the verification, for one profile ──▶ its profile entry, for anyone to check
```

Anyone can sign stamps, and whoever does is a verifier. The main way is a verifier that checks one
human per seed and signs them one stamp (one is in
[services](https://github.com/foundationforest/services)). Others could too: a university could
stamp its graduates, a medical board its doctors, an event its ticket holders. A verifier decides
whom it signs for and how many stamps each gets; a reader decides which verifiers count.

**The stamp** is *stamp number, facts, the verifier's name*, signed by the verifier:

- The stamp number is `Poseidon(the seed's number, name hash)`
  ([keys](../keys/README.md#the-recipe)). The device sends it once: the verifier learns nothing
  else derived from the seed, and sees the same number each time for that person.
- The facts are one number below BN254's scalar order, whatever the verifier puts there. One that
  wants its people to show facts makes it from a list (Facts as a list, below); from any other
  number, no fact can be shown. Every proof keeps the number private.
- The verifier signs `Poseidon(name hash, stamp number, facts)` by EdDSA-Poseidon, with its service
  key on Baby Jubjub ([keys](../keys/README.md#service-keys)) (`signStamp`). It hashes the stamp
  itself, its name hash first, and never signs a raw number someone hands it, so nothing it signs
  for another purpose can pass as a stamp. Whoever holds its key can sign stamps for people who do
  not exist.
- The person keeps the stamp on their device as JSON, `{ stampNumber, facts, verifier,
  verifierName, signature: { r8: [x, y], s } }`, big numbers in decimal text and the verifier's key
  as its address (`stampToJson`, `stampFromJson`, which refuses these fields in any other shape).
  Fields the verifier adds beside them pass through unchanged, so the person keeps what `facts` was
  made from, a list of facts under `factList`. A verifier that keeps what it signed may hand a stamp
  back by its stamp number.

**Facts as a list.** A verifier that wants its people to show facts makes `facts` from a list
(`factsNumber`):

- **A fact** is a name, a value and a salt. The name and the value are text, and each enters as its
  number, as keys/ makes a text's number ([keys](../keys/README.md#the-recipe)), with nothing
  joined. The salt is a random number below BN254's scalar order, which the verifier draws for each
  fact (`newFact`), so the facts number says nothing to someone who can guess the rest of the list.
- **A leaf** is `Poseidon(name's number, value's number, salt)`. The list's leaves, in order, then
  0s, fill the 256 leaves of a tree of depth 8, each node `Poseidon(left, right)`; its root is the
  facts number. A list holds up to 256 facts.
- **The list sits beside the stamp** in its JSON, as `factList: [{ name, value, salt }]`, the salt
  in decimal text. The list is not signed; its root is. `factListOf` reads it, and refuses a list
  that does not make the stamp's facts.
- **Each verifier names its own facts** and publishes the names. The standard holds no shared list
  of names.

**The verification** proves, showing neither the seed nor the stamp: *I know a seed and a stamp
this verifier signed under its name for the stamp number the seed gives at that name, and this
profile's key is the one the seed gives for this label.* A reader computes the scope and the name
hash itself from the label and the name, so a proof counts for one label at one verifier.

[`verification/verification.circom`](verification/verification.circom):

| | Signals |
|---|---|
| Private | `seed`, the seed's number; the stamp's `facts`; the verifier's signature, `R8x`, `R8y`, `S` |
| Public, in this order | `profileX`, `profileY`; `verifierX`, `verifierY`; `scope`; `verifierNameHash` |

1. The stamp number is `Poseidon(seed, verifierNameHash)`.
2. circomlib's `EdDSAPoseidonVerifier`, unchanged, checks that the verifier's key signed
   `Poseidon(verifierNameHash, stamp number, facts)`.
3. `Poseidon(seed, scope)` is split into bits by `Num2Bits_strict`, its lowest 250 go to circomlib's
   `EscalarMulFix(250, Base8)`, and the point must be `(profileX, profileY)`. The strict split
   matters: about a third of numbers below the field also have a 254-bit spelling, themselves plus
   the field's order, and plain `Num2Bits` would let a prover pick it and get a second key for the
   label.

`proveVerification` refuses a stamp for another seed or verifier name, or one its verifier did not
sign. `checkVerification` takes the verifier's key and the profile each as an address or a point.


### The lists an index publishes

An index reads profiles' entries, works out what it chooses, and publishes lists. Any index may
publish them; a proof names the root it used, and means only what that index says its list holds.

- **A key's number** is the lowest 252 bits of its x, the point its address names (`keyNumber`).
  Only one point of the prime-order subgroup has a given x, two keys share their lowest 252 bits
  about as often as someone guesses a key, and a number this wide is one circomlib's `LessThan`
  compares as it is.
- **A list** holds profiles sorted by their keys' numbers, each with the same count of whole
  numbers below 2^32, meaning what the index says. Each leaf is `Poseidon(number, next number, its
  numbers…)`. The first leaf, number 0 with every number 0, stands below every key, and the last
  leaf's next is 2^252, above every key. So exactly one leaf answers for any key: its own, when the
  key is in the list, or else the one below it whose next is above, which shows it is not.
- **The tree** is Semaphore's lean incremental Merkle tree over Poseidon of pairs, at depth 20:
  at most 1,048,575 profiles (`buildList`, which sorts the leaves itself, and refuses a number out
  of range, two leaves for one key number, or more).
- **`buildList` does not check that a key is a real profile key,** since that would make building a
  list about four times slower. Another point can share a real key's number, (x, -y) for a real
  key (x, y): alone in a list, its leaf answers for the real key. So whoever builds a list gives it
  only keys read from addresses with keys/'s `pointOf`, which refuses any other point.
- **Two lists, one shape.** The reports list holds one number a profile, its reports; the trust
  list three. They are two so that a trust proof copies the trust list's numbers and never a count
  of reports, and so each can change on its own: an index works out its trust list from reports
  proofs made on its reports list. A reports leaf hashes three inputs and a trust leaf five, so
  neither root holds the other's leaves.
- **The index signs each root with a time,** by its service key, over the canonical JSON of
  `{ "root", "time" }`, the root in decimal text and the time in whole milliseconds since 1970
  (`signedBytes`). Its fields say what it is, so the signature is never an entry's or a message's.
- **How it publishes** every profile's key and numbers, with each root, time and signature, is its
  own. The app builds the list from all of it, so the index learns nothing of which profiles are
  the person's.

### The reports proof

Nothing links a person's profiles, so a reports total that counted the profiles the person picked
could leave out the reported one. The reports proof walks labels instead: for every label on a list
the reader names, the profile the seed gives under it is counted, whichever it is, and one that the
index's list does not hold counts 0. Which labels the list holds is the reader's; the standard
names none.

[`reports/reports.circom`](reports/reports.circom), `Reports(4, 20)`: four slots, each a label. It
proves, showing neither the seed nor any profile: *for each of these labels, the reports the index's
list holds on my profile under it are counted, and they add up to this total; and the profile this
is shown on is mine.*

| | Signals |
|---|---|
| Private | `seed`; for each slot, its label's scope, the leaf that answers for its key (its number, next and reports), and its path's length, position and siblings; `profileScope`, the scope of the profile the proof is shown on |
| Public, in this order | `total`, the output; `labels`; `root`; `profileX`, `profileY`, the key of the profile it is shown on |

1. Each slot's key is the lowest 250 bits of `Poseidon(seed, its scope)`, split by
   `Num2Bits_strict`, times `Base8`, and its number the lowest 252 bits of its x, split the same
   way, so a key has one number.
2. Each slot's leaf is in the tree with that root, and the root is never 0.
3. The leaf's number is at or below the key's, and its next above (circomlib's `LessEqThan` and
   `LessThan`, 252 bits wide).
4. A slot counts the leaf's reports when its number is the key's, and 0 when it is below. A slot
   whose scope is 0 is blank: it is looked up like any other, and counts 0.
5. `labels` is `Poseidon` of the four scopes, and `total` the slots' counts added up.
6. The key from `profileScope`, made the same way, must be `(profileX, profileY)`.

- **Slices.** A list longer than four labels takes one proof for each four, in its order, the last
  filled with blanks, all under one root and shown on one profile (`proveReports`). A longer list
  takes more proofs, never a new circuit.
- **A reader** works out each proof's `labels` from the labels themselves, so it knows which were
  walked. `checkReports` takes the reader's own list, and checks the index's signature over the
  root and the time, that the slices walk every label on the list once and no other, that each
  holds for its labels and its total, and that their totals add up to the one shown. Which indexes
  to trust, and how old a time to accept, is the reader's.
- Every key is worked out from the one seed, so the proofs count only the person's own profiles,
  and hold only on a profile of theirs. A list built right has one leaf for each key, so no slot
  can pick another.

### The trust proof

[`trust/trust.circom`](trust/trust.circom), `Trust(3, 20)`. It proves, showing neither the seed nor
the profile it copies from: *my profile under this label is in this index's trust list with these
three numbers, and the profile this is shown on is another of mine.* The label is public, so a
reader knows which label the numbers come from; the profile under it is not.

| | Signals |
|---|---|
| Private | `seed`; the leaf's next, and its path's length, position and siblings; `profileScope`, the scope of the profile the proof is shown on |
| Public, in this order | the three numbers; `scope`, the label's; `root`; `profileX`, `profileY`, the key of the profile it is shown on |

1. The key under `scope` and its number, as in the reports proof.
2. The leaf `Poseidon(number, next, the three numbers)` is in the tree with that root, and the root
   is never 0.
3. `scope` is not `profileScope`: two labels, two profiles.
4. The key from `profileScope` must be `(profileX, profileY)`.

- It copies one profile's numbers, never an average, as the index wrote them: rounding is never the
  circuit's. What they mean is what the index says.
- `checkTrust` checks the index's signature over the root and the time, that each number is below
  2^32, and the proof for the label the reader names. Which label to ask for is the reader's.

### The facts proof

[`facts/facts.circom`](facts/facts.circom), `Facts(8, 8)`: eight slots, each a fact the person
chooses to show from a stamp whose facts are a list (Facts as a list). It proves, showing neither
the seed, the stamp nor any fact it does not show: *a verifier signed a stamp for my seed; these
facts are in that stamp; this profile's key is the one my seed gives for this label; and I made
this for this reader at this time.* Eight slots show a document's usual facts in one proof, and
depth 8 holds every field our verifier reads off a document today, about 160 at most; others are a
new circuit and a new setup.

| | Signals |
|---|---|
| Private | `seed`; the stamp's `facts`; the verifier's signature, `R8x`, `R8y`, `S`; for each slot, its fact's salt and its path's position and siblings |
| Public, in this order | the verification's six; `madeFor`; `shown`, each slot's name's number and value's number, 0 and 0 when blank; `match` |

1. The verification's three steps, unchanged.
2. A slot whose name is 0 is blank, and its value is 0 too: no text's number is 0.
3. Every other slot's leaf, `Poseidon(name, value, salt)`, is in the tree whose root is `facts`, by
   a path of exactly 8 steps (zk-kit's `binary-merkle-root` 2.0.0, its length fixed at 8), so the
   facts in one proof come from one stamp.
4. `match` is `Poseidon(seed, scope, facts, madeFor)`.

- **Made for** is one number (`madeForOf`): the canonical JSON of `{ "time", "to" }`, made a
  number the way keys/ makes a text's number. The time is in whole milliseconds since 1970, as the
  index's signed root has it; `to` is any text the reader knows as itself, the main way its profile
  address. A proof checked for another reader or another time fails.
- **The match number** is the same for every proof made from one stamp, on one profile, for one
  made for, and different for any other. A proof shows up to eight facts; more go in several
  proofs made for one reader at one time, whose match numbers show they come from one stamp. The
  seed is in it so that only the person can work it out: the verifier knows every facts number it
  signed, and could otherwise match any proof to its stamp. The scope is in it so that two profiles
  never share one.
- **The JSON** a proof travels in, with the facts it shows (`factsProofToJson`,
  `factsProofFromJson`): `{ verifier, verifierName, label, profile, time, to, shown: [{ name,
  value }], match, proof }`, the match number in decimal text and the proof's 256 bytes in
  base64url without padding. Any other field is skipped.
- `proveFacts` refuses a stamp for another seed or verifier name, one its verifier did not sign,
  one whose list does not make its facts, and a fact the list does not hold, before proving
  anything. `checkFacts` takes what the reader expects: the verifier's key and name, the profile
  and its label, whom it knows itself as, and the oldest time it accepts. From the proof it takes
  only the facts it shows, its time and its match number.
- The standard reads no fact's meaning: comparing a face with a photo, or reading a date as an age,
  is an app's.


### The setups

A Groth16 proof needs a setup, made once for its circuit: whoever knows all of its secret randomness
could make a false proof, so a setup is best made in public by many people, where one honest one is
enough. Each circuit has its own, in its `setup/`.

- **Phase 1** is public: PSE's Perpetual Powers of Tau, `ppot_0080_16.ptau`, pinned by SHA-256, the
  same file for all four.
- **Phase 2** is one contribution, made once by one party with the circuit's `setup/setup.sh`.
  One-party setups are what there is today; a public setup ceremony is planned once the circuits
  stop changing and more people use them.
- **Committed:** the proving key, the witness generator (the program that works out a proof's
  private numbers), the verification key, and `setup.json`
  ([verification](verification/setup/setup.json), [reports](reports/setup/setup.json),
  [trust](trust/setup/setup.json), [facts](facts/setup/setup.json)), which records the toolchain,
  phase 1, the contribution's hash, and every file's size and SHA-256.
- circom gives the same bytes every time, so `npm run compile` checks each compiled circuit against
  its `setup.json`. The witness generator carries the source's line numbers, so even a line added
  to a comment fails: a change means a new setup.

### What one proof costs

Measured in Node 22.23 on a 4-core Intel Xeon at 2.30 GHz, each the median of five after the first
in a process, which takes about 0.2 to 0.3 s more. With Node's `Buffer` taken away, as a browser
runs them, the times are the same.

| | The verification | The reports proof, 4 labels at depth 20 | The trust proof, 3 numbers at depth 20 | The facts proof, 8 slots at depth 8 |
|---|---|---|---|---|
| Constraints | 5,980 | 31,494 | 8,305 | 23,949 |
| The proving key, downloaded once | 3.7 MB | 18.3 MB | 5.5 MB | 14.5 MB |
| Building the list | none | about 1.4 s for 5,000 profiles, about 0.3 ms a profile | the same | about 70 ms for 256 facts |
| Making the proof | about 0.4 s | about 1.8 s; a list of 24 labels, six proofs, about 11 s | about 0.7 s | about 1.3 s, the tree included |
| Memory at its most | about 350 MB | about 450 MB | about 360 MB | about 430 MB |
| Checking it | about 12 ms | about 12 ms a proof | about 12 ms | about 9 ms |
| The proof | about 725 bytes as snarkjs writes it, 256 as a profile carries it (`proofBytes`) | the same | the same | the same |

## Use it

```ts
import { REPORTS_WIDTH, TRUST_WIDTH, buildList, checkFacts, checkReports, checkTrust, checkVerification, factsProofFromJson, factsProofToJson, proveFacts, proveReports, proveTrust, proveVerification } from '@foundationforest/proofs'

const setup = (c: string) => ({ wasm: `proofs/${c}/setup/${c}.wasm`, zkey: `proofs/${c}/setup/${c}.zkey` })

// On the device: a verification for one profile, from the stamp a verifier signed for this seed.
const v = await proveVerification({ seed, stamp, label: 'tutoring/tutor', artifacts: setup('verification') })
// Any reader, from what the profile shows:
await checkVerification({ proof: v.proof, verifier: v.verifier, verifierName: v.verifierName, label: 'tutoring/tutor', profile: v.address }) // true

// The reports on the person's profiles under every label on a reader's list, from the leaves an index
// published, in slices of four, shown on the person's own profile, `own`:
const reports = buildList(reportsLeaves, REPORTS_WIDTH)
const r = await proveReports({ seed, labels, list: reports, profileLabel: own, artifacts: setup('reports') })
await checkReports({ slices: r.slices, total: r.total, root: r.root, profile: r.address, index, time, signature, labels }) // true

// The three numbers the index's trust list holds for `own`, shown on another profile of the same seed:
const trust = buildList(trustLeaves, TRUST_WIDTH)
const t = await proveTrust({ seed, label: own, list: trust, profileLabel: 'tutoring/tutor', artifacts: setup('trust') })
await checkTrust({ proof: t.proof, label: own, numbers: t.numbers, root: t.root, profile: t.address, index, time: trustTime, signature: trustSignature }) // true

// Two facts from the stamp, from one profile, made for one reader, sent as JSON:
const f = await proveFacts({ seed, stamp, label: 'tutoring/tutor', show: [{ name: 'given name', value: 'Ana' }, { name: 'nationality', value: 'ES' }], time: Date.now(), to: reader, artifacts: setup('facts') })
const json = factsProofToJson(f)
// The reader, which knows itself as `reader`, and accepts a proof up to ten minutes old:
await checkFacts({ proof: factsProofFromJson(json), verifier: f.verifier, verifierName: f.verifierName, label: 'tutoring/tutor', profile: f.profile, to: reader, oldest: Date.now() - 600_000 }) // true
```

## Run it

Node 22.18 or later; circom 2.2.3, the Linux binary from its GitHub release, whose SHA-256 each
`setup.json` records; and, from the root's `package-lock.json`, snarkjs 0.7.5, circomlib 2.0.5 and
`@zk-kit/binary-merkle-root.circom` 2.0.0.

```
npm ci && npm run build        # at the root: every package; keys/ and proofs/ to dist/
cd proofs
npm run fetch                  # each setup's committed files, hash-checked
npm run compile                # circom 2.2.3 on PATH or in CIRCOM; checks each against its setup.json
npm run check && npm test
```

A setup is made only for a new version, under a new name. Each script writes its setup in place,
with new keys and hashes, so run on these circuits it would stop every proof made so far from
checking:

```
verification/setup/setup.sh
reports/setup/setup.sh
trust/setup/setup.sh
facts/setup/setup.sh
```

`test/` makes and checks real proofs for keys/'s test person, checks that every way a proof must
fail does (another seed, verifier, name, label or profile; a forged or changed signature; a label
left out, walked twice or changed; a reported profile shown as not in the list; someone else's leaf;
a wrong total, a changed number, root or time; a trust proof on the profile it copies from; a fact
the stamp does not hold, a changed fact, another reader or time, a changed match number), and
proves once with Node's `Buffer` taken away, as a browser runs it.

## Promises

- **A verification holds only for the stamp behind it.** It holds only when the verifier with that
  key signed a stamp, under that name, for the stamp number the same seed gives at that name, and it
  counts for one label at one verifier: a reader derives the scope and the name hash itself.
- **One seed gives one key per label.** A proof holds only for the key the prover's seed gives for
  the label it shows, though a person with stamps on two seeds has a key for each under one label,
  and a reader that counts both counts that person twice: how many stamps a human gets is each
  verifier's.
- **A reports proof leaves nothing out, and a trust proof stays with its person.** A reports proof
  counts every label on the list it names, each once, and only profiles of the prover's own seed. A
  trust proof copies only from a profile of the prover's own seed, and holds only on another of
  theirs.
- **Nothing else is in a verification, a reports proof or a trust proof:** not the seed, the stamp
  or the person, nor which profiles were counted or which one the numbers came from, though a
  verification shows which verifier signed, since its key and name hash are public; a reports proof
  shows the labels it walked, and a trust proof the label it copied from; and a total or a number
  few profiles in a list share can point at one of them.
- **A facts proof shows only what its verifier signed.** It holds only when the verifier with that
  key signed those facts, under that name, in a stamp for the seed behind that profile, and only for
  the reader and the time it was made for. It shows nothing of the stamp's other facts, the stamp,
  the seed or the person's other profiles, though it shows which verifier signed, and two of a
  person's profiles are linked by nothing in it but the facts they chose to show.

## Limits

- Each circuit's setup was made by one party, the Forest Foundation, which ran its
  `setup/setup.sh` and so could make a false proof for that circuit. A public setup ceremony is
  planned once the circuits stop changing and more people use them.
- A verifier's name beside a proof is a claim; the key is the fact. Anyone can write any name, and
  a reader trusts keys.
- A shown fact stays shown: the reader can keep it and pass the proof on, and the proof still names
  the reader it was made for.
- The time in made for is the maker's own word.
- The verifier knows every fact it signed.
- A person who loses the list beside a stamp can no longer show its facts, though its verification
  still holds.
- A leaked verifier key signs for anyone, and a proof carries no date but its maker's word. An
  index can note when it first saw each proof, so a reader may stop counting proofs under that key
  first seen after the leak.
- Each reports proof shows its own slice's total, so when a person has reports, the reported
  profile can be narrowed to that slice's labels.
- A total, or the numbers a trust proof copies, can point at one profile where few in the list
  share them; the app should say so before a proof is shown.
- A reports proof counts only the labels on its list: a profile under any other label is not
  counted, and the reader's list decides which are.
- A list is only as true as its index: one that leaves a reported profile out of its list, or
  builds it out of order, lets a proof count that profile as unreported. Anyone can build the list
  again from what the index publishes and compare its root.
- Building a list takes about five minutes for a million profiles; an app that asks the index for
  its path instead tells the index which profiles are its.
- Not audited.

## FAQ

**What if I lose my seed?**
Your profiles' keys are gone with it. Whether a verifier signs a stamp to a new seed is that
verifier's choice.

**Can I hold stamps from more than one verifier?**
Yes. Each gives its own verification for the same profile, the profile shows them all, and each
reader decides which count and how much each weighs.

**Why four labels a proof, in a tree of depth 20?**
Each label costs about 7,500 constraints, most of them its path's Poseidon hashes, and about 4 MB of
proving key. Four keep the key a phone downloads once at about 18 MB and a proof under two seconds;
a list of any length takes as many proofs as it needs. Depth 20 holds a million profiles. More of
either is a new circuit and a new setup.

**Can I show I'm over 18 without showing my birth date?**
Not with the facts proof: it shows each fact whole. A proof about a fact without showing it would
be a circuit of its own.

**Why are these proofs checked off chain?**
Nothing on chain needs a count of reports or an index's numbers, and a program that cannot change
could not take a better circuit. Whoever is shown a proof checks it.

**What happens to today's proofs after the public setup ceremony?**
They keep checking as they do. The ceremony's setups come with new circuits under new names,
beside the old ones; apps make new proofs with them, and each index, when it chooses, stops
counting the old.

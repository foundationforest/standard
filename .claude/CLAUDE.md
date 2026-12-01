This repo is `standard`: the standards every Forest app shares (keys, proofs, folders, escrows).
Read `README.md` and the README of the directory you work in before any task.

## Words

Use these words: seed, seed's number, derive, main key, signing key, encryption key, public
encryption key, access key, profile, Profiles folder, profile entry, entry, folder, address, label,
scope, verifier, verified, stamp, stamp number, facts, fact, salt, verification, reports proof,
trust proof, facts proof, made for, match number, check, host, host API, host check, service key,
connector, private, locked (an entry, to a key), envelope, message, inbox, inbox entry, file, pay
address, pay key, escrow, receipt, deal, index, fee payer, app, market, role, directory.
Plain words, no em-dashes. The seed is a person's one secret, behind all their profiles, kept by
their app; a stamp is the verifier's signature for your seed, kept private; a verification is what
a profile shows; a fact is one of a stamp's facts, a name, a value and a salt, and a facts proof
shows some of them to the one reader it is made for. The standard says entry: anything in a
folder. Markets name the kinds (listing, review, vouch, report).

- Locked, never "sealed".
- Seed means only a person's seed: a service's own is its secret.
- Directory, never "folder", for `keys/`, `proofs/`, `folders/`, `escrows/` and the rest of the
  repo's tree: in Forest, a folder is a profile's.
- Never "record" for what a folder holds (it is an entry), "signer" (a chain's transaction signer
  keeps the chain's word, in escrows/), "permission", "inbox key" (it is the main key's encryption
  key), "hosts record" (hosts are the profile entry's), "tag", "stamp proof" (it is a
  verification), "pull", "blob", "letter", "plug" (it is the host API), "mix" (derive), "signing
  half", "opening half" or "open key" (signing key, encryption key, public encryption key).
- Check, never verify: a reader checks a proof or a signature. The tooling keeps its own names
  (snarkjs's verifier, `verification-key.json`), and prose calls that part the proof check.
- Never "account" for a person: a person has a seed and profiles. The word appears only in
  escrows/solana, for Solana's own accounts (a token account, the escrow's account).
- In prose the foundation is the Forest Foundation; its registered name, Open Forest Foundation,
  stays only in legal text.
- What time can link is said only where it is the reason (the Profiles folder, in folders/) or the
  limit (README.md's Limits).
- A string baked into a recipe or a circuit keeps its bytes even when its words are old: rename the
  code around it, never the string, and say why in a comment beside it.

The test for what goes in this repo: the standard holds formats (what bytes mean), recipes (how a
number is derived) and checks (what a reader runs); meanings and choices live outside it.
Use cases are phrased "anyone can; the main way is X", never "X is one option" and never "X is
the rule"; design is never stated as shipped.

What an app that holds keys should know: `keys/README.md`. Never copy it here.

## How to work in this repo

- Work in plan mode. One task per session. Open a pull request; never push to main.
- A pull request's title says what changed, in plain words, readable on its own: no session codes
  or item numbers. Each pull request lands as one commit under its title.
- The promises in each README change only when Carlos says so in a chat; never change one as a side
  effect of a task.
- Content shapes are never defined in this repo: what a listing, a review or a market holds is
  `foundationforest/markets`'s.
- The repo is `keys/`, `proofs/` (`verification/`, `reports/`, `trust/`, `facts/`), `folders/`,
  `escrows/` (`solana/`), `README.md` and `LICENSE`, with `.github/`, `.claude/CLAUDE.md`, and the
  npm workspace's `package.json`, `package-lock.json` and `tsconfig.base.json`.
  The README is the standard.
- Keep the docs true in the same pull request: a change that makes a README wrong fixes it. A README
  says only what the code does. Devnet is named only inside escrows/, and only where something is
  configured for it.
- One README per level: the repo's, and one in each directory. Each explains at its own altitude
  and says a thing once, at the lowest level that explains it; the others link to it.
- The repo README is The picture, The directories, What's not here, Who decides what, How it
  changes, For builders and Limits. Who decides what lives only there.
- Each directory's README, in this order: What it is (one paragraph, in the repo README's words,
  never why Forest exists); How it works (the substance, tables and short lists over prose); Use it
  (one short example that runs); Run it (the commands, and one line on what test/ covers, never test
  by test); Promises (at most five, each one a stranger can check); Limits (only what is real today,
  one line each); FAQ. Every term is defined once, in plain words. A parent README carries a section
  only when it has content of its own, never a pointer to the directories below.
- A question lives at the lowest level whose README explains the thing it is about.
- A FAQ is only for what a newcomer would ask that the explanation cannot carry. A reason for a rule
  goes beside the rule, and when a question shows the explanation is missing something, the
  explanation changes.
- When the plan is silent, choose the option that adds no rule and no text a person reads. Write
  its reason down: as a question in the FAQ of the lowest directory it concerns if it shapes Forest,
  otherwise in a comment beside the code. Ask only when the choice changes the escrow program or
  spends money.
- The escrow's `escrows/solana/devnet/deploy.sh` holds the key recipe it needs and writes its own
  `devnet.json` beside it. No private key and no phrase ever goes in the repo.
- Run what `.github/workflows/checks.yml` runs before you push (Node 22.18 or later; Solana CLI
  4.2.2; circom 2.2.3); the commands are there. A test that skips fails CI: the summary must say
  `# skipped 0`. `npm ci` at the root installs every package, and `npm run build` there builds keys,
  proofs, folders and escrows/solana/client to their `dist/`, in that order, so each is built before
  a package that imports it. Then, in each package, `npm run check` and `npm test`; in proofs, `npm
  run fetch` and `npm run compile` first.

The slower check, the escrow's fuzzer, runs nightly in CI; `escrows/solana/README.md` says how to
run it.

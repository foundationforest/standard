#!/usr/bin/env bash
# The reports circuit's setup. ONE party makes it: whoever runs this holds, for a moment, what it
# would take to make a false proof. One-party setups today; a public setup ceremony (many people
# contributing to the second phase, on the same first phase) is planned once the circuits stop
# changing and more people use them.
#
#   npm ci && proofs/reports/setup/setup.sh    # circom 2.2.3 on PATH, or in CIRCOM
#
# Phase 1 is public: PSE's Perpetual Powers of Tau, pinned below by SHA-256, the same file as the
# other circuits'. Phase 2 is one contribution: 64 random bytes drawn inside Node, never on a
# command line, to which snarkjs adds 64 more of its own. The script writes here reports.zkey,
# reports.wasm and verification-key.json, all committed, and setup.json, which pins every file by
# SHA-256. Running it again makes new keys, the proving key and the verification key, so their
# hashes and the contribution's change in setup.json; the compiled circuit's, the r1cs and the
# wasm, stay the same, since circom gives the same bytes every time.
set -euo pipefail
cd "$(dirname "$0")/../.."

PTAU=reports/setup/ppot_0080_16.ptau
PTAU_URL=https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_16.ptau
PTAU_SHA256=ed3622a7c79b0b49aadd134ebbc5b77df8c8c59bccebdfd0d9bf2c1a51561cf9
CIRCOM_LINUX_SHA256=85342c7ff332d948df7c0c50ecf201e6129349aef550ce873f3c811b79fe53a3

node scripts/compile.ts reports --new

[ -f "$PTAU" ] || curl -sSfL -o "$PTAU" "$PTAU_URL"
echo "$PTAU_SHA256  $PTAU" | sha256sum -c -

npx snarkjs groth16 setup build/reports.r1cs "$PTAU" build/reports_0000.zkey

CONTRIBUTION=$(node --input-type=module <<'EOF'
import { randomBytes } from 'node:crypto'
import { zKey } from 'snarkjs'
const hash = await zKey.contribute('build/reports_0000.zkey', 'reports/setup/reports.zkey', 'one party', randomBytes(64).toString('hex'))
console.log(Buffer.from(hash).toString('hex'))
process.exit(0) // snarkjs keeps worker threads alive
EOF
)
rm build/reports_0000.zkey

npx snarkjs zkey verify build/reports.r1cs "$PTAU" reports/setup/reports.zkey
npx snarkjs zkey export verificationkey reports/setup/reports.zkey reports/setup/verification-key.json
cp build/reports_js/reports.wasm reports/setup/reports.wasm

CONTRIBUTION="$CONTRIBUTION" PTAU="$PTAU" PTAU_URL="$PTAU_URL" PTAU_SHA256="$PTAU_SHA256" \
CIRCOM_LINUX_SHA256="$CIRCOM_LINUX_SHA256" node --input-type=module <<'EOF'
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { r1cs } from 'snarkjs'

const e = process.env
const pin = (path) => {
  const bytes = readFileSync(path)
  return { bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') }
}
const lock = JSON.parse(readFileSync('../package-lock.json', 'utf8')).packages
const version = (name) => lock[`node_modules/${name}`].version
const record = {
  note: 'Made by one party, by setup/setup.sh. Whoever ran it could make a false proof. One-party setups today; a public setup ceremony is planned once the circuits stop changing and more people use them.',
  parties: 1,
  made: new Date().toISOString().slice(0, 10),
  circuit: { file: 'reports.circom', labels: 4, depth: 20, constraints: (await r1cs.info('build/reports.r1cs')).nConstraints },
  circom: { version: '2.2.3', linuxSha256: e.CIRCOM_LINUX_SHA256, flags: '--O2' },
  libraries: { snarkjs: version('snarkjs'), circomlib: version('circomlib'), '@zk-kit/binary-merkle-root.circom': version('@zk-kit/binary-merkle-root.circom') },
  phase1: { what: "PSE's Perpetual Powers of Tau, up to 2^16 constraints", url: e.PTAU_URL, sha256: e.PTAU_SHA256 },
  phase2: { contributions: 1, contributionHash: e.CONTRIBUTION },
  r1cs: pin('build/reports.r1cs'),
  files: {
    'reports.zkey': pin('reports/setup/reports.zkey'),
    'reports.wasm': pin('reports/setup/reports.wasm'),
    'verification-key.json': pin('reports/setup/verification-key.json'),
  },
}
writeFileSync('reports/setup/setup.json', JSON.stringify(record, null, 2) + '\n')
console.log(JSON.stringify(record, null, 2))
process.exit(0)
EOF

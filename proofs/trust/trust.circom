pragma circom 2.1.5;

// The trust proof: "my profile under this label is in this index's list with these numbers", shown
// on another profile of mine, naming nothing else (../README.md, The trust proof).
//
// The label is public, as its scope, so a reader can tell which label the numbers come from; the
// profile under it is not. The index's trust list is sorted by each key's number, the lowest 252
// bits of Poseidon(x, y), and each leaf holds a key's number, the next key's number and the key's
// N numbers: the leaf whose number is the key's, in the tree with that root, gives the numbers,
// copied as the index wrote them. No other point has the key's number but by breaking Poseidon,
// so the leaf is the key's own.
//
// The key the numbers are copied from and the key of the profile the proof is shown on both come
// from one seed, as the number keys/'s seedNumber gives, the way keys/ derives a main key: the
// lowest 250 bits of Poseidon(seed, scope), times Base8. So the numbers are copied only from a
// profile of the prover's own, and land only on another of theirs: two scopes, two profiles.
//
// Poseidon, the bits, the comparison and Baby Jubjub's fixed-base multiplication are circomlib's,
// and the Merkle path is zk-kit's binary-merkle-root 2.0.0: the pieces the other circuits use,
// unchanged.

include "poseidon.circom";
include "comparators.circom";
include "bitify.circom";
include "binary-merkle-root.circom";
include "escalarmulfix.circom";

// A profile's key from the seed's number and its label's scope: the lowest 250 bits of
// Poseidon(seed, scope), times Base8. Num2Bits_strict, not Num2Bits(254), so the number has one
// spelling in bits and the scope one key.
template ProfileKey() {
    signal input seed;
    signal input scope;
    signal output out[2];

    // Baby Jubjub's generator of the prime-order subgroup, as circomlib's own templates have it.
    var BASE8[2] = [
        5299619240641551281634865583518297030282874472190772894086521144482721001553,
        16950150798460657717958625567821834550301663161624707787222815936182638968203
    ];

    signal raw <== Poseidon(2)([seed, scope]);
    signal bits[254] <== Num2Bits_strict()(raw);
    component key = EscalarMulFix(250, BASE8);
    for (var i = 0; i < 250; i++) {
        key.e[i] <== bits[i];
    }
    out <== key.out;
}

// A key's number in a list: the lowest 252 bits of Poseidon(x, y), from the hash's one spelling in
// bits, so a key has one number, and no other point has it but by breaking Poseidon.
template KeyNumber() {
    signal input x, y;
    signal output out;

    signal hash <== Poseidon(2)([x, y]);
    signal bits[254] <== Num2Bits_strict()(hash);
    component number = Bits2Num(252);
    for (var i = 0; i < 252; i++) {
        number.in[i] <== bits[i];
    }
    out <== number.out;
}

template Trust(N, DEPTH) {
    // Private.
    // The seed's number keys/'s seedNumber gives. It needs no bound: both keys are Poseidon hashes
    // of it, and only one number gives those hashes.
    signal input seed;
    signal input next;                  // the leaf's next key number
    signal input pathLength, pathIndex, pathSiblings[DEPTH];
    signal input profileScope;          // the scope of the label of the profile the proof is shown on

    // Public, in the order numbers, scope, root, profileX, profileY.
    signal input numbers[N];            // the numbers the list holds for the profile
    signal input scope;                 // the label of the profile they are copied from, as keys/'s scopeOf gives it
    signal input root;                  // the list's root, which the index signed with a time
    signal input profileX, profileY;    // the key of the profile the proof is shown on

    // BinaryMerkleRoot answers 0 for a path longer than DEPTH, so a root of 0 would let any leaf in.
    signal rootInverse <-- root == 0 ? 0 : 1 / root;
    root * rootInverse === 1;

    // The profile under the label, and its leaf, with its own number, in the list.
    signal key[2] <== ProfileKey()(seed, scope);
    signal number <== KeyNumber()(key[0], key[1]);
    var inputs[N + 2];
    inputs[0] = number;
    inputs[1] = next;
    for (var i = 0; i < N; i++) {
        inputs[i + 2] = numbers[i];
    }
    signal leaf <== Poseidon(N + 2)(inputs);
    signal leafRoot <== BinaryMerkleRoot(DEPTH)(leaf, pathLength, pathIndex, pathSiblings);
    leafRoot === root;

    // The profile the proof is shown on is another of the prover's own: from the same seed, under
    // another label.
    signal same <== IsEqual()([scope, profileScope]);
    same === 0;
    signal profile[2] <== ProfileKey()(seed, profileScope);
    profileX === profile[0];
    profileY === profile[1];
}

component main {public [numbers, scope, root, profileX, profileY]} = Trust(3, 20);

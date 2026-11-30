pragma circom 2.1.5;

// The reports proof: "for every label on this list, the reports on my profile under it are
// counted, and they add up to this", shown on a profile of mine (../README.md, The reports proof).
//
// A slot is one label: its scope, and the leaf of the index's reports list that answers for the
// key the seed gives at that scope. The list is sorted by each key's number, the lowest 252 bits
// of Poseidon(x, y), and each leaf holds a key's number, the next key's number and its reports.
// The key's number is at or above the leaf's and below its next: equal, the key is in the list and
// its reports count; above, it is not, and it counts 0. Only one leaf of a list built right
// answers for a key, so no slot can pick another. A slot whose scope is 0 is blank and counts 0;
// it is looked up like any other.
//
// The labels are public as one number, Poseidon of the slots' scopes, which a reader works out from
// the labels themselves: it knows which were walked, and sees that none is there twice. A person
// shows as many proofs as cover the reader's list, each a slice of it.
//
// One seed sits behind every slot, as the number keys/'s seedNumber gives: each slot's key is the
// lowest 250 bits of Poseidon(seed, its scope), times Base8, the way keys/ derives a main key, and
// the profile the proof is shown on comes from the same seed in the same way.
//
// Poseidon, the bits, the comparisons and Baby Jubjub's fixed-base multiplication are circomlib's,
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

template Reports(L, DEPTH) {
    // Private.
    // The seed's number keys/'s seedNumber gives. It needs no bound: every key is a Poseidon hash
    // of it, and only one number gives those hashes.
    signal input seed;
    signal input scopes[L];
    // Each slot's leaf: its number, its next and its reports, and its path to the root.
    signal input leafNumbers[L], leafNexts[L], leafReports[L];
    signal input pathLengths[L], pathIndices[L], pathSiblings[L][DEPTH];
    signal input profileScope;  // the scope of the label of the profile the proof is shown on

    // Public, in the order total, labels, root, profileX, profileY.
    signal input labels;              // Poseidon of the slots' scopes
    signal input root;                // the list's root, which the index signed with a time
    signal input profileX, profileY;  // the key of the profile the proof is shown on
    signal output total;

    // BinaryMerkleRoot answers 0 for a path longer than DEPTH, so a root of 0 would let any leaf in.
    signal rootInverse <-- root == 0 ? 0 : 1 / root;
    root * rootInverse === 1;

    signal walked <== Poseidon(L)(scopes);
    labels === walked;

    // A leaf's numbers are the index's: its number below 2^252 and its next at most 2^252, as the
    // client builds them, so the comparisons below take them as they are. A list built otherwise is
    // the index's to answer for, as its reports are.
    signal listedReports[L], counted[L];
    var sum = 0;
    for (var i = 0; i < L; i++) {
        var key[2] = ProfileKey()(seed, scopes[i]);
        var number = KeyNumber()(key[0], key[1]);

        var leaf = Poseidon(3)([leafNumbers[i], leafNexts[i], leafReports[i]]);
        var slotRoot = BinaryMerkleRoot(DEPTH)(leaf, pathLengths[i], pathIndices[i], pathSiblings[i]);
        slotRoot === root;

        // The leaf answers for this key: its number is at or below the key's, and its next above.
        var atOrBelow = LessEqThan(252)([leafNumbers[i], number]);
        atOrBelow === 1;
        var below = LessThan(252)([number, leafNexts[i]]);
        below === 1;

        // Its reports count when the key is the leaf's own, and the slot is not blank.
        var listed = IsEqual()([leafNumbers[i], number]);
        var blank = IsZero()(scopes[i]);
        listedReports[i] <== listed * leafReports[i];
        counted[i] <== listedReports[i] * (1 - blank);
        sum += counted[i];
    }
    total <== sum;

    // The profile the proof is shown on is the prover's own: its key comes from the same seed.
    signal profile[2] <== ProfileKey()(seed, profileScope);
    profileX === profile[0];
    profileY === profile[1];
}

component main {public [labels, root, profileX, profileY]} = Reports(4, 20);

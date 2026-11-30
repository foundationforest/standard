// ffjavascript ships no types. Only what list.test.ts uses to solve Baby Jubjub for y is declared.
declare module 'ffjavascript' {
  export class F1Field {
    constructor(p: bigint)
    sub(a: bigint, b: bigint): bigint
    mul(a: bigint, b: bigint): bigint
    div(a: bigint, b: bigint): bigint
    square(a: bigint): bigint
    neg(a: bigint): bigint
    /** A square root, or null when there is none. */
    sqrt(a: bigint): bigint | null
  }
}

/** The proof-of-work challenge the server issues: ALTCHA compatible. */
export interface ChallengePayload {
    algorithm: string;
    challenge: string;
    salt: string;
    signature: string;
    maxnumber: number;
}

export interface SolveOptions {
    /** Called with the number of attempts so far, about every thousand. */
    onProgress?: (attempts: number) => void;
}

export interface Solved {
    number: number;
    /** What to post to the challenge endpoint as `solution`. */
    solution: string;
}

/** Find the number that solves the challenge, in a Web Worker when one can be built. */
export function solve(payload: ChallengePayload, options?: SolveOptions): Promise<Solved>;

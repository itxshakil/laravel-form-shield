/**
 * Laravel Form Shield: solves the self-hosted proof-of-work challenge.
 *
 * The payload is ALTCHA compatible: find the number `n` in [0, maxnumber]
 * where sha256(salt + n) equals `challenge`.
 *
 *   const { solution } = await solve(payload, { onProgress: (n) => ... });
 *   // post `solution` back with the form
 */
import { sha256 } from './client.js';

const YIELD_EVERY = 1000;

const hex = (buffer) => Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');

function hasher() {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;

    if (!subtle) {
        return async (text) => sha256(text);
    }

    return async (text) => hex(await subtle.digest('SHA-256', new TextEncoder().encode(text)));
}

// Runs inside the worker. It carries its own copy of the pure-JS hash as source text.
function workerBody() {
    self.onmessage = async function (event) {
        var payload = event.data;
        var subtle = self.crypto && self.crypto.subtle;
        var found = -1;

        for (var n = 0; n <= payload.maxnumber; n++) {
            var text = payload.salt + n;
            var digest;

            if (subtle) {
                var bytes = new Uint8Array(await subtle.digest('SHA-256', new TextEncoder().encode(text)));

                digest = Array.prototype.map.call(bytes, function (b) {
                    return ('0' + b.toString(16)).slice(-2);
                }).join('');
            } else {
                digest = sha256(text);
            }

            if (digest === payload.challenge) {
                found = n;

                break;
            }

            if (n % 1000 === 999) {
                self.postMessage({ progress: n + 1 });
            }
        }

        self.postMessage({ number: found });
    };
}

function workerSource() {
    return 'var sha256 = ' + sha256.toString().replace(/^function\s+\w+/, 'function') + ';\n(' + workerBody.toString() + ')();';
}

function solveInWorker(payload, onProgress) {
    return new Promise((resolve, reject) => {
        const url = URL.createObjectURL(new Blob([workerSource()], { type: 'text/javascript' }));
        const worker = new Worker(url);
        const done = () => {
            worker.terminate();
            URL.revokeObjectURL(url);
        };

        worker.onmessage = (event) => {
            if (event.data.progress !== undefined) {
                onProgress?.(event.data.progress);

                return;
            }

            done();
            resolve(event.data.number);
        };
        worker.onerror = (event) => {
            done();
            reject(new Error('Form Shield: the challenge worker failed' + (event.message ? ': ' + event.message : '')));
        };
        worker.postMessage({ salt: payload.salt, challenge: payload.challenge, maxnumber: payload.maxnumber });
    });
}

async function solveInline(payload, onProgress) {
    const hash = hasher();

    for (let n = 0; n <= payload.maxnumber; n++) {
        if ((await hash(payload.salt + n)) === payload.challenge) {
            return n;
        }

        if (n % YIELD_EVERY === YIELD_EVERY - 1) {
            onProgress?.(n + 1);
            await new Promise((resolve) => setTimeout(resolve, 0));
        }
    }

    return -1;
}

/**
 * @param {{algorithm: string, challenge: string, salt: string, signature: string, maxnumber: number}} payload
 * @param {{onProgress?: (attempts: number) => void}} [options]
 * @returns {Promise<{number: number, solution: string}>}
 */
export async function solve(payload, { onProgress } = {}) {
    const number = typeof Worker === 'function'
        ? await solveInWorker(payload, onProgress)
        : await solveInline(payload, onProgress);

    if (number < 0) {
        throw new Error('Form Shield: no solution found for the challenge');
    }

    const json = JSON.stringify({
        algorithm: payload.algorithm,
        challenge: payload.challenge,
        number,
        salt: payload.salt,
        signature: payload.signature,
    });

    return { number, solution: btoa(unescape(encodeURIComponent(json))) };
}

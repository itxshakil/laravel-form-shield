import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import vm from 'node:vm';
import { solve } from '../../resources/js/challenge.js';

function payloadFor(number, maxnumber = 300) {
    const salt = 'salt-' + number + '?expires=9999999999';
    const challenge = createHash('sha256').update(salt + number).digest('hex');

    return {
        algorithm: 'SHA-256',
        challenge,
        salt,
        signature: createHmac('sha256', 'k').update(challenge).digest('hex'),
        maxnumber,
    };
}

function decode(solution) {
    return JSON.parse(Buffer.from(solution, 'base64').toString());
}

function withGlobals(overrides, fn) {
    const saved = {};

    return (async () => {
        for (const [key, value] of Object.entries(overrides)) {
            saved[key] = Object.getOwnPropertyDescriptor(globalThis, key);
            Object.defineProperty(globalThis, key, { value, configurable: true, writable: true });
        }

        try {
            return await fn();
        } finally {
            for (const key of Object.keys(overrides)) {
                if (saved[key]) {
                    Object.defineProperty(globalThis, key, saved[key]);
                } else {
                    delete globalThis[key];
                }
            }
        }
    })();
}

test('the solver finds the number', async () => {
    const payload = payloadFor(137);
    const { number, solution } = await solve(payload);

    assert.equal(number, 137);
    assert.deepEqual(decode(solution), {
        algorithm: 'SHA-256',
        challenge: payload.challenge,
        number: 137,
        salt: payload.salt,
        signature: payload.signature,
    });
    assert.deepEqual(Object.keys(decode(solution)), ['algorithm', 'challenge', 'number', 'salt', 'signature']);
});

test('the solver finds number zero and the last number', async () => {
    assert.equal((await solve(payloadFor(0))).number, 0);
    assert.equal((await solve(payloadFor(300))).number, 300);
});

test('the solver works without crypto.subtle, using the pure-JS hash', async () => {
    await withGlobals({ crypto: {} }, async () => {
        assert.equal((await solve(payloadFor(42))).number, 42);
    });
});

test('the solver reports progress and yields in the fallback loop', async () => {
    const seen = [];
    const { number } = await solve(payloadFor(2500, 3000), { onProgress: (n) => seen.push(n) });

    assert.equal(number, 2500);
    assert.ok(seen.length >= 2);
    assert.ok(seen.every((n, i) => i === 0 || n > seen[i - 1]));
});

test('the solver rejects when no number matches', async () => {
    const payload = { ...payloadFor(250), maxnumber: 100 };

    await assert.rejects(solve(payload), /no solution/i);
});

test('the solver runs in a Web Worker built from a Blob URL when Worker exists', async () => {
    let blobText = '';
    let created = 0;

    class FakeWorker {
        constructor(url) {
            created++;
            assert.equal(url, 'blob:fake');
            const self = { crypto: globalThis.crypto, postMessage: (data) => this.onmessage?.({ data }) };
            this.context = vm.createContext({ self, setTimeout, Promise, TextEncoder, Uint8Array, Math, unescape, encodeURIComponent, Array, Object });
        }

        postMessage(message) {
            vm.runInContext(blobText, this.context);
            queueMicrotask(() => this.context.self.onmessage({ data: message }));
        }

        terminate() {}
    }

    class FakeBlob {
        constructor(parts) {
            blobText = parts.join('');
        }
    }

    await withGlobals(
        { Worker: FakeWorker, Blob: FakeBlob, URL: Object.assign(function () {}, { createObjectURL: () => 'blob:fake', revokeObjectURL() {} }) },
        async () => {
            assert.equal((await solve(payloadFor(77))).number, 77);
        },
    );

    assert.equal(created, 1);
});

test('the solver falls back to solving inline when the worker cannot be built', async () => {
    class BlockedWorker {
        constructor() {
            throw new Error('Refused to create a worker: worker-src');
        }
    }

    await withGlobals(
        { Worker: BlockedWorker, Blob: class {}, URL: Object.assign(function () {}, { createObjectURL: () => 'blob:fake', revokeObjectURL() {} }) },
        async () => {
            assert.equal((await solve(payloadFor(55))).number, 55);
        },
    );
});

test('the solver falls back to solving inline when the worker fails while running', async () => {
    let terminated = 0;

    class FailingWorker {
        postMessage() {
            queueMicrotask(() => this.onerror?.({ message: 'blocked' }));
        }

        terminate() {
            terminated++;
        }
    }

    await withGlobals(
        { Worker: FailingWorker, Blob: class {}, URL: Object.assign(function () {}, { createObjectURL: () => 'blob:fake', revokeObjectURL() {} }) },
        async () => {
            assert.equal((await solve(payloadFor(56))).number, 56);
        },
    );

    assert.equal(terminated, 1);
});

test('the worker solves with the pure-JS hash when it has no crypto.subtle', async () => {
    let blobText = '';

    class BareWorker {
        constructor() {
            const self = { postMessage: (data) => this.onmessage?.({ data }) };
            this.context = vm.createContext({ self, Math, unescape, encodeURIComponent, Array, Object });
        }

        postMessage(message) {
            vm.runInContext(blobText, this.context);
            queueMicrotask(() => this.context.self.onmessage({ data: message }));
        }

        terminate() {}
    }

    await withGlobals(
        { Worker: BareWorker, Blob: class { constructor(parts) { blobText = parts.join(''); } }, URL: Object.assign(function () {}, { createObjectURL: () => 'blob:fake', revokeObjectURL() {} }) },
        async () => {
            assert.equal((await solve(payloadFor(21))).number, 21);
        },
    );
});

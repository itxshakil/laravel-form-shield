import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { JSDOM } from 'jsdom';
import { markerFor, sha256 } from '../../resources/js/client.js';
import { solve } from '../../resources/js/challenge.js';

// The same files tests/Unit/ProtocolVectorsTest.php checks the PHP against.
const vectors = (name) => JSON.parse(readFileSync(new URL(`../Fixtures/vectors/${name}.json`, import.meta.url), 'utf8'));
const tokens = vectors('token-v2');
const pow = vectors('pow');
const script = readFileSync(new URL('../../resources/js/form-shield.js', import.meta.url), 'utf8');

function page(body) {
    const dom = new JSDOM(`<!doctype html><body>${body}</body>`, { runScripts: 'outside-only' });
    dom.window.eval(script);

    return dom.window;
}

async function withoutSubtleCrypto(fn) {
    const saved = Object.getOwnPropertyDescriptor(globalThis, 'crypto');

    Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true, writable: true });

    try {
        return await fn();
    } finally {
        Object.defineProperty(globalThis, 'crypto', saved);
    }
}

for (const { name, expected } of tokens.mint) {
    test(`client.js derives the marker: ${name}`, () => {
        assert.equal(markerFor(expected.token), expected.marker);
        assert.equal(sha256('form-shield-marker:' + expected.token), expected.marker);
    });

    test(`form-shield.js writes the marker: ${name}`, () => {
        const window = page(`
            <form>
                <input name="email">
                <input type="hidden" name="_fs_started" value="${expected.token}" data-form-shield-token>
                <input type="hidden" name="_fs_js" value="" data-form-shield-js>
            </form>`);

        window.document.querySelector('[name=email]').dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));

        assert.equal(window.document.querySelector('[data-form-shield-js]').value, expected.marker);
    });
}

for (const { name, input, expected } of pow.issue) {
    test(`the pure-JS hash reproduces the challenge: ${name}`, () => {
        assert.equal(sha256(expected.payload.salt + input.number), expected.payload.challenge);
    });

    test(`challenge.js solves the challenge: ${name}`, async () => {
        assert.deepEqual(await solve(expected.payload), { number: input.number, solution: expected.solution });
    });

    test(`challenge.js solves the challenge without crypto.subtle: ${name}`, async () => {
        assert.deepEqual(await withoutSubtleCrypto(() => solve(expected.payload)), { number: input.number, solution: expected.solution });
    });

    test(`form-shield.js solves the challenge: ${name}`, async () => {
        const window = page('');

        assert.equal(await window.FormShield.solve(expected.payload), expected.solution);
    });
}

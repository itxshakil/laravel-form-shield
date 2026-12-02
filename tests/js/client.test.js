import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { armShield, markerFor, fetchShield, fieldNamesFrom } from '../../resources/js/client.js';

const names = { honeypot: 'form_reference', timestamp: '_fs_started', js: '_fs_js', behaviour: '_fs_behaviour' };

const markerOf = (token) => createHash('sha256').update('form-shield-marker:' + token).digest('hex');

test('markerFor matches the known digest of Token::marker()', () => {
    assert.equal(markerFor('TOKEN'), '4620bd61d9720aacf3c05e199bb31492b50e593957470d1a10609d1297789620');
});

test('armShield writes the token marker into the js field once', () => {
    const data = { email: '', form_reference: '', _fs_started: 'TOKEN', _fs_js: '' };

    assert.equal(armShield(data, names), data);
    assert.equal(data._fs_js, markerOf('TOKEN'));

    data._fs_started = 'NEWER';
    armShield(data, names);
    assert.equal(data._fs_js, markerOf('TOKEN'));
});

test('armShield is a no-op without a token', () => {
    const data = { _fs_started: '', _fs_js: '' };

    armShield(data, names);
    assert.equal(data._fs_js, '');
    assert.doesNotThrow(() => armShield(null, names));
});

test('fieldNamesFrom reads FormShield::fields() order', () => {
    assert.deepEqual(fieldNamesFrom({ form_reference: '', _fs_started: 'x', _fs_js: '', _fs_behaviour: '' }), names);
});

test('fieldNamesFrom prefers the names of a fieldSet over key order', () => {
    const set = {
        names: { honeypot: 'hp', timestamp: 'ts', js: 'js' },
        values: { js: '', ts: 'x', hp: '' },
        expires_at: 1,
    };

    assert.deepEqual(fieldNamesFrom(set), set.names);
});

test('fetchShield returns the JSON payload and throws on errors', async () => {
    const payload = { names, expires_at: 1, values: { form_reference: '', _fs_started: 'T', _fs_js: '' } };

    globalThis.fetch = async (url, init) => {
        assert.equal(url, '/form-shield/fields');
        assert.equal(init.headers.Accept, 'application/json');

        return { ok: true, json: async () => payload };
    };
    assert.deepEqual(await fetchShield('/form-shield/fields'), payload);

    globalThis.fetch = async () => ({ ok: false, status: 429 });
    await assert.rejects(fetchShield('/form-shield/fields'), /429/);
});

test('sha256 carries everything it needs, so its source runs on its own in a worker', async () => {
    const { sha256 } = await import('../../resources/js/client.js');
    const vm = await import('node:vm');
    const source = '(' + sha256.toString().replace(/^function\s+\w+/, 'function') + ')';

    const digest = vm.runInNewContext(source + '("abc")', { unescape, encodeURIComponent });

    assert.equal(digest, createHash('sha256').update('abc').digest('hex'));
});

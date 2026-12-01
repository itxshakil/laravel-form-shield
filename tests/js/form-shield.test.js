import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { JSDOM } from 'jsdom';


// What Token::marker() returns in PHP.
const markerOf = (token) => createHash('sha256').update('form-shield-marker:' + token).digest('hex');

const script = readFileSync(new URL('../../resources/js/form-shield.js', import.meta.url), 'utf8');

function page(body) {
    const dom = new JSDOM(`<!doctype html><body>${body}</body>`, { runScripts: 'outside-only' });
    dom.window.eval(script);

    return dom.window;
}

const form = (token = 'TOKEN') => `
    <form>
        <input name="email">
        <input type="hidden" name="_fs_started" value="${token}" data-form-shield-token>
        <input type="hidden" name="_fs_js" value="" data-form-shield-js>
    </form>`;

test('does nothing until the visitor interacts', () => {
    const window = page(form());

    assert.equal(window.document.querySelector('[data-form-shield-js]').value, '');
});

test('arms on first focus', () => {
    const window = page(form());
    const email = window.document.querySelector('[name=email]');

    email.dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));

    assert.equal(window.document.querySelector('[data-form-shield-js]').value, markerOf('TOKEN'));
});

test('arms each form on the page separately', () => {
    const window = page(form('A') + form('B'));
    const [first, second] = window.document.querySelectorAll('form');

    first.querySelector('[name=email]').dispatchEvent(new window.Event('input', { bubbles: true }));

    assert.equal(first.querySelector('[data-form-shield-js]').value, markerOf('A'));
    assert.equal(second.querySelector('[data-form-shield-js]').value, '');

    second.querySelector('[name=email]').dispatchEvent(new window.Event('input', { bubbles: true }));

    assert.equal(second.querySelector('[data-form-shield-js]').value, markerOf('B'));
});

test('fires a bubbling input event so wire:model picks the value up', () => {
    const window = page(form());
    const marker = window.document.querySelector('[data-form-shield-js]');
    let seen = null;

    marker.addEventListener('input', (e) => { seen = e.target.value; });
    window.document.querySelector('[name=email]').dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));

    assert.equal(seen, markerOf('TOKEN'));
});

test('arms forms added after load', () => {
    const window = page('');
    window.document.body.insertAdjacentHTML('beforeend', form('LATE'));

    window.document.querySelector('[name=email]').dispatchEvent(new window.Event('input', { bubbles: true }));

    assert.equal(window.document.querySelector('[data-form-shield-js]').value, markerOf('LATE'));
});

test('waits for Livewire to fill an empty token', () => {
    const window = page(form(''));
    const email = window.document.querySelector('[name=email]');
    const token = window.document.querySelector('[data-form-shield-token]');

    email.dispatchEvent(new window.Event('input', { bubbles: true }));
    assert.equal(window.document.querySelector('[data-form-shield-js]').value, '');

    token.value = 'FILLED';
    email.dispatchEvent(new window.Event('input', { bubbles: true }));
    assert.equal(window.document.querySelector('[data-form-shield-js]').value, markerOf('FILLED'));
});

test('loading the script twice registers listeners once', () => {
    const window = page(form());
    window.eval(script);

    let inputs = 0;
    window.document.querySelector('[data-form-shield-js]').addEventListener('input', () => inputs++);
    window.document.querySelector('[name=email]').dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));

    assert.equal(inputs, 1);
});

test('re-arms a form whose token was replaced in place, as Livewire does on reset', () => {
    const window = page(form('FIRST'));
    const email = window.document.querySelector('[name=email]');
    const token = window.document.querySelector('[data-form-shield-token]');
    const marker = window.document.querySelector('[data-form-shield-js]');

    email.dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));
    assert.equal(marker.value, markerOf('FIRST'));

    // resetFormShield() mints a new token and clears the marker; Livewire
    // morphs the values into the same <form> element.
    token.value = 'SECOND';
    marker.value = '';

    email.dispatchEvent(new window.Event('input', { bubbles: true }));

    assert.equal(marker.value, markerOf('SECOND'));
});

test('writes sha256("form-shield-marker:" + token) as lowercase hex, never the raw token', () => {
    const window = page(form('TOKEN'));

    window.document.querySelector('[name=email]').dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));

    // The digest PHP's Token::marker('TOKEN') returns.
    assert.equal(
        window.document.querySelector('[data-form-shield-js]').value,
        '4620bd61d9720aacf3c05e199bb31492b50e593957470d1a10609d1297789620',
    );
});

test('hashes a long v2-shaped token like the reference implementation', () => {
    const token = 'v2.' + 'MTc5MTAzNjAwMA'.repeat(12) + '.Y29udGFjdA.' + 'AbCdEf-_'.repeat(8);
    const window = page(form(token));

    window.document.querySelector('[name=email]').dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));

    assert.equal(window.document.querySelector('[data-form-shield-js]').value, markerOf(token));
});

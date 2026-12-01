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

// ---- restores and refresh ------------------------------------------------

function armedPage(token = 'TOKEN') {
    const window = page(form(token));
    window.document.querySelector('[name=email]').dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));

    return window;
}

test('a_bfcache_restore_re_arms', () => {
    const window = armedPage('TOKEN');
    const marker = window.document.querySelector('[data-form-shield-js]');

    // The browser restored the page with the field state reset.
    marker.value = '';
    window.dispatchEvent(new window.Event('pageshow'));
    assert.equal(marker.value, '', 'a pageshow that is not a restore does nothing');

    const restore = new window.Event('pageshow');
    restore.persisted = true;
    window.dispatchEvent(restore);

    assert.equal(marker.value, markerOf('TOKEN'));
});

test('re-arms after turbo, htmx and livewire navigations, but never forms nobody touched', () => {
    for (const name of ['turbo:render', 'htmx:afterSwap', 'livewire:navigated']) {
        const window = armedPage('TOKEN');
        const marker = window.document.querySelector('[data-form-shield-js]');

        marker.value = 'stale';
        window.document.dispatchEvent(new window.Event(name, { bubbles: true }));
        assert.equal(marker.value, markerOf('TOKEN'), name);
    }

    const window = page(form('UNTOUCHED'));
    window.document.dispatchEvent(new window.Event('turbo:render', { bubbles: true }));
    assert.equal(window.document.querySelector('[data-form-shield-js]').value, '');
});

const NOW = 1_800_000_000;

const refreshForm = (token = 'OLD', expires = NOW + 3600) => `
    <form>
        <input name="email">
        <input name="form_reference" value="">
        <input type="hidden" name="_fs_started" value="${token}" data-form-shield-token
               data-form-shield-refresh="/form-shield/fields?profile=contact" data-form-shield-expires="${expires}">
        <input type="hidden" name="_fs_js" value="" data-form-shield-js>
    </form>`;

function refreshPage(body, respond) {
    const dom = new JSDOM(`<!doctype html><body>${body}</body>`, { runScripts: 'outside-only', pretendToBeVisual: true });
    const { window } = dom;
    const timers = [];
    const requests = [];
    let nextId = 1;

    window.Date.now = () => NOW * 1000;
    window.setTimeout = (fn, ms) => { const id = nextId++; timers.push({ id, fn, ms, live: true }); return id; };
    window.clearTimeout = (id) => { const t = timers.find((x) => x.id === id); if (t) t.live = false; };
    window.fetch = async (url, init) => {
        requests.push({ url, init });

        return respond();
    };
    window.eval(script);

    // Fire the oldest live timer as the clock reaches its delay.
    const fire = () => {
        const timer = timers.filter((t) => t.live)[0];

        window.Date.now = () => NOW * 1000 + timer.ms;
        timer.live = false;
        timer.fn();
    };

    return { window, timers, requests, fire, live: () => timers.filter((t) => t.live) };
}

const flush = () => new Promise((resolve) => setImmediate(resolve));

const fresh = (token = 'NEW', expires = NOW + 7200) => ({
    ok: true,
    json: async () => ({
        names: { honeypot: 'form_reference', timestamp: '_fs_started', js: '_fs_js' },
        values: { form_reference: '', _fs_started: token, _fs_js: '' },
        expires_at: expires,
    }),
});

test('a_form_refreshes_before_expiry', async () => {
    const { window, live, requests, fire } = refreshPage(refreshForm('OLD', NOW + 3600), () => fresh('NEW', NOW + 7200));

    assert.equal(live().length, 1);
    assert.equal(live()[0].ms, (3600 - 60) * 1000);

    fire();
    await flush();

    assert.equal(requests[0].url, '/form-shield/fields?profile=contact');
    assert.equal(window.document.querySelector('[data-form-shield-token]').value, 'NEW');
    assert.equal(window.document.querySelector('[data-form-shield-token]').getAttribute('data-form-shield-expires'), String(NOW + 7200));

    // The next refetch is queued off the new expiry.
    const next = live().at(-1);
    assert.equal(next.ms, (7200 - 60 - (3600 - 60)) * 1000, 'measured from the clock at refresh time');
});

test('a refresh re-arms a form the visitor already touched, and leaves an untouched one unarmed', async () => {
    const touched = refreshPage(refreshForm(), () => fresh('NEW'));
    touched.window.document.querySelector('[name=email]').dispatchEvent(new touched.window.FocusEvent('focusin', { bubbles: true }));
    touched.fire();
    await flush();
    assert.equal(touched.window.document.querySelector('[data-form-shield-js]').value, markerOf('NEW'));

    const untouched = refreshPage(refreshForm(), () => fresh('NEW'));
    untouched.fire();
    await flush();
    assert.equal(untouched.window.document.querySelector('[data-form-shield-js]').value, '');
});

test('a refresh clears the honeypot and survives a network error without noise', async () => {
    const errors = [];
    const { window, fire } = refreshPage(refreshForm(), () => fresh('NEW'));
    window.console.error = (...a) => errors.push(a);
    window.document.querySelector('[name=form_reference]').value = 'bot';
    fire();
    await flush();
    assert.equal(window.document.querySelector('[name=form_reference]').value, '');

    const broken = refreshPage(refreshForm(), () => { throw new Error('offline'); });
    broken.window.console.error = (...a) => errors.push(a);
    broken.fire();
    await flush();
    assert.equal(broken.window.document.querySelector('[data-form-shield-token]').value, 'OLD');

    const failing = refreshPage(refreshForm(), () => ({ ok: false, status: 429, json: async () => ({}) }));
    failing.fire();
    await flush();
    assert.equal(failing.window.document.querySelector('[data-form-shield-token]').value, 'OLD');
    assert.deepEqual(errors, []);
});

test('client_reads_names_not_key_order', async () => {
    const reordered = {
        ok: true,
        json: async () => ({
            names: { honeypot: 'hp_x', timestamp: 'ts_x', js: 'js_x' },
            values: { js_x: '', ts_x: 'NEW', hp_x: '' },
            expires_at: NOW + 7200,
        }),
    };
    const body = `<form><input name="hp_x" value="bot">
        <input type="hidden" name="ts_x" value="OLD" data-form-shield-token data-form-shield-refresh="/f" data-form-shield-expires="${NOW + 3600}">
        <input type="hidden" name="js_x" value="" data-form-shield-js></form>`;
    const { window, fire } = refreshPage(body, () => reordered);

    fire();
    await flush();

    assert.equal(window.document.querySelector('[name=ts_x]').value, 'NEW');
    assert.equal(window.document.querySelector('[name=hp_x]').value, '');
});

test('skips the refetch while the tab is hidden and refetches when it becomes visible', async () => {
    const { window, live, requests, fire } = refreshPage(refreshForm('OLD', NOW + 3600), () => fresh('NEW'));
    let hidden = true;
    Object.defineProperty(window.document, 'hidden', { get: () => hidden, configurable: true });

    fire();
    await flush();
    assert.equal(requests.length, 0);

    // Not overdue yet: becoming visible only matters once the refresh time has passed.
    window.Date.now = () => NOW * 1000;
    hidden = false;
    window.document.dispatchEvent(new window.Event('visibilitychange'));
    await flush();
    assert.equal(requests.length, 0);

    window.Date.now = () => (NOW + 3600 - 30) * 1000;
    window.document.dispatchEvent(new window.Event('visibilitychange'));
    await flush();
    assert.equal(requests.length, 1);
    assert.equal(window.document.querySelector('[data-form-shield-token]').value, 'NEW');
});

test('stops refreshing a form that left the DOM', async () => {
    const { window, live, requests } = refreshPage(refreshForm(), () => fresh('NEW'));
    const timer = live()[0];

    window.document.querySelector('form').remove();
    await flush();

    assert.equal(live().length, 0, 'the timer is cleared');
    timer.fn();
    await flush();
    assert.equal(requests.length, 0);
});

test('schedules a refresh for forms added after load', async () => {
    const { window, live } = refreshPage('', () => fresh());

    window.document.body.insertAdjacentHTML('beforeend', refreshForm());
    await flush();

    assert.equal(live().length, 1);
});

test('forms without refresh attributes schedule nothing', () => {
    const { live } = refreshPage(form(), () => fresh());

    assert.equal(live().length, 0);
});

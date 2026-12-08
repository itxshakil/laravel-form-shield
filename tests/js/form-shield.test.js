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

// A proof-of-work payload whose answer is `number`, shaped like ProofOfWork::issue().
function challengePayload(number, maxnumber = 300) {
    const salt = 'salt' + number + '?expires=9999999999&parked=P';

    return {
        algorithm: 'SHA-256',
        challenge: createHash('sha256').update(salt + number).digest('hex'),
        salt,
        signature: 'sig',
        maxnumber,
    };
}

const decodeSolution = (solution) => JSON.parse(Buffer.from(solution, 'base64').toString());

test('exposes a solver that matches the PHP verifier', async () => {
    const window = page('');
    const payload = challengePayload(42);

    const solution = decodeSolution(await window.FormShield.solve(payload));

    assert.deepEqual(solution, { algorithm: 'SHA-256', challenge: payload.challenge, number: 42, salt: payload.salt, signature: 'sig' });
    await assert.rejects(window.FormShield.solve({ ...challengePayload(500), maxnumber: 10 }));
});

test('the challenge page solves and posts the solution with a real form submit', async () => {
    const payload = challengePayload(7);
    const attribute = JSON.stringify(payload).replace(/"/g, '&quot;');
    const dom = new JSDOM(`<!doctype html><body>
        <form method="POST" action="/form-shield/challenge/P" data-form-shield-challenge="${attribute}">
            <p data-form-shield-status data-form-shield-failed="Failed">Checking your browser…</p>
            <progress max="300" data-form-shield-progress></progress>
            <input type="hidden" name="solution" value="">
            <p data-form-shield-back hidden><a href="/">Back</a></p>
        </form></body>`, { runScripts: 'outside-only' });
    let submitted = null;

    dom.window.HTMLFormElement.prototype.submit = function () { submitted = this.elements.solution.value; };
    dom.window.eval(script);
    await flush();

    assert.equal(decodeSolution(submitted).number, 7);
});

test('the challenge page shows the back link when it cannot solve', async () => {
    const attribute = JSON.stringify({ ...challengePayload(500), maxnumber: 10 }).replace(/"/g, '&quot;');
    const dom = new JSDOM(`<!doctype html><body>
        <form data-form-shield-challenge="${attribute}">
            <p data-form-shield-status data-form-shield-failed="Failed">Checking</p>
            <progress max="10" data-form-shield-progress></progress>
            <input type="hidden" name="solution" value="">
            <p data-form-shield-back hidden><a href="/">Back</a></p>
        </form></body>`, { runScripts: 'outside-only' });

    dom.window.HTMLFormElement.prototype.submit = () => assert.fail('must not submit');
    dom.window.eval(script);
    await flush();

    assert.equal(dom.window.document.querySelector('[data-form-shield-status]').textContent, 'Failed');
    assert.equal(dom.window.document.querySelector('[data-form-shield-back]').hidden, false);
});

function challengeEventPage(respond) {
    const window = page(`<div wire:id="c1">${form()}</div>`);
    const requests = [];
    let resubmits = 0;

    window.fetch = async (url, init) => {
        requests.push({ url, init });

        return respond();
    };
    window.HTMLFormElement.prototype.requestSubmit = function () { resubmits++; };

    // The visitor's first submit, which the server answered with a challenge.
    const formElement = window.document.querySelector('form');
    formElement.addEventListener('submit', (e) => e.preventDefault());
    formElement.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));

    return { window, requests, resubmits: () => resubmits };
}

test('a dispatched challenge is solved, posted, and the form submitted again', async () => {
    const { window, requests, resubmits } = challengeEventPage(() => ({ ok: true, status: 200 }));
    const payload = challengePayload(3);
    let solved = null;

    window.addEventListener('form-shield:challenge-solved', (e) => { solved = e.detail.parkedId; });
    // Livewire 3 dispatches on the component element, with named params as the detail.
    window.document.querySelector('[wire\\:id]').dispatchEvent(new window.CustomEvent('form-shield:challenge', {
        bubbles: true,
        detail: { parkedId: 'P', payload, url: '/form-shield/challenge/P', driver: 'pow' },
    }));
    await flush();

    assert.equal(requests.length, 1);
    assert.equal(requests[0].url, '/form-shield/challenge/P');
    assert.equal(requests[0].init.method, 'POST');
    assert.equal(requests[0].init.credentials, 'same-origin');
    assert.equal(decodeSolution(JSON.parse(requests[0].init.body).solution).number, 3);
    assert.equal(resubmits(), 1);
    assert.equal(solved, 'P');
});

test('a rejected challenge announces the failure and does not resubmit', async () => {
    const { window, resubmits } = challengeEventPage(() => ({ ok: false, status: 422 }));
    let failed = null;

    window.addEventListener('form-shield:challenge-failed', (e) => { failed = e.detail.parkedId; });
    window.dispatchEvent(new window.CustomEvent('form-shield:challenge', {
        detail: [{ parkedId: 'P', payload: challengePayload(3), url: '/form-shield/challenge/P' }],
    }));
    await flush();

    assert.equal(failed, 'P');
    assert.equal(resubmits(), 0);
});

test('a hosted provider challenge is not solved in the background', async () => {
    const { window, requests, resubmits } = challengeEventPage(() => ({ ok: true, status: 200 }));
    let failed = null;

    window.addEventListener('form-shield:challenge-failed', (e) => { failed = e.detail.parkedId; });
    window.dispatchEvent(new window.CustomEvent('form-shield:challenge', {
        detail: [{ parkedId: 'P', driver: 'turnstile', payload: { sitekey: 'k' }, url: '/form-shield/challenge/P' }],
    }));
    await flush();

    assert.equal(failed, 'P');
    assert.equal(requests.length, 0);
    assert.equal(resubmits(), 0);
});

test('a visibility change while a refresh is in flight does not fetch twice', async () => {
    const { window, requests, fire } = refreshPage(refreshForm('OLD', NOW + 3600), () => new Promise(() => {}));
    let hidden = true;
    Object.defineProperty(window.document, 'hidden', { get: () => hidden, configurable: true });

    fire();
    hidden = false;
    window.Date.now = () => (NOW + 3600 - 30) * 1000;
    window.document.dispatchEvent(new window.Event('visibilitychange'));
    await flush();
    window.document.dispatchEvent(new window.Event('visibilitychange'));
    await flush();

    assert.equal(requests.length, 1);
});

test('a page change only looks at the nodes that were added', async () => {
    const { window, live } = refreshPage(refreshForm(), () => fresh());
    // Past the page's own load, which looks for challenge pages once.
    await flush();
    let documentScans = 0;
    const original = window.document.querySelectorAll.bind(window.document);
    window.document.querySelectorAll = (selector) => {
        documentScans++;

        return original(selector);
    };

    window.document.body.insertAdjacentHTML('beforeend', '<p>unrelated</p>' + refreshForm('SECOND'));
    await flush();

    assert.equal(documentScans, 0);
    assert.equal(live().length, 2);
});

function twoFormPage() {
    const window = page(`${form('A')}<form id="plain"><input name="q"></form>${form('B')}`);
    const resubmitted = [];

    window.fetch = async () => ({ ok: true, status: 200 });
    window.HTMLFormElement.prototype.requestSubmit = function () { resubmitted.push(this.querySelector('[data-form-shield-token]')?.value ?? this.id); };

    const submit = (element) => {
        element.addEventListener('submit', (e) => e.preventDefault());
        element.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
    };

    const challenge = () => window.dispatchEvent(new window.CustomEvent('form-shield:challenge', {
        detail: { parkedId: 'P', payload: challengePayload(2), url: '/form-shield/challenge/P', driver: 'pow' },
    }));

    return { window, resubmitted, submit, challenge };
}

test('a challenge resubmits the shielded form that was submitted, not a later plain one', async () => {
    const { window, resubmitted, submit, challenge } = twoFormPage();
    const [first, plain] = window.document.querySelectorAll('form');

    submit(first);
    submit(plain);
    challenge();
    await flush();

    assert.deepEqual(resubmitted, ['A']);
});

test('a form is resubmitted for one challenge only', async () => {
    const { window, resubmitted, submit, challenge } = twoFormPage();

    submit(window.document.querySelector('form'));
    challenge();
    await flush();
    challenge();
    await flush();

    assert.deepEqual(resubmitted, ['A']);
});

// ---- behaviour summary ---------------------------------------------------

const behaviourForm = (extra = '') => `
    <form>
        <input name="email">
        <textarea name="message"></textarea>
        <input type="hidden" name="_fs_started" value="TOKEN" data-form-shield-token>
        <input type="hidden" name="_fs_js" value="" data-form-shield-js>
        <input type="hidden" name="_fs_behaviour" value="" data-form-shield-behaviour>
        ${extra}
    </form>
    <input name="outside">`;

function clock(window, start = 1000000) {
    let now = start;
    window.Date.now = () => now;

    return (ms) => { now += ms; };
}

function key(window, target, init = {}) {
    target.dispatchEvent(new window.KeyboardEvent('keydown', { bubbles: true, key: 'a', ...init }));
}

function submit(window, form) {
    form.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));

    return form.querySelector('[data-form-shield-behaviour]').value;
}

test('writes the time from first input to submit, the keystrokes and the paste-only flag on submit', () => {
    const window = page(behaviourForm());
    const advance = clock(window);
    const form = window.document.querySelector('form');
    const email = form.querySelector('[name=email]');

    email.dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));
    advance(5000);
    key(window, email);
    advance(1200);
    key(window, email);
    key(window, form.querySelector('[name=message]'));
    advance(800);

    assert.equal(form.querySelector('[data-form-shield-behaviour]').value, '');
    assert.equal(submit(window, form), 'v1.2000.3.0');
});

test('a paste with no keystrokes is paste-only', () => {
    const window = page(behaviourForm());
    const advance = clock(window);
    const form = window.document.querySelector('form');

    form.querySelector('[name=message]').dispatchEvent(new window.Event('paste', { bubbles: true }));
    advance(700);

    assert.equal(submit(window, form), 'v1.700.0.1');
});

test('the keys of a paste shortcut and lone modifiers are not keystrokes', () => {
    const window = page(behaviourForm());
    clock(window);
    const form = window.document.querySelector('form');
    const message = form.querySelector('[name=message]');

    key(window, message, { key: 'Control', ctrlKey: true });
    key(window, message, { key: 'v', ctrlKey: true });
    key(window, message, { key: 'Meta', metaKey: true });
    key(window, message, { key: 'v', metaKey: true });
    key(window, message, { key: 'Shift', shiftKey: true });
    message.dispatchEvent(new window.Event('paste', { bubbles: true }));

    assert.equal(submit(window, form), 'v1.0.0.1');
});

test('typing after a paste is not paste-only', () => {
    const window = page(behaviourForm());
    clock(window);
    const form = window.document.querySelector('form');
    const message = form.querySelector('[name=message]');

    message.dispatchEvent(new window.Event('paste', { bubbles: true }));
    key(window, message, { key: 'A', shiftKey: true });

    assert.equal(submit(window, form), 'v1.0.1.0');
});

test('leaves the summary empty when nobody typed or pasted', () => {
    const window = page(behaviourForm());
    clock(window);
    const form = window.document.querySelector('form');

    form.querySelector('[name=email]').dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));

    assert.equal(submit(window, form), '');
});

test('the shield script\'s own writes and keys outside the form are not input', () => {
    const window = page(behaviourForm());
    const advance = clock(window);
    const form = window.document.querySelector('form');

    // Arming writes the marker and fires an input event on it.
    form.querySelector('[name=email]').dispatchEvent(new window.FocusEvent('focusin', { bubbles: true }));
    key(window, window.document.querySelector('[name=outside]'));
    advance(9000);
    form.querySelector('[name=email]').dispatchEvent(new window.Event('input', { bubbles: true }));
    advance(300);

    assert.equal(submit(window, form), 'v1.300.0.0');
});

test('each form keeps its own summary', () => {
    const window = page(behaviourForm() + behaviourForm());
    clock(window);
    const [first, second] = window.document.querySelectorAll('form');

    key(window, first.querySelector('[name=email]'));
    key(window, first.querySelector('[name=email]'));
    second.querySelector('[name=email]').dispatchEvent(new window.Event('paste', { bubbles: true }));

    assert.equal(submit(window, first), 'v1.0.2.0');
    assert.equal(submit(window, second), 'v1.0.0.1');
});

test('the summary fires a bubbling input event so wire:model sends it with the action', () => {
    const window = page(behaviourForm());
    clock(window);
    const form = window.document.querySelector('form');
    let seen = null;

    form.querySelector('[data-form-shield-behaviour]').addEventListener('input', (e) => { seen = e.target.value; });
    key(window, form.querySelector('[name=email]'));

    assert.equal(submit(window, form), 'v1.0.1.0');
    assert.equal(seen, 'v1.0.1.0');
});

test('a form without the behaviour field still submits untouched', () => {
    const window = page(form());
    clock(window);
    const shielded = window.document.querySelector('form');

    shielded.querySelector('[name=email]').dispatchEvent(new window.Event('input', { bubbles: true }));
    key(window, shielded.querySelector('[name=email]'));

    assert.doesNotThrow(() => shielded.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true })));
    assert.equal(shielded.querySelector('[data-form-shield-js]').value, markerOf('TOKEN'));
});

test('a new token starts a new summary, as after Livewire resets the form', () => {
    const window = page(behaviourForm());
    const advance = clock(window);
    const form = window.document.querySelector('form');
    const email = form.querySelector('[name=email]');

    key(window, email);
    advance(4000);
    key(window, email);
    assert.equal(submit(window, form), 'v1.4000.2.0');

    // The submission succeeded and the component put in fresh fields.
    form.querySelector('[data-form-shield-token]').value = 'NEXT';
    form.querySelector('[data-form-shield-js]').value = '';
    form.querySelector('[data-form-shield-behaviour]').value = '';
    advance(60000);
    key(window, email);
    advance(500);

    assert.equal(submit(window, form), 'v1.500.1.0');
});

test('a new token with no input since leaves the summary empty', () => {
    const window = page(behaviourForm());
    clock(window);
    const form = window.document.querySelector('form');

    key(window, form.querySelector('[name=email]'));
    assert.equal(submit(window, form), 'v1.0.1.0');

    form.querySelector('[data-form-shield-token]').value = 'NEXT';
    form.querySelector('[data-form-shield-behaviour]').value = '';

    assert.equal(submit(window, form), '');
});

test('a refresh before expiry keeps the summary of the form being filled', async () => {
    const body = refreshForm().replace('</form>', '<input type="hidden" name="_fs_behaviour" value="" data-form-shield-behaviour></form>');
    const { window, fire } = refreshPage(body, () => fresh('NEW'));
    const form = window.document.querySelector('form');

    key(window, form.querySelector('[name=email]'));
    fire();
    await flush();
    assert.equal(form.querySelector('[data-form-shield-token]').value, 'NEW');
    key(window, form.querySelector('[name=email]'));

    assert.equal(submit(window, form), 'v1.' + ((3600 - 60) * 1000) + '.2.0');
});

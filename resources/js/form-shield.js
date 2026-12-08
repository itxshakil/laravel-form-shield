/**
 * Laravel Form Shield: arms each protected form on the visitor's first
 * interaction by writing the marker derived from its token into the JS marker field.
 *
 * Arming on interaction, not on load, is the point. A headless client has to
 * simulate focus or typing to fill the field, which is why this isn't a
 * DOMContentLoaded sweep.
 *
 * Works with plain forms, forms added later (Turbo, Livewire, Alpine), and
 * Livewire's wire:model, because the input event it fires bubbles.
 */
(function () {
    if (window.__formShieldArmed) {
        return;
    }

    window.__formShieldArmed = true;

    // Synchronous SHA-256. crypto.subtle is async and missing on plain-HTTP origins.
    // The same function as sha256() in client.js, copied because this script
    // is inlined rather than imported: change both together.
    var K = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];

    function sha256(text) {
        var bytes = unescape(encodeURIComponent(text));
        var length = bytes.length;
        var words = [];
        var i, j;

        for (i = 0; i < length; i++) {
            words[i >> 2] |= bytes.charCodeAt(i) << (24 - (i % 4) * 8);
        }

        words[length >> 2] |= 0x80 << (24 - (length % 4) * 8);
        words[(((length + 8) >> 6) << 4) + 15] = length * 8;

        var h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
        var w = new Array(64);

        function rotr(x, n) {
            return (x >>> n) | (x << (32 - n));
        }

        for (i = 0; i < words.length; i += 16) {
            var a = h.slice();

            for (j = 0; j < 64; j++) {
                if (j < 16) {
                    w[j] = words[i + j] | 0;
                } else {
                    var s0 = rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >>> 3);
                    var s1 = rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >>> 10);

                    w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
                }

                var t1 = (a[7] + (rotr(a[4], 6) ^ rotr(a[4], 11) ^ rotr(a[4], 25)) + ((a[4] & a[5]) ^ (~a[4] & a[6])) + K[j] + w[j]) | 0;
                var t2 = ((rotr(a[0], 2) ^ rotr(a[0], 13) ^ rotr(a[0], 22)) + ((a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]))) | 0;

                a = [(t1 + t2) | 0, a[0], a[1], a[2], (a[3] + t1) | 0, a[4], a[5], a[6]];
            }

            for (j = 0; j < 8; j++) {
                h[j] = (h[j] + a[j]) | 0;
            }
        }

        return h.map(function (x) {
            return ('00000000' + (x >>> 0).toString(16)).slice(-8);
        }).join('');
    }

    // Must match Token::marker() in PHP.
    function markerFor(token) {
        return sha256('form-shield-marker:' + token);
    }

    // Forms the visitor has interacted with. Only those are re-armed after a
    // restore, so a form nobody touched still waits for a real interaction.
    var armed = typeof WeakSet === 'function' ? new WeakSet() : null;

    function arm(form) {
        if (!form) {
            return;
        }

        var token = form.querySelector('[data-form-shield-token]');
        var marker = form.querySelector('[data-form-shield-js]');

        if (!token || !marker || !token.value) {
            return;
        }

        if (armed) {
            armed.add(form);
        }

        var expected = markerFor(token.value);

        // Compare values rather than remember the form: Livewire's
        // resetFormShield() puts a new token and an empty marker into the same
        // <form> element, and that form must arm again.
        if (marker.value === expected) {
            return;
        }

        marker.value = expected;
        marker.dispatchEvent(new Event('input', { bubbles: true }));
    }

    // The refresh writes fields and fires input events for wire:model; those
    // are not visitor interaction and must not arm a form nobody touched.
    var refreshing = false;

    function onInteraction(event) {
        if (refreshing) {
            return;
        }

        var target = event.target;

        // .form exists on every form control, so the common case (every keystroke
        // after the first) costs a property read and two querySelector calls.
        arm(target && (target.form || (target.closest && target.closest('form'))));
    }

    document.addEventListener('focusin', onInteraction, true);
    document.addEventListener('input', onInteraction, true);
    document.addEventListener('pointerdown', onInteraction, true);

    // How the form was filled, summarised on the page and sent on submit as
    // v1.<first input to submit, ms>.<keystrokes>.<paste only, 0 or 1>. Only
    // forms that render the behaviour field are watched, and only the summary
    // leaves the page. Nothing typed or pasted leaves the field empty.
    // A summary belongs to the token it started under: a new token (Livewire
    // resetting the form after a submission, new fields swapped in) starts a
    // new one. A refresh before expiry carries it over to the new token.
    var behaviour = typeof WeakMap === 'function' ? new WeakMap() : null;

    function tokenValue(form) {
        var token = form.querySelector('[data-form-shield-token]');

        return token ? token.value : '';
    }

    function summaryOf(form) {
        var state = behaviour && behaviour.get(form);

        return state && state.token === tokenValue(form) ? state : null;
    }
    var MODIFIERS = ['Alt', 'AltGraph', 'CapsLock', 'Control', 'Meta', 'Shift'];

    function shieldField(target) {
        return target.hasAttribute('data-form-shield-token') || target.hasAttribute('data-form-shield-js') || target.hasAttribute('data-form-shield-behaviour');
    }

    // The keys of a paste shortcut are part of the paste, not typing.
    function keystroke(event) {
        var paste = ((event.ctrlKey || event.metaKey) && (event.key === 'v' || event.key === 'V')) || (event.shiftKey && event.key === 'Insert');

        return !paste && MODIFIERS.indexOf(event.key) === -1;
    }

    function observe(event) {
        var target = event.target;
        var form = target && target.nodeType === 1 && (target.form || target.closest('form'));

        if (refreshing || !behaviour || !form || shieldField(target) || !form.querySelector('[data-form-shield-behaviour]')) {
            return;
        }

        var state = summaryOf(form);

        if (!state) {
            state = { token: tokenValue(form), first: Date.now(), keys: 0, pasted: false };
            behaviour.set(form, state);
        }

        if (event.type === 'paste') {
            state.pasted = true;
        } else if (event.type === 'keydown' && keystroke(event)) {
            state.keys++;
        }
    }

    document.addEventListener('input', observe, true);
    document.addEventListener('keydown', observe, true);
    document.addEventListener('paste', observe, true);

    // Capture phase, so the value is in place, and wire:model has it, before
    // the form's own submit handler runs.
    document.addEventListener('submit', function (event) {
        var form = event.target;
        var state = form && form.nodeType === 1 && summaryOf(form);
        var field = state && form.querySelector('[data-form-shield-behaviour]');

        if (field) {
            setValue(field, 'v1.' + Math.min(Math.max(0, Date.now() - state.first), 9999999)
                + '.' + Math.min(state.keys, 99999)
                + '.' + (state.pasted && state.keys === 0 ? 1 : 0));
        }
    }, true);

    // Page restores: bfcache, Turbo, htmx and Livewire navigation can bring a
    // form back with its fields reset or swapped. Re-check the forms that were
    // armed, or that still carry a marker; a restored form whose token is still
    // valid is simply armed again.
    function rearmAll() {
        var forms = document.querySelectorAll('form');

        for (var i = 0; i < forms.length; i++) {
            var marker = forms[i].querySelector('[data-form-shield-js]');

            if (marker && (marker.value !== '' || (armed && armed.has(forms[i])))) {
                arm(forms[i]);
            }
        }
    }

    window.addEventListener('pageshow', function (event) {
        if (event.persisted) {
            rearmAll();
        }
    });

    ['turbo:render', 'htmx:afterSwap', 'livewire:navigated'].forEach(function (name) {
        document.addEventListener(name, rearmAll);
    });

    // Refresh before expiry: a form that stays open past its token's
    // lifetime fetches new fields shortly before the old ones stop working.
    // Only components rendered while the fields route is enabled carry the
    // data-form-shield-refresh attribute.
    var LEAD_MS = 60000;
    var MAX_DELAY = 2147483647;
    var timers = typeof Map === 'function' ? new Map() : null;
    // Forms whose fields are being fetched, so a second trigger waits for that answer.
    var fetching = typeof WeakSet === 'function' ? new WeakSet() : null;

    function tokenOf(form) {
        return form.querySelector('[data-form-shield-token][data-form-shield-refresh]');
    }

    function dueAt(token) {
        var expires = parseInt(token.getAttribute('data-form-shield-expires'), 10);

        return isNaN(expires) ? null : expires * 1000 - LEAD_MS;
    }

    function unschedule(form) {
        if (timers.has(form)) {
            clearTimeout(timers.get(form));
            timers.delete(form);
        }
    }

    function schedule(form) {
        var token = tokenOf(form);
        var due = token ? dueAt(token) : null;

        unschedule(form);

        if (due === null) {
            return;
        }

        var delay = Math.min(Math.max(0, due - Date.now()), MAX_DELAY);

        timers.set(form, setTimeout(function () {
            timers.delete(form);
            tick(form);
        }, delay));
    }

    function tick(form) {
        if (!form.isConnected) {
            return;
        }

        var token = tokenOf(form);
        var due = token ? dueAt(token) : null;

        if (due === null) {
            return;
        }

        if (due - Date.now() > 0) {
            // The delay was capped: wait the rest.
            schedule(form);

            return;
        }

        // A hidden tab can wait; visibilitychange picks the form up again.
        if (document.hidden) {
            timers.set(form, null);

            return;
        }

        refresh(form, token);
    }

    function fieldNamed(form, name) {
        for (var i = 0; i < form.elements.length; i++) {
            if (form.elements[i].name === name) {
                return form.elements[i];
            }
        }

        return null;
    }

    function setValue(input, value) {
        if (input && input.value !== value) {
            input.value = value;
            input.dispatchEvent(new Event('input', { bubbles: true }));
        }
    }

    function apply(form, token, data) {
        var names = data && data.names;
        var values = data && data.values;

        if (!names || !values || typeof values[names.timestamp] !== 'string') {
            return;
        }

        var wasArmed = armed && armed.has(form);
        var summary = summaryOf(form);

        refreshing = true;

        try {
            setValue(fieldNamed(form, names.honeypot), values[names.honeypot] || '');
            setValue(fieldNamed(form, names.timestamp), values[names.timestamp]);
            setValue(fieldNamed(form, names.js), values[names.js] || '');
        } finally {
            refreshing = false;
        }

        if (summary) {
            summary.token = tokenValue(form);
        }

        token.setAttribute('data-form-shield-expires', String(data.expires_at));

        if (wasArmed) {
            arm(form);
        }

        schedule(form);
    }

    function refresh(form, token) {
        // A failed refresh is not worth a console line: the form still works
        // until the token expires, and the server answers an expired one with
        // a verdict the app already handles. A new attempt happens on the next
        // visibility change.
        timers.set(form, null);

        if (fetching) {
            if (fetching.has(form)) {
                return;
            }

            fetching.add(form);
        }

        function settled() {
            if (fetching) {
                fetching.delete(form);
            }
        }

        fetch(token.getAttribute('data-form-shield-refresh'), {
            credentials: 'same-origin',
            headers: { Accept: 'application/json' }
        }).then(function (response) {
            return response.ok ? response.json() : null;
        }).then(function (data) {
            settled();

            if (form.isConnected) {
                apply(form, token, data);
            }
        }).catch(settled);
    }

    function track(token) {
        var form = token.form || token.closest('form');

        if (form && !timers.has(form)) {
            schedule(form);
        }
    }

    function scan(root) {
        if (root.nodeType === 1 && root.matches('[data-form-shield-refresh]')) {
            track(root);
        }

        var tokens = root.querySelectorAll ? root.querySelectorAll('[data-form-shield-refresh]') : [];

        for (var i = 0; i < tokens.length; i++) {
            track(tokens[i]);
        }
    }

    function sweep() {
        timers.forEach(function (id, form) {
            if (!form.isConnected) {
                clearTimeout(id);
                timers.delete(form);
            }
        });
    }

    if (timers && typeof MutationObserver === 'function') {
        scan(document);

        new MutationObserver(function (mutations) {
            sweep();

            // Only what was added can hold a new form: a large page with frequent
            // updates (Livewire, htmx) isn't searched whole on each one.
            for (var i = 0; i < mutations.length; i++) {
                for (var j = 0; j < mutations[i].addedNodes.length; j++) {
                    if (mutations[i].addedNodes[j].nodeType === 1) {
                        scan(mutations[i].addedNodes[j]);
                    }
                }
            }
        }).observe(document.documentElement, { childList: true, subtree: true });

        document.addEventListener('visibilitychange', function () {
            if (document.hidden) {
                return;
            }

            timers.forEach(function (id, form) {
                var token = tokenOf(form);
                var due = token ? dueAt(token) : null;

                if (id === null && due !== null && due - Date.now() <= 0) {
                    refresh(form, token);
                }
            });
        });
    }

    // Challenges. A policy with a challenge band answers a grey-zone
    // submission with a proof-of-work challenge: find n in [0, maxnumber]
    // where sha256(salt + n) equals `challenge`. This is the same search as
    // challenge.js, carried here because this script is inlined, not a module.
    var CHUNK = 1000;

    function solve(payload, onProgress) {
        return new Promise(function (resolve, reject) {
            var n = 0;
            var max = payload && typeof payload.maxnumber === 'number' ? payload.maxnumber : -1;

            function encode(number) {
                var json = JSON.stringify({
                    algorithm: payload.algorithm,
                    challenge: payload.challenge,
                    number: number,
                    salt: payload.salt,
                    signature: payload.signature
                });

                return btoa(unescape(encodeURIComponent(json)));
            }

            function chunk() {
                var end = Math.min(n + CHUNK, max + 1);

                for (; n < end; n++) {
                    if (sha256(payload.salt + n) === payload.challenge) {
                        resolve(encode(n));

                        return;
                    }
                }

                if (onProgress) {
                    onProgress(n);
                }

                if (n > max) {
                    reject(new Error('Form Shield: no solution found for the challenge'));

                    return;
                }

                // Yield, so the page stays responsive while the search runs.
                setTimeout(chunk, 0);
            }

            chunk();
        });
    }

    window.FormShield = window.FormShield || {};
    window.FormShield.solve = solve;

    // The challenge page: solve, then post the solution with a real form
    // submission, so the browser follows wherever the replayed form leads.
    function runChallengePage(form) {
        var payload;

        try {
            payload = JSON.parse(form.getAttribute('data-form-shield-challenge'));
        } catch (error) {
            payload = null;
        }

        var progress = form.querySelector('[data-form-shield-progress]');
        var status = form.querySelector('[data-form-shield-status]');
        var back = form.querySelector('[data-form-shield-back]');

        function fail() {
            if (status) {
                status.textContent = status.getAttribute('data-form-shield-failed') || status.textContent;
            }

            if (progress) {
                progress.hidden = true;
            }

            if (back) {
                back.hidden = false;
            }
        }

        if (!payload) {
            fail();

            return;
        }

        solve(payload, function (attempts) {
            if (progress) {
                progress.value = attempts;
            }
        }).then(function (solution) {
            form.elements.solution.value = solution;

            if (progress) {
                progress.value = progress.max;
            }

            form.submit();
        }, fail);
    }

    function startChallengePages() {
        var forms = document.querySelectorAll('form[data-form-shield-challenge]');

        for (var i = 0; i < forms.length; i++) {
            runChallengePage(forms[i]);
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', startChallengePages);
    } else {
        startChallengePages();
    }

    // Livewire, and any script that dispatches `form-shield:challenge` with
    // {parkedId, payload, url}: solve, post the solution, then submit the
    // form again. The server lets that second run through.
    //
    // The form to submit again is the shielded form submitted last, and only
    // for the first challenge after that submit: a plain form submitted since,
    // or a later challenge with no new submit, never resubmits it.
    var lastSubmitted = null;

    document.addEventListener('submit', function (event) {
        var target = event.target;

        if (target && target.querySelector && target.querySelector('[data-form-shield-token]')) {
            lastSubmitted = target;
        }
    }, true);

    function formFor(event) {
        var root = event.target && event.target.nodeType === 1 ? event.target : null;
        var submitted = lastSubmitted;

        lastSubmitted = null;

        if (submitted && submitted.isConnected && (!root || root === submitted || root.contains(submitted))) {
            return submitted;
        }

        var token = root && root.querySelector('[data-form-shield-token]');

        return token ? (token.form || token.closest('form')) : null;
    }

    function announce(name, detail) {
        window.dispatchEvent(new CustomEvent(name, { detail: detail }));
    }

    window.addEventListener('form-shield:challenge', function (event) {
        // Livewire 3 passes named params as the detail object; Livewire 2 as an array.
        var detail = Array.isArray(event.detail) ? event.detail[0] : event.detail;
        var form = formFor(event);

        if (!detail || !detail.payload || !detail.url) {
            return;
        }

        // Only the proof-of-work challenge solves itself. A hosted provider's
        // widget needs the app to render it, so say so instead of hanging.
        if (detail.driver && detail.driver !== 'pow') {
            announce('form-shield:challenge-failed', {
                parkedId: detail.parkedId,
                error: new Error('Form Shield: the [' + detail.driver + '] challenge needs its widget on the page; it can not be solved in the background')
            });

            return;
        }

        solve(detail.payload).then(function (solution) {
            return fetch(detail.url, {
                method: 'POST',
                credentials: 'same-origin',
                headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
                body: JSON.stringify({ solution: solution })
            });
        }).then(function (response) {
            if (!response.ok) {
                throw new Error('Form Shield: the challenge was not accepted (' + response.status + ')');
            }

            announce('form-shield:challenge-solved', detail);

            if (form && form.isConnected) {
                if (typeof form.requestSubmit === 'function') {
                    form.requestSubmit();
                } else {
                    form.submit();
                }
            }
        }).catch(function (error) {
            announce('form-shield:challenge-failed', { parkedId: detail.parkedId, error: error });
        });
    });
})();

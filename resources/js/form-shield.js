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

    function arm(form) {
        if (!form) {
            return;
        }

        var token = form.querySelector('[data-form-shield-token]');
        var marker = form.querySelector('[data-form-shield-js]');

        if (!token || !marker || !token.value) {
            return;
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

    function onInteraction(event) {
        var target = event.target;

        // .form exists on every form control, so the common case (every keystroke
        // after the first) costs a property read and two querySelector calls.
        arm(target && (target.form || (target.closest && target.closest('form'))));
    }

    document.addEventListener('focusin', onInteraction, true);
    document.addEventListener('input', onInteraction, true);
    document.addEventListener('pointerdown', onInteraction, true);
})();

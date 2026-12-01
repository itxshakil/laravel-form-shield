{{--
    Shared by the hosted-provider challenge pages. The provider widget calls
    formShieldSolved(token); the token goes to the challenge endpoint as the
    solution, and the endpoint replays the parked submission.
--}}
<script{!! $nonce ? ' nonce="'.e($nonce).'"' : '' !!}>
    window.formShieldSolved = function (token) {
        var form = document.querySelector('form[data-form-shield-provider]');

        if (!form || !token) {
            return;
        }

        form.elements.solution.value = token;
        form.submit();
    };
</script>

<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Http\RequestContext;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Value;

/**
 * The request's headers don't add up to the browser it claims to be:
 *
 *  - `no_fetch_metadata` / `no_client_hints`: a Chrome or Edge User-Agent
 *    (version 90 or later) on a form POST to a secure origin, without
 *    `Sec-Fetch-Site` and `Sec-Fetch-Mode`, or without `Sec-CH-UA`. Firefox,
 *    Safari and the iOS browsers (WebKit) don't send client hints and are
 *    never judged on them, nor are JSON and API clients.
 *  - `cross_site_origin`: an `Origin` that isn't the request's own scheme,
 *    host and port, nor one of `options.allowed_origins`. `Origin: null`
 *    counts as cross-site.
 *  - `no_accept_language`: no `Accept-Language` header.
 *
 * The evidence lists the checks that failed. A submission built without a
 * live request carries no headers and stays silent.
 */
final class HeaderMismatch implements Evaluates
{
    /** The first Chrome to send both Sec-Fetch-* (76) and Sec-CH-UA (89), with a margin. */
    private const MIN_CHROMIUM = 90;

    public function name(): string
    {
        return 'header_mismatch';
    }

    public function evaluate(Submission $submission, Policy $profile): ?Finding
    {
        $context = $submission->context();

        // A replayed challenge is rebuilt from the parked request, without its Sec-* headers.
        if ($context === null || $submission->challengeSolved()) {
            return null;
        }

        $failed = [];

        if ($context->form && $context->secure && $this->claimsChromium((string) $submission->userAgent())) {
            if ($context->header('sec-fetch-site') === null || $context->header('sec-fetch-mode') === null) {
                $failed[] = 'no_fetch_metadata';
            }

            if ($context->header('sec-ch-ua') === null) {
                $failed[] = 'no_client_hints';
            }
        }

        $origin = $context->header('origin');

        if ($origin !== null && ! $this->sameOrigin($origin, $context, $profile)) {
            $failed[] = 'cross_site_origin';
        }

        if ($context->header('accept-language') === null) {
            $failed[] = 'no_accept_language';
        }

        if ($failed === []) {
            return null;
        }

        return new Finding($this->name(), $profile->weight($this->name()), evidence: ['failed' => $failed]);
    }

    private function claimsChromium(string $userAgent): bool
    {
        return preg_match('#\bChrom(?:e|ium)/(\d+)#', $userAgent, $match) === 1
            && (int) $match[1] >= self::MIN_CHROMIUM;
    }

    private function sameOrigin(string $origin, RequestContext $context, Policy $profile): bool
    {
        $allowed = [$context->origin, ...Value::strings($profile->option($this->name(), 'allowed_origins'))];

        foreach ($allowed as $candidate) {
            if (strcasecmp(rtrim($candidate, '/'), $origin) === 0) {
                return true;
            }
        }

        return false;
    }
}

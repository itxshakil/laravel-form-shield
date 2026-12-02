<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Http\Request;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Enums\BuiltInSignal;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

final class HeaderMismatchTest extends TestCase
{
    private const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

    private const EDGE = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0';

    /** What Chrome sends with a same-origin form POST over HTTPS. */
    private const BROWSER_HEADERS = [
        'HTTP_ORIGIN' => 'https://shop.test',
        'HTTP_ACCEPT_LANGUAGE' => 'en-GB,en;q=0.9',
        'HTTP_SEC_FETCH_SITE' => 'same-origin',
        'HTTP_SEC_FETCH_MODE' => 'navigate',
        'HTTP_SEC_CH_UA' => '"Chromium";v="131", "Not_A Brand";v="24"',
    ];

    /**
     * @param  array<string, string>  $server
     * @param  list<string>  $without
     */
    private function formPost(string $userAgent = self::CHROME, array $server = [], array $without = [], string $url = 'https://shop.test/contact'): Request
    {
        $server = array_diff_key([...self::BROWSER_HEADERS, ...$server, 'HTTP_USER_AGENT' => $userAgent], array_flip($without));

        $request = Request::create($url, 'POST', $this->humanPayload(), server: $server);

        // Request::create() adds a default Accept-Language of its own.
        foreach ($without as $key) {
            $request->headers->remove(str_replace('_', '-', substr($key, 5)));
        }

        return $request;
    }

    private function finding(Verdict $verdict): ?Finding
    {
        foreach ($verdict->findings as $finding) {
            if ($finding->signal === 'header_mismatch') {
                return $finding;
            }
        }

        return null;
    }

    /** @return list<string>|null */
    private function failed(Request|Submission $request): ?array
    {
        $evidence = $this->finding(FormShield::inspect($request))?->evidence;

        if ($evidence === null) {
            return null;
        }

        /** @var list<string> */
        return $evidence['failed'];
    }

    #[Test]
    public function a_complete_chrome_form_post_does_not_fire(): void
    {
        self::assertNull($this->failed($this->formPost()));
        self::assertNull($this->failed($this->formPost(self::EDGE)));
    }

    #[Test]
    public function chrome_without_fetch_metadata_fires(): void
    {
        self::assertSame(['no_fetch_metadata'], $this->failed($this->formPost(without: ['HTTP_SEC_FETCH_SITE', 'HTTP_SEC_FETCH_MODE'])));
        self::assertSame(['no_fetch_metadata'], $this->failed($this->formPost(self::EDGE, without: ['HTTP_SEC_FETCH_MODE'])));
    }

    #[Test]
    public function chrome_without_client_hints_fires(): void
    {
        self::assertSame(['no_client_hints'], $this->failed($this->formPost(without: ['HTTP_SEC_CH_UA'])));
    }

    /** @return iterable<string, array{string}> */
    public static function privacyBrowsers(): iterable
    {
        yield 'Firefox' => ['Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0'];
        yield 'Safari' => ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15'];
        yield 'Chrome on iOS' => ['Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1'];
        yield 'Edge on iOS' => ['Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 EdgiOS/131.0.2903.68 Mobile/15E148 Safari/605.1.15'];
    }

    #[Test]
    #[DataProvider('privacyBrowsers')]
    public function privacy_browsers_without_client_hints_do_not_fire(string $userAgent): void
    {
        self::assertNull($this->failed($this->formPost($userAgent, without: ['HTTP_SEC_CH_UA', 'HTTP_SEC_FETCH_SITE', 'HTTP_SEC_FETCH_MODE'])));
    }

    #[Test]
    public function chrome_before_client_hints_is_not_judged_on_them(): void
    {
        $old = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.3945.130 Safari/537.36';

        self::assertNull($this->failed($this->formPost($old, without: ['HTTP_SEC_CH_UA', 'HTTP_SEC_FETCH_SITE', 'HTTP_SEC_FETCH_MODE'])));
    }

    #[Test]
    public function chrome_on_plain_http_is_not_judged_on_sec_headers(): void
    {
        // Chrome sends Sec-Fetch-* and client hints to secure origins only.
        $request = $this->formPost(server: ['HTTP_ORIGIN' => 'http://shop.test'], without: ['HTTP_SEC_CH_UA', 'HTTP_SEC_FETCH_SITE', 'HTTP_SEC_FETCH_MODE'], url: 'http://shop.test/contact');

        self::assertNull($this->failed($request));
    }

    #[Test]
    public function localhost_counts_as_a_secure_origin(): void
    {
        $request = $this->formPost(server: ['HTTP_ORIGIN' => 'http://localhost:8000'], without: ['HTTP_SEC_CH_UA'], url: 'http://localhost:8000/contact');

        self::assertSame(['no_client_hints'], $this->failed($request));
    }

    #[Test]
    public function json_and_api_clients_are_not_judged_on_sec_headers(): void
    {
        $api = Request::create('https://shop.test/contact', 'POST', server: [
            'HTTP_USER_AGENT' => 'okhttp/4.12.0',
            'HTTP_ACCEPT_LANGUAGE' => 'en',
            'CONTENT_TYPE' => 'application/json',
        ], content: (string) json_encode($this->humanPayload()));

        self::assertNull($this->failed($api));

        // A Chrome fetch() with a JSON body is not a form POST either.
        $fetch = Request::create('https://shop.test/contact', 'POST', server: [
            'HTTP_USER_AGENT' => self::CHROME,
            'HTTP_ACCEPT_LANGUAGE' => 'en',
            'CONTENT_TYPE' => 'application/json',
        ], content: (string) json_encode($this->humanPayload()));

        self::assertNull($this->failed($fetch));
    }

    #[Test]
    public function a_cross_site_origin_fires(): void
    {
        self::assertSame(['cross_site_origin'], $this->failed($this->formPost(server: ['HTTP_ORIGIN' => 'https://elsewhere.test'])));
        self::assertSame(['cross_site_origin'], $this->failed($this->formPost(server: ['HTTP_ORIGIN' => 'https://shop.test:8443'])));
        self::assertSame(['cross_site_origin'], $this->failed($this->formPost(server: ['HTTP_ORIGIN' => 'http://shop.test'])));
        self::assertSame(['cross_site_origin'], $this->failed($this->formPost(server: ['HTTP_ORIGIN' => 'null'])));
    }

    #[Test]
    public function a_missing_origin_is_not_cross_site(): void
    {
        self::assertNull($this->failed($this->formPost(without: ['HTTP_ORIGIN'])));
    }

    #[Test]
    public function the_same_origin_is_compared_without_case_or_default_port(): void
    {
        self::assertNull($this->failed($this->formPost(server: ['HTTP_ORIGIN' => 'HTTPS://Shop.Test'])));

        $request = $this->formPost(server: ['HTTP_ORIGIN' => 'https://shop.test:8443'], url: 'https://shop.test:8443/contact');

        self::assertNull($this->failed($request));
    }

    #[Test]
    public function an_allowed_origin_is_not_cross_site(): void
    {
        config()->set('form-shield.signals.header_mismatch.options.allowed_origins', ['https://embed.partner.test']);

        self::assertNull($this->failed($this->formPost(server: ['HTTP_ORIGIN' => 'https://embed.partner.test'])));
    }

    #[Test]
    public function a_missing_accept_language_fires(): void
    {
        self::assertSame(['no_accept_language'], $this->failed($this->formPost(without: ['HTTP_ACCEPT_LANGUAGE'])));
        self::assertSame(['no_accept_language'], $this->failed($this->formPost(server: ['HTTP_ACCEPT_LANGUAGE' => ' '])));
    }

    #[Test]
    public function the_evidence_lists_every_failed_check(): void
    {
        $request = $this->formPost(server: ['HTTP_ORIGIN' => 'null'], without: ['HTTP_SEC_FETCH_SITE', 'HTTP_SEC_CH_UA', 'HTTP_ACCEPT_LANGUAGE']);

        self::assertSame(['no_fetch_metadata', 'no_client_hints', 'cross_site_origin', 'no_accept_language'], $this->failed($request));
    }

    #[Test]
    public function it_ships_in_report_mode_with_weight_one(): void
    {
        $verdict = FormShield::inspect($this->formPost(server: ['HTTP_ORIGIN' => 'null'], without: ['HTTP_SEC_FETCH_SITE', 'HTTP_SEC_CH_UA', 'HTTP_ACCEPT_LANGUAGE']));
        $finding = $this->finding($verdict);

        self::assertSame(BuiltInSignal::HeaderMismatch->value, $finding?->signal);
        self::assertSame(1, $finding->weight);
        self::assertSame(Finding::REPORT, $finding->mode);
        self::assertSame(Action::Allow, $verdict->action);
        self::assertSame(0, $verdict->score);
    }

    #[Test]
    public function a_submission_without_request_headers_stays_silent(): void
    {
        // Built from an array (a re-score, a unit test): the headers are unknown, not missing.
        self::assertNull($this->failed(Submission::fromArray($this->humanPayload(), '198.51.100.9', self::CHROME)));
    }

    #[Test]
    public function the_headers_survive_the_middleware_copies_of_a_submission(): void
    {
        $submission = Submission::fromRequest($this->formPost(without: ['HTTP_ACCEPT_LANGUAGE']))->withAttemptCounted()->withPolicyResolved();

        self::assertSame(['no_accept_language'], $this->failed($submission));
    }
}

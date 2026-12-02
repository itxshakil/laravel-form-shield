<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Http\Request;
use Itxshakil\FormShield\Challenges\ParkedSubmission;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Http\RequestContext;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;

final class EdgeSignalsTest extends TestCase
{
    protected function tearDown(): void
    {
        Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);

        parent::tearDown();
    }

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('form-shield.edge.cloudflare', [
            'score_header' => 'X-Edge-Bot-Score',
            'verified_bot_header' => 'X-Edge-Verified-Bot',
            'verified_bot_category_header' => 'X-Edge-Bot-Category',
            'ja4_header' => 'X-Edge-Ja4',
        ]);
        config()->set('form-shield.edge.vercel', [
            'bot_header' => 'X-Edge-Botid',
            'verified_bot_name_header' => 'X-Edge-Botid-Name',
        ]);
    }

    /** @param  array<string, string>  $headers */
    private function inspect(array $headers, bool $trusted = true): Verdict
    {
        if ($trusted) {
            Request::setTrustedProxies(['10.0.0.1'], Request::HEADER_X_FORWARDED_FOR);
        }

        $server = ['REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5'];

        foreach ($headers as $name => $value) {
            $server['HTTP_'.strtoupper(str_replace('-', '_', $name))] = $value;
        }

        $request = Request::create('https://shop.test/contact', 'POST', $this->humanPayload(), server: $server);

        return FormShield::inspect(Submission::fromRequest($request));
    }

    private function finding(Verdict $verdict): ?Finding
    {
        foreach ($verdict->findings as $finding) {
            if ($finding->signal === 'edge_bot_score') {
                return $finding;
            }
        }

        return null;
    }

    #[Test]
    public function untrusted_proxies_are_ignored(): void
    {
        $verdict = $this->inspect(['X-Edge-Bot-Score' => '2', 'X-Edge-Verified-Bot' => 'true', 'X-Edge-Botid' => 'bot'], trusted: false);

        self::assertNull($this->finding($verdict));
        self::assertSame('human', (string) $verdict->actor);
    }

    #[Test]
    public function a_low_cloudflare_score_fires(): void
    {
        $verdict = $this->inspect(['X-Edge-Bot-Score' => '12', 'X-Edge-Ja4' => 't13d1516h2_8daaf6152771_b186095e22b6']);
        $finding = $this->finding($verdict);

        self::assertNotNull($finding);
        self::assertSame(2, $finding->weight);
        self::assertSame('report', $finding->mode);
        self::assertSame('10-19', $finding->evidence['cloudflare_score_bucket']);
        self::assertSame(16, strlen((string) $finding->evidence['ja4']));
        self::assertStringNotContainsString('t13d', (string) json_encode($finding->evidence));

        self::assertNull($this->finding($this->inspect(['X-Edge-Bot-Score' => '30'])));
        self::assertNull($this->finding($this->inspect(['X-Edge-Bot-Score' => '85'])));
        self::assertNull($this->finding($this->inspect(['X-Edge-Bot-Score' => 'abc'])));
        self::assertNull($this->finding($this->inspect(['X-Edge-Ja4' => 't13d1516h2'])));
    }

    #[Test]
    public function a_verified_bot_becomes_an_agent(): void
    {
        $verdict = $this->inspect(['X-Edge-Verified-Bot' => 'true', 'X-Edge-Bot-Category' => 'AI Crawler!', 'X-Edge-Bot-Score' => '1']);

        self::assertSame('agent:cloudflare-verified:ai-crawler', (string) $verdict->actor);
        self::assertNull($this->finding($verdict));

        $long = $this->inspect(['X-Edge-Verified-Bot' => '1', 'X-Edge-Bot-Category' => str_repeat('a', 80)]);
        self::assertSame('agent:cloudflare-verified:'.str_repeat('a', 40), (string) $long->actor);
    }

    #[Test]
    public function vercel_bot_verdict_fires(): void
    {
        self::assertSame('bot', $this->finding($this->inspect(['X-Edge-Botid' => 'bot']))?->evidence['vercel']);
        self::assertNull($this->finding($this->inspect(['X-Edge-Botid' => 'human'])));

        $verified = $this->inspect(['X-Edge-Botid' => 'verified-bot', 'X-Edge-Botid-Name' => 'chatgpt-operator']);

        self::assertNull($this->finding($verified));
        self::assertSame('agent:vercel-verified:chatgpt-operator', (string) $verified->actor);
    }

    #[Test]
    public function headers_are_off_by_default(): void
    {
        config()->set('form-shield.edge', [
            'cloudflare' => ['score_header' => null, 'verified_bot_header' => null, 'verified_bot_category_header' => null, 'ja4_header' => null],
            'vercel' => ['bot_header' => null, 'verified_bot_name_header' => null],
        ]);

        $verdict = $this->inspect(['X-Edge-Bot-Score' => '2', 'X-Edge-Verified-Bot' => 'true', 'X-Edge-Botid' => 'bot']);

        self::assertNull($this->finding($verdict));
        self::assertSame('human', (string) $verdict->actor);
    }

    #[Test]
    public function edge_headers_survive_a_challenge_replay(): void
    {
        Request::setTrustedProxies(['10.0.0.1'], Request::HEADER_X_FORWARDED_FOR);

        $server = ['REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5', 'HTTP_X_EDGE_BOT_SCORE' => '7', 'HTTP_X_EDGE_BOTID' => 'bot'];
        $live = Request::create('https://shop.test/challenge/solve', 'POST', server: $server);

        $parked = ParkedSubmission::find(ParkedSubmission::park(Request::create('/contact', 'POST', ['name' => 'Jason']), 'default'));
        self::assertNotNull($parked);

        $replay = $parked->toRequest($live);

        self::assertTrue($replay->isFromTrustedProxy());
        self::assertSame('7', $replay->headers->get('X-Edge-Bot-Score'));
        self::assertSame('bot', RequestContext::fromRequest($replay)->header('x-edge-botid'));

        $spoofed = Request::create('https://shop.test/challenge/solve', 'POST', server: ['REMOTE_ADDR' => '198.51.100.9', 'HTTP_X_EDGE_BOT_SCORE' => '7']);
        self::assertNull($parked->toRequest($spoofed)->headers->get('X-Edge-Bot-Score'));
    }
}

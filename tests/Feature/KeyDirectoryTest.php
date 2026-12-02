<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Bus;
use Itxshakil\FormShield\Agents\KeyDirectory;
use Itxshakil\FormShield\Agents\LimitedSink;
use Itxshakil\FormShield\Agents\SignatureVerifier;
use Itxshakil\FormShield\Agents\VerifiedAgent;
use Itxshakil\FormShield\Jobs\WarmKeyDirectory;
use Itxshakil\FormShield\Tests\Concerns\FakesAgentDirectory;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use ReflectionProperty;

final class KeyDirectoryTest extends TestCase
{
    use FakesAgentDirectory;

    private const string ORIGIN = 'https://signature-agent.test';

    private const string DIRECTORY = 'https://signature-agent.test/.well-known/http-message-signatures-directory';

    protected function setUp(): void
    {
        parent::setUp();

        $this->fakeAgentDirectory();
    }

    private function directory(): KeyDirectory
    {
        return $this->app->make(KeyDirectory::class);
    }

    /** A draft E.2.2-shaped request, signed now with the RFC test key. */
    private function signedRequest(string $agent = self::ORIGIN): Request
    {
        $created = Carbon::now()->getTimestamp();
        $inner = sprintf('("@authority" "signature-agent";key="sig1");created=%d;expires=%d;keyid="%s";tag="web-bot-auth"', $created, $created + 300, self::TEST_KEY_ID);
        $base = implode("\n", ['"@authority": example.com', '"signature-agent";key="sig1": "'.$agent.'"', '"@signature-params": '.$inner]);
        $seed = (string) base64_decode(strtr(self::TEST_KEY_D, '-_', '+/'), true);
        $signature = sodium_crypto_sign_detached($base, sodium_crypto_sign_secretkey(sodium_crypto_sign_seed_keypair($seed)));

        $request = Request::create('https://example.com/contact', 'POST');
        $request->headers->set('Signature-Agent', 'sig1="'.$agent.'"');
        $request->headers->set('Signature-Input', 'sig1='.$inner);
        $request->headers->set('Signature', 'sig1=:'.base64_encode($signature).':');

        return $request;
    }

    #[Test]
    public function a_cold_directory_never_blocks(): void
    {
        Bus::fake();

        self::assertNull($this->app->make(SignatureVerifier::class)->verify($this->signedRequest()));

        // Nothing was resolved or fetched in the request: a job does it later.
        self::assertSame([], $this->dns->lookups);
        self::assertSame([], $this->sent);
        Bus::assertDispatched(WarmKeyDirectory::class, static fn (WarmKeyDirectory $job): bool => $job->agent === self::DIRECTORY);
    }

    #[Test]
    public function a_warmed_directory_verifies(): void
    {
        Bus::fake();
        $this->app->make(SignatureVerifier::class)->verify($this->signedRequest());

        $this->transport->append($this->directoryResponse([$this->testKeyJwk()]));
        // Testbench runs the sync queue, so the job waits for the response.
        $job = Bus::dispatchedAfterResponse(WarmKeyDirectory::class)->first();
        self::assertInstanceOf(WarmKeyDirectory::class, $job);
        $job->handle($this->directory());

        self::assertNotNull($this->app->make(SignatureVerifier::class)->verify($this->signedRequest()));
        self::assertSame(self::ORIGIN.'/.well-known/http-message-signatures-directory', (string) $this->sent[0]['request']->getUri());
        self::assertSame('application/http-message-signatures-directory+json', $this->sent[0]['request']->getHeaderLine('Accept'));
    }

    #[Test]
    public function a_real_queue_gets_the_warm_up_job(): void
    {
        Bus::fake();
        config()->set('queue.default', 'redis');

        $this->directory()->keys(self::ORIGIN);

        self::assertCount(1, Bus::dispatched(WarmKeyDirectory::class));
        self::assertCount(0, Bus::dispatchedAfterResponse(WarmKeyDirectory::class));
    }

    #[Test]
    public function the_warm_up_is_deduplicated(): void
    {
        Bus::fake();

        self::assertSame([], $this->directory()->keys(self::ORIGIN));
        self::assertSame([], $this->directory()->keys(self::ORIGIN));
        self::assertSame([], $this->directory()->keys('https://SIGNATURE-agent.test/?x=1#y'));
        self::assertSame([], $this->directory()->keys(self::DIRECTORY));

        Bus::assertDispatchedTimes(WarmKeyDirectory::class, 1);

        $this->directory()->keys('https://other-agent.test');
        Bus::assertDispatchedTimes(WarmKeyDirectory::class, 2);

        // The lock lasts as long as a failure is cached: five minutes.
        $this->travel(301)->seconds();
        $this->directory()->keys(self::ORIGIN);
        Bus::assertDispatchedTimes(WarmKeyDirectory::class, 3);
    }

    #[Test]
    public function a_bare_origin_uses_the_well_known_path(): void
    {
        $this->publishTestKey('https://signature-agent.test/');

        self::assertSame(self::DIRECTORY, (string) $this->sent[0]['request']->getUri());
        self::assertArrayHasKey(self::TEST_KEY_ID, $this->directory()->keys(self::ORIGIN));
        self::assertArrayHasKey(self::TEST_KEY_ID, $this->directory()->keys(self::DIRECTORY));
    }

    #[Test]
    public function a_path_signature_agent_fetches_that_url(): void
    {
        $agent = 'https://signature-agent.test/keys/jwks.json';
        Bus::fake();

        self::assertNull($this->app->make(SignatureVerifier::class)->verify($this->signedRequest($agent.'?v=2#k')));
        Bus::assertDispatched(WarmKeyDirectory::class, static fn (WarmKeyDirectory $job): bool => $job->agent === $agent);

        $this->transport->append($this->directoryResponse([$this->testKeyJwk()]));
        $this->directory()->refresh($agent.'?v=2#k');

        // The query and fragment are dropped; the path is fetched as sent.
        self::assertSame($agent, (string) $this->sent[0]['request']->getUri());
        // A directory off the well-known path names its own identity: host and path.
        self::assertEquals(new VerifiedAgent('signature-agent.test/keys/jwks.json', self::TEST_KEY_ID), $this->app->make(SignatureVerifier::class)->verify($this->signedRequest($agent)));

        // Keys published at one path do not vouch for another on the same host.
        self::assertSame([], $this->directory()->keys(self::ORIGIN));
        self::assertNull($this->app->make(SignatureVerifier::class)->verify($this->signedRequest()));
    }

    #[Test]
    public function the_same_guards_apply_to_a_path(): void
    {
        $this->dns->records['signature-agent.test'] = ['10.0.0.1'];
        $this->transport->append($this->directoryResponse([$this->testKeyJwk()]));

        $this->directory()->refresh('https://signature-agent.test/keys/jwks.json');

        self::assertSame([], $this->sent);
        self::assertNull(KeyDirectory::url('http://signature-agent.test/keys/jwks.json'));
        self::assertNull(KeyDirectory::url('https://signature-agent.test:8443/keys/jwks.json'));
        self::assertNull(KeyDirectory::url('https://signature-agent.test/keys/a b.json'));
    }

    #[Test]
    public function keys_are_fresh_for_an_hour(): void
    {
        $this->publishTestKey();
        Bus::fake();

        $this->travel(3599)->seconds();
        self::assertArrayHasKey(self::TEST_KEY_ID, $this->directory()->keys(self::ORIGIN));
        Bus::assertNotDispatched(WarmKeyDirectory::class);
    }

    #[Test]
    public function stale_keys_verify_while_refreshing(): void
    {
        $this->publishTestKey();
        Bus::fake();

        // Two hours on, the keys are stale: still served, and one refresh is queued.
        $this->travel(7200)->seconds();
        self::assertNotNull($this->app->make(SignatureVerifier::class)->verify($this->signedRequest()));
        self::assertNotNull($this->app->make(SignatureVerifier::class)->verify($this->signedRequest()));
        Bus::assertDispatchedTimes(WarmKeyDirectory::class, 1);

        // A failed refresh keeps serving the stale keys.
        $this->transport->append(new Response(503));
        $this->directory()->refresh(self::ORIGIN);
        self::assertNotNull($this->app->make(SignatureVerifier::class)->verify($this->signedRequest()));

        // A successful one makes them fresh again.
        $this->transport->append($this->directoryResponse([$this->testKeyJwk()]));
        $this->directory()->refresh(self::ORIGIN);
        $this->travel(3599)->seconds();
        $this->directory()->keys(self::ORIGIN);
        Bus::assertDispatchedTimes(WarmKeyDirectory::class, 1);
    }

    #[Test]
    public function keys_stale_for_more_than_a_day_are_unsigned(): void
    {
        $this->publishTestKey();
        Bus::fake();

        $this->travel(3600 + 86400 - 1)->seconds();
        self::assertNotNull($this->app->make(SignatureVerifier::class)->verify($this->signedRequest()));

        // The refresh failed past that point: nothing is left to verify with.
        $this->transport->append(new Response(503));
        $this->travel(2)->seconds();
        $this->directory()->refresh(self::ORIGIN);
        self::assertNull($this->app->make(SignatureVerifier::class)->verify($this->signedRequest()));
    }

    #[Test]
    public function warmups_are_capped_globally(): void
    {
        Bus::fake();
        config()->set('form-shield.agents.max_warmups_per_hour', 2);

        $this->directory()->keys('https://agent-1.test');
        $this->directory()->keys('https://agent-2.test');
        $this->directory()->keys('https://agent-3.test');
        Bus::assertDispatchedTimes(WarmKeyDirectory::class, 2);
        Bus::assertNotDispatched(WarmKeyDirectory::class, static fn (WarmKeyDirectory $job): bool => $job->agent === 'https://agent-3.test'.KeyDirectory::PATH);

        // Past the cap the request is unsigned, and its origin is not locked out.
        self::assertNull($this->app->make(SignatureVerifier::class)->verify($this->signedRequest()));
        Bus::assertDispatchedTimes(WarmKeyDirectory::class, 2);

        $this->travel(3601)->seconds();
        $this->directory()->keys('https://agent-3.test');
        Bus::assertDispatchedTimes(WarmKeyDirectory::class, 3);
    }

    #[Test]
    public function one_request_consults_at_most_one_directory(): void
    {
        Bus::fake();
        $created = Carbon::now()->getTimestamp();
        $inputs = [];
        $signatures = [];
        $agents = [];

        // Sixteen labels, each naming its own directory: one request must not use up the warm-up cap.
        foreach (range(1, 16) as $i) {
            $inputs[] = sprintf('sig%d=("@authority" "signature-agent";key="sig%d");created=%d;expires=%d;keyid="%s";tag="web-bot-auth"', $i, $i, $created, $created + 300, self::TEST_KEY_ID);
            $signatures[] = sprintf('sig%d=:%s:', $i, base64_encode(str_repeat("\0", 64)));
            $agents[] = sprintf('sig%d="https://agent-%d.test"', $i, $i);
        }

        $request = Request::create('https://example.com/contact', 'POST');
        $request->headers->set('Signature-Input', implode(', ', $inputs));
        $request->headers->set('Signature', implode(', ', $signatures));
        $request->headers->set('Signature-Agent', implode(', ', $agents));

        self::assertNull($this->app->make(SignatureVerifier::class)->verify($request));
        Bus::assertDispatchedTimes(WarmKeyDirectory::class, 1);
        Bus::assertDispatched(WarmKeyDirectory::class, static fn (WarmKeyDirectory $job): bool => $job->agent === 'https://agent-1.test'.KeyDirectory::PATH);
    }

    #[Test]
    public function the_client_uses_the_curl_handler_so_the_pin_holds(): void
    {
        // Guzzle's stream handler ignores the cURL options, DNS pin included.
        $stack = KeyDirectory::client()->getConfig('handler');
        self::assertInstanceOf(HandlerStack::class, $stack);

        $handler = (new ReflectionProperty(HandlerStack::class, 'handler'))->getValue($stack);
        self::assertInstanceOf(CurlHandler::class, $handler);
    }

    #[Test]
    public function without_ext_curl_nothing_is_fetched(): void
    {
        $this->app->when(KeyDirectory::class)->needs('$curl')->give(false);
        $this->transport->append($this->directoryResponse([$this->testKeyJwk()]));

        $this->directory()->refresh(self::ORIGIN);

        self::assertSame([], $this->sent);
        self::assertSame([], $this->directory()->keys(self::ORIGIN));
    }

    #[Test]
    public function a_failure_is_cached_for_five_minutes(): void
    {
        $this->transport->append(new Response(500));
        $this->directory()->refresh(self::ORIGIN);

        Bus::fake();
        self::assertSame([], $this->directory()->keys(self::ORIGIN));
        Bus::assertNotDispatched(WarmKeyDirectory::class);

        $this->travel(301)->seconds();
        $this->directory()->keys(self::ORIGIN);
        Bus::assertDispatchedTimes(WarmKeyDirectory::class, 1);
    }

    #[Test]
    public function a_failed_refresh_keeps_the_cached_keys(): void
    {
        $this->publishTestKey();

        $this->transport->append(new Response(503));
        $this->directory()->refresh(self::ORIGIN);

        self::assertArrayHasKey(self::TEST_KEY_ID, $this->directory()->keys(self::ORIGIN));
    }

    /** @return array<string, array{list<string>}> */
    public static function privateAddresses(): array
    {
        return [
            'loopback' => [['127.0.0.1']],
            'this network' => [['0.0.0.0']],
            'rfc1918 10' => [['10.1.2.3']],
            'rfc1918 172' => [['172.16.0.1']],
            'rfc1918 192' => [['192.168.1.1']],
            'link-local metadata' => [['169.254.169.254']],
            'cgnat' => [['100.64.0.1']],
            'benchmarking' => [['198.18.0.1']],
            'multicast' => [['224.0.0.1']],
            'reserved' => [['240.0.0.1']],
            'broadcast' => [['255.255.255.255']],
            'v6 loopback' => [['::1']],
            'v6 unspecified' => [['::']],
            'v6 link-local' => [['fe80::1']],
            'v6 unique local' => [['fd00::1']],
            'v6 multicast' => [['ff02::1']],
            'v6 documentation' => [['2001:db8::1']],
            'v4-mapped loopback' => [['::ffff:127.0.0.1']],
            'v4-mapped private' => [['::ffff:10.0.0.1']],
            'nat64 loopback' => [['64:ff9b::7f00:1']],
            'one bad of two' => [['93.184.215.14', '10.0.0.1']],
            'nothing resolved' => [[]],
        ];
    }

    /** @param list<string> $addresses */
    #[Test]
    #[DataProvider('privateAddresses')]
    public function private_addresses_are_refused(array $addresses): void
    {
        $this->dns->records['signature-agent.test'] = $addresses;
        $this->transport->append($this->directoryResponse([$this->testKeyJwk()]));

        $this->directory()->refresh(self::ORIGIN);

        self::assertSame([], $this->sent);
        self::assertSame([], $this->directory()->keys(self::ORIGIN));
    }

    #[Test]
    public function an_ip_literal_origin_is_checked_without_dns(): void
    {
        $this->transport->append($this->directoryResponse([$this->testKeyJwk()]));

        $this->directory()->refresh('https://127.0.0.1');
        $this->directory()->refresh('https://[::1]');

        self::assertSame([], $this->dns->lookups);
        self::assertSame([], $this->sent);
    }

    #[Test]
    public function the_resolved_address_is_pinned(): void
    {
        $this->publishTestKey();

        $options = $this->sent[0]['options'];
        self::assertSame(['signature-agent.test:443:93.184.215.14'], $options['curl'][CURLOPT_RESOLVE] ?? null);
        self::assertFalse($options['allow_redirects']);
        self::assertSame(3, $options['timeout']);
        self::assertSame(3, $options['connect_timeout']);
        self::assertSame(['no' => ['*']], $options['proxy']);

        $this->dns->records['v6-agent.test'] = ['2606:4700::1'];
        $this->transport->append($this->directoryResponse([$this->testKeyJwk()]));
        $this->directory()->refresh('https://v6-agent.test');

        self::assertSame(['v6-agent.test:443:[2606:4700::1]'], $this->sent[1]['options']['curl'][CURLOPT_RESOLVE] ?? null);
    }

    #[Test]
    public function redirects_are_not_followed(): void
    {
        $this->transport->append(
            new Response(302, ['Location' => 'https://signature-agent.test/keys.json']),
            $this->directoryResponse([$this->testKeyJwk()]),
        );

        $this->directory()->refresh(self::ORIGIN);

        self::assertCount(1, $this->sent);
        self::assertSame([], $this->directory()->keys(self::ORIGIN));
    }

    #[Test]
    public function oversized_directories_are_refused(): void
    {
        // A body past the 64 KB cap, with no declared length.
        $padding = str_repeat('a', 64 * 1024);
        $this->transport->append(new Response(200, ['Content-Type' => 'application/json'], (string) json_encode(['keys' => [$this->testKeyJwk()], 'pad' => $padding])));
        $this->directory()->refresh(self::ORIGIN);

        self::assertSame([], $this->directory()->keys(self::ORIGIN));

        // A declared length past the cap is refused at the headers.
        $this->transport->append($this->directoryResponse([$this->testKeyJwk()], headers: ['Content-Length' => (string) (64 * 1024 + 1)]));
        $this->travel(301)->seconds();
        $this->directory()->refresh(self::ORIGIN);

        self::assertSame([], $this->directory()->keys(self::ORIGIN));
    }

    #[Test]
    public function the_sink_stops_writing_at_the_cap(): void
    {
        $sink = new LimitedSink(10);

        self::assertSame(6, $sink->write('abcdef'));
        self::assertSame(0, $sink->write('ghijk'));
        self::assertTrue($sink->exceeded());
        self::assertSame('abcdef', (string) $sink);
        self::assertSame(0, $sink->write('g'));
    }

    #[Test]
    public function only_the_directory_media_types_are_accepted(): void
    {
        $this->transport->append($this->directoryResponse([$this->testKeyJwk()], headers: ['Content-Type' => 'text/html']));
        $this->directory()->refresh(self::ORIGIN);
        self::assertSame([], $this->directory()->keys(self::ORIGIN));

        $this->transport->append($this->directoryResponse([$this->testKeyJwk()], headers: ['Content-Type' => 'application/json; charset=utf-8']));
        $this->directory()->refresh(self::ORIGIN);
        self::assertArrayHasKey(self::TEST_KEY_ID, $this->directory()->keys(self::ORIGIN));
    }

    #[Test]
    public function a_path_directory_needs_the_directory_media_type(): void
    {
        $agent = 'https://signature-agent.test/uploads/keys.json';

        // Any file host serves application/json: off the well-known path it is not enough.
        $this->transport->append($this->directoryResponse([$this->testKeyJwk()], headers: ['Content-Type' => 'application/json']));
        $this->directory()->refresh($agent);
        self::assertSame([], $this->directory()->keys($agent));

        $this->transport->append($this->directoryResponse([$this->testKeyJwk()]));
        $this->directory()->refresh($agent);
        self::assertArrayHasKey(self::TEST_KEY_ID, $this->directory()->keys($agent));
    }

    #[Test]
    public function the_identity_is_the_host_for_the_well_known_path_and_host_and_path_otherwise(): void
    {
        self::assertSame('signature-agent.test', KeyDirectory::identity(self::DIRECTORY));
        self::assertSame('signature-agent.test/Keys/jwks.json', KeyDirectory::identity('https://Signature-Agent.test/Keys/jwks.json'));
        self::assertNull(KeyDirectory::identity('http://signature-agent.test/keys.json'));
    }

    #[Test]
    public function only_ed25519_keys_are_kept(): void
    {
        $this->transport->append($this->directoryResponse([
            ['kty' => 'RSA', 'n' => 'AQAB', 'e' => 'AQAB'],
            ['kty' => 'EC', 'crv' => 'P-256', 'x' => self::TEST_KEY_X, 'y' => self::TEST_KEY_X],
            ['kty' => 'OKP', 'crv' => 'X25519', 'x' => self::TEST_KEY_X],
            ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => 'too-short'],
            ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => self::TEST_KEY_X, 'kid' => 'not-the-thumbprint'],
            ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => self::TEST_KEY_X, 'use' => 'enc'],
            'not a key',
            $this->testKeyJwk(),
        ]));

        $this->directory()->refresh(self::ORIGIN);

        self::assertSame([self::TEST_KEY_ID], array_keys($this->directory()->keys(self::ORIGIN)));
    }

    #[Test]
    public function the_origin_is_https_only_and_drops_the_rest(): void
    {
        self::assertSame(self::ORIGIN, KeyDirectory::origin('https://Signature-Agent.test/jwks.json?x=1#y'));
        self::assertSame(self::ORIGIN.'/jwks.json', KeyDirectory::url('https://Signature-Agent.test/jwks.json?x=1#y'));
        self::assertSame(self::DIRECTORY, KeyDirectory::url('https://signature-agent.test'));
        self::assertSame(self::DIRECTORY, KeyDirectory::url('https://signature-agent.test/?x=1'));
        self::assertSame(self::DIRECTORY, KeyDirectory::url(self::DIRECTORY));
        self::assertNull(KeyDirectory::url('https://user@signature-agent.test/jwks.json'));
        self::assertSame(self::ORIGIN, KeyDirectory::origin('https://signature-agent.test:443'));
        self::assertSame('https://[2606:4700::1]', KeyDirectory::origin('https://[2606:4700::1]/'));
        self::assertNull(KeyDirectory::origin('http://signature-agent.test'));
        self::assertNull(KeyDirectory::origin('https://user:pass@signature-agent.test'));
        self::assertNull(KeyDirectory::origin('https://signature-agent.test:8443'));
        self::assertNull(KeyDirectory::origin('https://'));
        self::assertNull(KeyDirectory::origin('https://bad_host!.test'));
        self::assertNull(KeyDirectory::origin('signature-agent.test'));
        self::assertNull(KeyDirectory::origin('https://127.1'));
        self::assertNull(KeyDirectory::origin('https://0x7f.1'));
        self::assertNull(KeyDirectory::origin('https://2130706433'));
        self::assertSame('https://127.0.0.1', KeyDirectory::origin('https://127.0.0.1'));
    }

    #[Test]
    public function the_allowlist_limits_the_origins(): void
    {
        Bus::fake();
        config()->set('form-shield.agents.origins', ['https://trusted-agent.test']);

        self::assertSame([], $this->directory()->keys(self::ORIGIN));
        Bus::assertNotDispatched(WarmKeyDirectory::class);

        $this->directory()->refresh(self::ORIGIN);
        self::assertSame([], $this->sent);

        $this->directory()->keys('https://trusted-agent.test/');
        Bus::assertDispatchedTimes(WarmKeyDirectory::class, 1);
    }

    #[Test]
    public function it_is_off_by_default(): void
    {
        Bus::fake();
        config()->set('form-shield.agents.enabled', false);

        self::assertSame([], $this->directory()->keys(self::ORIGIN));
        $this->directory()->refresh(self::ORIGIN);

        Bus::assertNothingDispatched();
        self::assertSame([], $this->sent);
    }

    #[Test]
    public function the_doctor_warns_when_any_agent_origin_is_fetched(): void
    {
        Artisan::call('form-shield:doctor');
        $output = Artisan::output();
        self::assertMatchesRegularExpression('/Agent origins \.+ WARN/', $output);
        self::assertStringContainsString('agents.origins is empty', $output);

        config()->set('form-shield.agents.origins', ['https://signature-agent.test']);
        Artisan::call('form-shield:doctor');
        self::assertMatchesRegularExpression('/Agent origins \.+ OK/', Artisan::output());

        config()->set('form-shield.agents.enabled', false);
        Artisan::call('form-shield:doctor');
        self::assertStringNotContainsString('Agent origins', Artisan::output());
    }

    #[Test]
    public function the_doctor_lists_the_key_directory_as_outbound(): void
    {
        Artisan::call('form-shield:doctor');
        self::assertMatchesRegularExpression('/Outbound \[agent key directory\] \.+ WARN/', Artisan::output());

        config()->set('form-shield.agents.reason', 'Recognise signed agents on the contact form.');
        Artisan::call('form-shield:doctor');
        self::assertMatchesRegularExpression('/Outbound \[agent key directory\] \.+ OK/', Artisan::output());

        config()->set('form-shield.agents.enabled', false);
        Artisan::call('form-shield:doctor');
        self::assertStringNotContainsString('agent key directory', Artisan::output());
    }
}

<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Agents\KeyDirectory;
use Itxshakil\FormShield\Agents\SignatureBase;
use Itxshakil\FormShield\Agents\SignatureVerifier;
use Itxshakil\FormShield\Agents\StructuredFields\InnerList;
use Itxshakil\FormShield\Agents\StructuredFields\Parser;
use Itxshakil\FormShield\Agents\VerifiedAgent;
use Itxshakil\FormShield\Tests\Concerns\FakesAgentDirectory;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Vectors:
 *
 *   - RFC 9421 Appendix B.1.4 (test-key-ed25519) and B.2.6 (signing a
 *     request using ed25519), https://www.rfc-editor.org/rfc/rfc9421.
 *   - draft-ietf-webbotauth-httpsig-protocol-01 (2026-10-29), Appendix
 *     E.2.1 (dictionary Signature-Agent) and E.2.2 (legacy sf-string).
 *   - cloudflare/web-bot-auth at 315a36d, file
 *     packages/web-bot-auth/test/test_data/web_bot_auth_architecture_v2.json,
 *     the fourth (Ed25519, relabelled agent member) case.
 *
 * Every vector is transcribed exactly; RFC 8792 line wrapping is undone.
 * Self-signed requests use the same RFC test key, in addition.
 */
final class SignatureVerifierTest extends TestCase
{
    use FakesAgentDirectory;

    protected function setUp(): void
    {
        parent::setUp();

        $this->fakeAgentDirectory();
        $this->publishTestKey();
    }

    private function verifier(): SignatureVerifier
    {
        return $this->app->make(SignatureVerifier::class);
    }

    private function params(?int $created = null, ?int $expires = null, string $tag = 'web-bot-auth', string $extra = ''): string
    {
        $created ??= Carbon::now()->getTimestamp();

        return sprintf(';created=%d;expires=%d;keyid="%s";tag="%s"%s', $created, $expires ?? $created + 300, self::TEST_KEY_ID, $tag, $extra);
    }

    /** A request signed the way an agent following the draft signs it. */
    private function agentRequest(string $params): Request
    {
        return $this->sign(
            Request::create('https://example.com/contact', 'POST'),
            'sig1',
            '"@authority" "signature-agent";key="sig1"',
            $params,
            ['"@authority": example.com', '"signature-agent";key="sig1": "https://signature-agent.test"'],
        );
    }

    /** The draft's E.2.2 request: the legacy sf-string Signature-Agent. */
    private function draftLegacyRequest(): Request
    {
        $request = Request::create('https://example.com/');
        $request->headers->set('Signature-Agent', '"https://signature-agent.test"');
        $request->headers->set('Signature-Input', 'sig2=("@authority" "signature-agent");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==";tag="web-bot-auth"');
        $request->headers->set('Signature', 'sig2=:jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA==:');

        return $request;
    }

    private function publicKey(): string
    {
        return (string) base64_decode(strtr(self::TEST_KEY_X, '-_', '+/'), true);
    }

    /** The covered components of a Signature-Input field's only member. */
    private function covered(string $signatureInput): InnerList
    {
        $members = Parser::dictionary($signatureInput) ?? [];
        $inner = reset($members);
        self::assertInstanceOf(InnerList::class, $inner);

        return $inner;
    }

    #[Test]
    public function a_valid_signature_verifies(): void
    {
        // Inside the vector's one-hour window.
        Carbon::setTestNow(Carbon::createFromTimestamp(1735689600 + 60));

        $agent = $this->verifier()->verify($this->draftLegacyRequest());

        self::assertEquals(new VerifiedAgent('signature-agent.test', self::TEST_KEY_ID), $agent);
    }

    #[Test]
    public function a_dictionary_signature_verifies(): void
    {
        $agent = $this->verifier()->verify($this->agentRequest($this->params()));

        self::assertEquals(new VerifiedAgent('signature-agent.test', self::TEST_KEY_ID), $agent);
    }

    #[Test]
    public function the_rfc_9421_ed25519_example_rebuilds_its_signature_base(): void
    {
        $request = Request::create('https://example.com/foo?param=Value&Pet=dog', 'POST', server: [
            'HTTP_DATE' => 'Tue, 20 Apr 2021 02:07:55 GMT',
            'CONTENT_TYPE' => 'application/json',
            'CONTENT_LENGTH' => '18',
        ], content: '{"hello": "world"}');
        $input = 'sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"';
        $signature = 'wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==';

        $base = SignatureBase::build($request, $this->covered($input));

        self::assertSame(implode("\n", [
            '"date": Tue, 20 Apr 2021 02:07:55 GMT',
            '"@method": POST',
            '"@path": /foo',
            '"@authority": example.com',
            '"content-type": application/json',
            '"content-length": 18',
            '"@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"',
        ]), $base);
        self::assertTrue(sodium_crypto_sign_verify_detached((string) base64_decode($signature, true), (string) $base, $this->publicKey()));

        // A plain RFC 9421 signature is not a Web Bot Auth one: no tag, no agent.
        $request->headers->set('Signature-Input', $input);
        $request->headers->set('Signature', 'sig-b26=:'.$signature.':');
        Carbon::setTestNow(Carbon::createFromTimestamp(1618884473));
        self::assertNull($this->verifier()->verify($request));
    }

    #[Test]
    public function the_draft_dictionary_vector_rebuilds_but_lives_too_long(): void
    {
        $request = Request::create('https://example.com/');
        $request->headers->set('Signature-Agent', 'sig2="https://signature-agent.test"');
        $input = 'sig2=("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"';
        $signature = 'CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==';

        $base = SignatureBase::build($request, $this->covered($input));

        self::assertSame(implode("\n", [
            '"@authority": example.com',
            '"signature-agent";key="sig2": "https://signature-agent.test"',
            '"@signature-params": ("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"',
        ]), $base);
        self::assertTrue(sodium_crypto_sign_verify_detached((string) base64_decode($signature, true), (string) $base, $this->publicKey()));

        // Its expires is a century out: more than a day after created.
        $request->headers->set('Signature-Input', $input);
        $request->headers->set('Signature', 'sig2=:'.$signature.':');
        Carbon::setTestNow(Carbon::createFromTimestamp(1735689600 + 60));
        self::assertNull($this->verifier()->verify($request));
    }

    #[Test]
    public function a_relabelled_signature_still_links_its_agent_member(): void
    {
        // cloudflare/web-bot-auth: the label is sig2, the covered member is agent2.
        $request = Request::create('https://example.com/path/to/resource');
        $request->headers->set('Signature-Agent', 'agent2="https://signature-agent.test"');
        $input = 'sig2=("@authority" "signature-agent";key="agent2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"';
        $signature = 'RdNFx5Bj6au3YgAMQL/RzmUlZE8QZLIaXGRpw985hWnwPfMxT228NMk6ehRS1PSl4e8PhbNZACSanGdhEwYCCg==';

        $base = SignatureBase::build($request, $this->covered($input));

        self::assertTrue(sodium_crypto_sign_verify_detached((string) base64_decode($signature, true), (string) $base, $this->publicKey()));
    }

    #[Test]
    public function a_relabelled_request_verifies(): void
    {
        // An intermediary renamed the signature sig1 to sig2; the covered member keeps its key.
        $relabelled = $this->sign(
            Request::create('https://example.com/contact', 'POST'),
            'sig2',
            '"@authority" "signature-agent";key="agent2"',
            $this->params(),
            ['"@authority": example.com', '"signature-agent";key="agent2": "https://signature-agent.test"'],
            'agent2="https://signature-agent.test"',
        );

        self::assertEquals(new VerifiedAgent('signature-agent.test', self::TEST_KEY_ID), $this->verifier()->verify($relabelled));
    }

    #[Test]
    public function an_expired_signature_fails(): void
    {
        $now = Carbon::now()->getTimestamp();

        self::assertNull($this->verifier()->verify($this->agentRequest($this->params($now - 200, $now - 61))));

        // Within the 60 second skew it still verifies.
        self::assertNotNull($this->verifier()->verify($this->agentRequest($this->params($now - 200, $now - 30))));
    }

    #[Test]
    public function a_future_signature_fails(): void
    {
        $now = Carbon::now()->getTimestamp();

        self::assertNull($this->verifier()->verify($this->agentRequest($this->params($now + 61))));
        self::assertNotNull($this->verifier()->verify($this->agentRequest($this->params($now + 30))));
    }

    #[Test]
    public function a_signature_living_longer_than_a_day_fails(): void
    {
        $now = Carbon::now()->getTimestamp();

        self::assertNull($this->verifier()->verify($this->agentRequest($this->params($now, $now + 86401))));
        self::assertNull($this->verifier()->verify($this->agentRequest($this->params($now, $now - 1))));
        self::assertNotNull($this->verifier()->verify($this->agentRequest($this->params($now, $now + 86400))));
    }

    #[Test]
    public function a_wrong_key_fails(): void
    {
        // The directory publishes another key: the keyid matches nothing.
        $other = sodium_crypto_sign_publickey(sodium_crypto_sign_keypair());
        $this->transport->append($this->directoryResponse([['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => rtrim(strtr(base64_encode($other), '+/', '-_'), '=')]]));
        $this->app->make(KeyDirectory::class)->refresh('https://signature-agent.test');

        self::assertNull($this->verifier()->verify($this->agentRequest($this->params())));

        // A kid that claims the keyid is not trusted: the thumbprint decides.
        $this->transport->append($this->directoryResponse([['kty' => 'OKP', 'crv' => 'Ed25519', 'kid' => self::TEST_KEY_ID, 'x' => rtrim(strtr(base64_encode($other), '+/', '-_'), '=')]]));
        $this->app->make(KeyDirectory::class)->refresh('https://signature-agent.test');

        self::assertNull($this->verifier()->verify($this->agentRequest($this->params())));
    }

    #[Test]
    public function a_tampered_request_fails(): void
    {
        $request = $this->agentRequest($this->params());
        $request->headers->set('Host', 'evil.example');

        self::assertNull($this->verifier()->verify($request));
    }

    /**
     * A request for `$host`, signed for that host, the way an agent visiting it signs.
     *
     * @param  array<string, string>  $server
     */
    private function requestFor(string $host, array $server = []): Request
    {
        return $this->sign(
            Request::create('https://'.$host.'/contact', 'POST', server: $server),
            'sig1',
            '"@authority" "signature-agent";key="sig1"',
            $this->params(),
            ['"@authority": '.$host, '"signature-agent";key="sig1": "https://signature-agent.test"'],
        );
    }

    #[Test]
    public function signature_made_for_another_site_is_unsigned(): void
    {
        // The agent signed for the attacker's site; the attacker relays the
        // headers to this app, whose origin answers any Host.
        $relayed = $this->requestFor('attacker.example');

        self::assertNull($this->verifier()->verify($relayed));
        self::assertNotNull($this->verifier()->verify($this->requestFor('example.com')));
    }

    #[Test]
    public function forwarded_host_relay_is_unsigned_behind_trust_all(): void
    {
        // trustProxies('*') trusts whoever connected, so X-Forwarded-Host sets the host.
        Request::setTrustedProxies(['203.0.113.9'], Request::HEADER_X_FORWARDED_FOR | Request::HEADER_X_FORWARDED_HOST | Request::HEADER_X_FORWARDED_PROTO);

        try {
            $relayed = $this->sign(
                Request::create('https://example.com/contact', 'POST', server: ['REMOTE_ADDR' => '203.0.113.9', 'HTTP_X_FORWARDED_HOST' => 'attacker.example']),
                'sig1',
                '"@authority" "signature-agent";key="sig1"',
                $this->params(),
                ['"@authority": attacker.example', '"signature-agent";key="sig1": "https://signature-agent.test"'],
            );

            self::assertSame('attacker.example', $relayed->getHost());
            self::assertNull($this->verifier()->verify($relayed));
        } finally {
            Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);
        }
    }

    #[Test]
    public function the_hosts_come_from_config_then_trusted_hosts_then_the_app_url(): void
    {
        config()->set('form-shield.agents.hosts', ['Shop.Example.']);
        self::assertNotNull($this->verifier()->verify($this->requestFor('shop.example')));
        self::assertNull($this->verifier()->verify($this->requestFor('example.com')));

        config()->set('form-shield.agents.hosts', []);
        config()->set('app.url', 'https://app.example/base');
        self::assertNotNull($this->verifier()->verify($this->requestFor('app.example')));
        self::assertNull($this->verifier()->verify($this->requestFor('example.com')));

        Request::setTrustedHosts(['^trusted\.example$']);

        try {
            self::assertNotNull($this->verifier()->verify($this->requestFor('trusted.example')));
            self::assertNull($this->verifier()->verify($this->requestFor('app.example')));
        } finally {
            Request::setTrustedHosts([]);
        }
    }

    #[Test]
    public function without_any_host_every_request_is_unsigned(): void
    {
        config()->set('form-shield.agents.hosts', []);
        config()->set('app.url', '');

        self::assertNull($this->verifier()->verify($this->requestFor('example.com')));
        self::assertNull($this->verifier()->verify($this->requestFor('localhost')));
    }

    #[Test]
    public function a_signature_older_than_the_max_age_is_unsigned(): void
    {
        $now = Carbon::now()->getTimestamp();

        self::assertNotNull($this->verifier()->verify($this->agentRequest($this->params($now - 300, $now + 300))));
        self::assertNull($this->verifier()->verify($this->agentRequest($this->params($now - 301, $now + 300))));

        config()->set('form-shield.agents.max_signature_age', 30);
        self::assertNull($this->verifier()->verify($this->agentRequest($this->params($now - 31, $now + 300))));
    }

    #[Test]
    public function an_unsigned_request_is_null(): void
    {
        self::assertNull($this->verifier()->verify(Request::create('https://example.com/contact', 'POST')));
    }

    #[Test]
    public function it_is_off_unless_enabled(): void
    {
        config()->set('form-shield.agents.enabled', false);

        self::assertNull($this->verifier()->verify($this->agentRequest($this->params())));
    }

    #[Test]
    public function a_wrong_tag_fails(): void
    {
        self::assertNull($this->verifier()->verify($this->agentRequest($this->params(tag: 'http-message-signatures-directory'))));
    }

    #[Test]
    public function other_algorithms_fail(): void
    {
        self::assertNull($this->verifier()->verify($this->agentRequest($this->params(extra: ';alg="rsa-pss-sha512"'))));
        self::assertNotNull($this->verifier()->verify($this->agentRequest($this->params(extra: ';alg="ed25519"'))));
    }

    #[Test]
    public function the_fragment_is_not_signed(): void
    {
        $lines = ['"@target-uri": https://example.com/contact?step=2', '"signature-agent";key="sig1": "https://signature-agent.test"'];
        $request = Request::create('https://example.com/contact?step=2', 'POST');
        $request->server->set('REQUEST_URI', '/contact?step=2#reply');

        $this->sign($request, 'sig1', '"@target-uri" "signature-agent";key="sig1"', $this->params(), $lines);

        self::assertNotNull($this->verifier()->verify($request));

        // Signed with the fragment in the URI, it does not verify.
        $withFragment = Request::create('https://example.com/contact?step=2', 'POST');
        $withFragment->server->set('REQUEST_URI', '/contact?step=2#reply');
        $this->sign($withFragment, 'sig1', '"@target-uri" "signature-agent";key="sig1"', $this->params(), ['"@target-uri": https://example.com/contact?step=2#reply', $lines[1]]);

        self::assertNull($this->verifier()->verify($withFragment));
    }

    #[Test]
    public function bare_string_signature_agent_is_accepted(): void
    {
        $request = $this->sign(
            Request::create('https://example.com/contact', 'POST'),
            'sig1',
            '"@authority" "signature-agent"',
            $this->params(),
            ['"@authority": example.com', '"signature-agent": "https://signature-agent.test"'],
            '"https://signature-agent.test"',
        );

        self::assertEquals(new VerifiedAgent('signature-agent.test', self::TEST_KEY_ID), $this->verifier()->verify($request));
    }

    #[Test]
    public function the_signature_must_cover_the_authority_and_the_agent(): void
    {
        $now = Carbon::now()->getTimestamp();

        $noAuthority = $this->sign(Request::create('https://example.com/contact', 'POST'), 'sig1', '"@method" "signature-agent";key="sig1"', $this->params($now), ['"@method": POST', '"signature-agent";key="sig1": "https://signature-agent.test"']);
        self::assertNull($this->verifier()->verify($noAuthority));

        $noAgent = $this->sign(Request::create('https://example.com/contact', 'POST'), 'sig1', '"@authority"', $this->params($now), ['"@authority": example.com']);
        self::assertNull($this->verifier()->verify($noAgent));

        // A dictionary agent must be covered by member, not as the whole field.
        $wholeField = $this->sign(Request::create('https://example.com/contact', 'POST'), 'sig1', '"@authority" "signature-agent"', $this->params($now), ['"@authority": example.com', '"signature-agent": sig1="https://signature-agent.test"']);
        self::assertNull($this->verifier()->verify($wholeField));
    }

    #[Test]
    public function a_member_with_parameters_is_ignored(): void
    {
        $request = $this->sign(
            Request::create('https://example.com/contact', 'POST'),
            'sig1',
            '"@authority" "signature-agent";key="sig1"',
            $this->params(),
            ['"@authority": example.com', '"signature-agent";key="sig1": "https://signature-agent.test";type=cimd'],
            'sig1="https://signature-agent.test";type=cimd',
        );

        self::assertNull($this->verifier()->verify($request));
    }

    #[Test]
    public function an_agent_that_is_not_https_is_ignored(): void
    {
        $request = $this->sign(
            Request::create('https://example.com/contact', 'POST'),
            'sig1',
            '"@authority" "signature-agent";key="sig1"',
            $this->params(),
            ['"@authority": example.com', '"signature-agent";key="sig1": "http://signature-agent.test"'],
            'sig1="http://signature-agent.test"',
        );

        self::assertNull($this->verifier()->verify($request));
    }

    /** @return array<string, array{string, string, string}> */
    public static function malformedHeaders(): array
    {
        $input = 'sig1=("@authority" "signature-agent";key="sig1");created=1;expires=2;keyid="k";tag="web-bot-auth"';

        return [
            'decimal created' => ['sig1=("@authority");created=1.5;keyid="k";tag="web-bot-auth"', 'sig1=:AAAA:', 'sig1="https://signature-agent.test"'],
            'unterminated string' => ['sig1=("@authority");keyid="k', 'sig1=:AAAA:', 'sig1="https://signature-agent.test"'],
            'signature not bytes' => [$input, 'sig1="abc"', 'sig1="https://signature-agent.test"'],
            'short signature' => [$input, 'sig1=:AAAA:', 'sig1="https://signature-agent.test"'],
            'bad base64' => [$input, 'sig1=:not*base64:', 'sig1="https://signature-agent.test"'],
            'agent token' => [$input, 'sig1=:AAAA:', 'sig1=https'],
            'trailing comma' => [$input.',', 'sig1=:AAAA:', 'sig1="https://signature-agent.test"'],
            'duplicate label' => [$input.', '.$input, 'sig1=:AAAA:', 'sig1="https://signature-agent.test"'],
            'uppercase key' => ['SIG1=("@authority")', 'SIG1=:AAAA:', 'SIG1="https://signature-agent.test"'],
            'non-ascii' => ["sig1=(\"@authority\xC3\xA9\")", 'sig1=:AAAA:', 'sig1="https://signature-agent.test"'],
            'oversized' => ['sig1=("'.str_repeat('a', 9000).'")', 'sig1=:AAAA:', 'sig1="https://signature-agent.test"'],
        ];
    }

    #[Test]
    #[DataProvider('malformedHeaders')]
    public function malformed_headers_are_unsigned(string $input, string $signature, string $agent): void
    {
        $request = Request::create('https://example.com/contact', 'POST');
        $request->headers->set('Signature-Input', $input);
        $request->headers->set('Signature', $signature);
        $request->headers->set('Signature-Agent', $agent);

        self::assertNull($this->verifier()->verify($request));
    }
}

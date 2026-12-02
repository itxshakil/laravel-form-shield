<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Concerns;

use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use Illuminate\Http\Request;
use Itxshakil\FormShield\Agents\KeyDirectory;
use Itxshakil\FormShield\Contracts\HostResolver;
use Itxshakil\FormShield\Tests\Fixtures\FakeHostResolver;
use Psr\Http\Message\RequestInterface;

/**
 * Replaces DNS and the directory's HTTP transport: the resolver answers from
 * a map, and a Guzzle MockHandler answers the fetch. The real handler stack
 * (redirect middleware, sink, on_headers) still runs around the mock.
 */
trait FakesAgentDirectory
{
    protected FakeHostResolver $dns;

    protected MockHandler $transport;

    /** @var list<array{request: RequestInterface, options: array<string, mixed>}> */
    protected array $sent = [];

    /** The RFC 9421 B.1.4 test-key-ed25519 public key, as a JWK `x`. */
    protected const string TEST_KEY_X = 'JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs';

    /** Its RFC 7638 thumbprint, the `keyid` in the draft's vectors. */
    protected const string TEST_KEY_ID = 'poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U';

    /** The RFC 9421 B.1.4 private key `d` (the Ed25519 seed). */
    protected const string TEST_KEY_D = 'n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU';

    protected function fakeAgentDirectory(): void
    {
        config()->set('form-shield.agents.enabled', true);
        // The hosts this app answers for: a signature must be made for one of them.
        config()->set('form-shield.agents.hosts', ['example.com', 'localhost']);

        $this->dns = new FakeHostResolver(['signature-agent.test' => ['93.184.215.14']]);
        $this->instance(HostResolver::class, $this->dns);

        $this->transport = new MockHandler;
        $this->sent = [];
        $stack = HandlerStack::create($this->transport);
        $stack->push(Middleware::history($this->sent));

        $this->app->when(KeyDirectory::class)->needs(ClientInterface::class)->give(static fn (): Client => new Client(['handler' => $stack]));
    }

    /**
     * A directory response.
     *
     * @param  list<array<string, mixed>>  $keys
     * @param  array<string, string>  $headers
     */
    protected function directoryResponse(array $keys, int $status = 200, array $headers = []): Response
    {
        return new Response($status, $headers + ['Content-Type' => 'application/http-message-signatures-directory+json'], (string) json_encode(['keys' => $keys]));
    }

    /** @return array<string, mixed> */
    protected function testKeyJwk(): array
    {
        return ['kty' => 'OKP', 'crv' => 'Ed25519', 'kid' => self::TEST_KEY_ID, 'x' => self::TEST_KEY_X, 'use' => 'sig'];
    }

    /** Resolves the test key for an agent origin, as the warm-up job would. */
    protected function publishTestKey(string $origin = 'https://signature-agent.test'): void
    {
        $this->transport->append($this->directoryResponse([$this->testKeyJwk()]));
        $this->app->make(KeyDirectory::class)->refresh($origin);
    }

    /** The RFC 9421 B.1.4 private key, as libsodium wants it. */
    protected function secretKey(): string
    {
        $seed = (string) base64_decode(strtr(self::TEST_KEY_D, '-_', '+/'), true);

        return sodium_crypto_sign_secretkey(sodium_crypto_sign_seed_keypair($seed));
    }

    /**
     * Sign a request with the test key.
     *
     * @param  list<string>  $lines  The component lines of the signature base, in order.
     */
    protected function sign(Request $request, string $label, string $components, string $params, array $lines, ?string $agent = 'sig1="https://signature-agent.test"'): Request
    {
        $inner = '('.$components.')'.$params;
        $base = implode("\n", [...$lines, '"@signature-params": '.$inner]);

        $request->headers->set('Signature-Input', $label.'='.$inner);
        $request->headers->set('Signature', $label.'=:'.base64_encode(sodium_crypto_sign_detached($base, $this->secretKey())).':');

        if ($agent !== null) {
            $request->headers->set('Signature-Agent', $agent);
        }

        return $request;
    }
}

<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Challenges\ProofOfWork;
use Itxshakil\FormShield\Content\SimHash;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\SigningKeys;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Token;
use Itxshakil\FormShield\Tokens\TokenV2;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use ReflectionMethod;

/**
 * The PHP code reproduces every vector in tests/Fixtures/vectors, the cases
 * docs/protocol.md is checked against. tests/js/protocol-vectors.test.js
 * checks the JavaScript against the same files.
 */
final class ProtocolVectorsTest extends TestCase
{
    /**
     * @param  \Illuminate\Foundation\Application  $app
     */
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('form-shield.agents.descriptions.enabled', true);
    }

    /** @return array<string, mixed> */
    private static function vectors(string $name): array
    {
        $vectors = json_decode((string) file_get_contents(__DIR__.'/../Fixtures/vectors/'.$name.'.json'), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($vectors);

        return $vectors;
    }

    /**
     * @param  list<array<string, mixed>>  $cases
     * @return array<string, array{0: array<string, mixed>}>
     */
    private static function named(array $cases): array
    {
        $named = [];

        foreach ($cases as $case) {
            $named[$case['name']] = [$case];
        }

        return $named;
    }

    /** @param  list<string>  $previous */
    private function useKeys(string $key, array $previous = []): void
    {
        config()->set('app.key', $key);
        config()->set('app.previous_keys', $previous);
    }

    #[Test]
    public function the_derived_keys_match(): void
    {
        foreach (self::vectors('token-v2')['derived_keys'] as $case) {
            $this->useKeys($case['app_key']);

            self::assertSame($case['key_hex'], bin2hex(SigningKeys::derive(config(), $case['purpose'])[0]), $case['purpose']);
        }
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function mintCases(): array
    {
        return self::named(self::vectors('token-v2')['mint']);
    }

    /** @param  array<string, mixed>  $case */
    #[Test]
    #[DataProvider('mintCases')]
    public function a_token_is_minted_as_the_vector_says(array $case): void
    {
        $this->useKeys(self::vectors('token-v2')['app_key']);
        $input = $case['input'];
        $token = $this->app->make(TokenV2::class)->mintWith($input['profile'], $input['session_id'], $input['issued_at'], (string) hex2bin($input['nonce_hex']));

        self::assertSame($case['expected']['token'], $token);
        self::assertSame($case['expected']['body'].($input['session_id'] !== null ? '.'.$input['session_id'] : ''), $case['expected']['mac_input']);
        self::assertSame($case['expected']['mac_hex'], hash_hmac('sha256', $case['expected']['mac_input'], SigningKeys::derive(config(), 'form-shield-token')[0]));
        self::assertSame($case['expected']['body'].'.'.rtrim(strtr(base64_encode((string) hex2bin($case['expected']['mac_hex'])), '+/', '-_'), '='), $token);
        self::assertSame($case['expected']['marker'], Token::marker($token));
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function verifyCases(): array
    {
        return self::named(self::vectors('token-v2')['verify']);
    }

    /** @param  array<string, mixed>  $case */
    #[Test]
    #[DataProvider('verifyCases')]
    public function a_token_verifies_as_the_vector_says(array $case): void
    {
        $this->useKeys($case['app_key'], $case['previous_keys']);
        config()->set('form-shield.tokens.single_use', $case['single_use']);
        config()->set('form-shield.tokens.legacy_until', $case['legacy_until']);
        Carbon::setTestNow(Carbon::createFromTimestamp($case['now']));

        $token = $this->app->make(Token::class);

        foreach ($case['expected'] as $attempt => $expected) {
            // `profiles` names the expected policy per attempt, for a token tried on several.
            $result = $token->verify($case['token'], $case['profiles'][$attempt] ?? $case['profile'], $case['session_id']);
            $actual = [
                'valid' => $result->valid,
                'failure' => $result->failure?->value,
                'issued_at' => $result->issuedAt,
                'nonce' => $result->nonce,
                'legacy' => $result->legacy,
            ];

            if (array_key_exists('profile', $expected)) {
                $actual['profile'] = $result->profile;
            }

            self::assertSame($expected, $actual, 'attempt '.($attempt + 1));
        }
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function timingCases(): array
    {
        return self::named(self::vectors('token-v2')['timing']['cases']);
    }

    /** @param  array<string, mixed>  $case */
    #[Test]
    #[DataProvider('timingCases')]
    public function the_timing_rules_apply_as_the_vector_says(array $case): void
    {
        $timing = self::vectors('token-v2')['timing'];
        config()->set('form-shield.min_seconds', $timing['min_seconds']);
        config()->set('form-shield.max_age_seconds', $timing['max_age_seconds']);
        Carbon::setTestNow(Carbon::createFromTimestamp($case['now']));

        $request = Request::create('/contact', 'POST', array_replace($this->humanPayload(), [
            '_fs_started' => $case['token'],
            '_fs_js' => Token::marker($case['token']),
        ]));

        self::assertSame($case['expected']['expired'], FormShield::isExpired($request, $case['profile']));
        self::assertSame($case['expected']['too_fast'], FormShield::inspect(clone $request, $case['profile'])->hasReason('too_fast'));
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function issueCases(): array
    {
        return self::named(self::vectors('pow')['issue']);
    }

    private function usePowConfig(): void
    {
        $vectors = self::vectors('pow');
        config()->set('form-shield.challenge.expires_seconds', $vectors['expires_seconds']);
        config()->set('form-shield.challenge.pow.max_number', $vectors['max_number']);
    }

    /** @param  array<string, mixed>  $case */
    #[Test]
    #[DataProvider('issueCases')]
    public function a_challenge_is_issued_as_the_vector_says(array $case): void
    {
        $this->usePowConfig();
        Carbon::setTestNow(Carbon::createFromTimestamp($case['input']['now']));

        $challenge = $this->app->make(ProofOfWork::class)->issueWith($case['input']['parked_id'], (string) hex2bin($case['input']['random_hex']), $case['input']['number']);

        self::assertSame($case['expected']['payload'], $challenge->payload);
        self::assertSame($case['expected']['expires_at'], $challenge->expiresAt);
        self::assertSame(self::vectors('pow')['challenge_key_hex'], bin2hex(SigningKeys::derive(config(), 'form-shield-challenge')[0]));

        // The solution the JavaScript solvers produce for this payload verifies here.
        self::assertTrue($this->app->make(ProofOfWork::class)->verify($case['input']['parked_id'], $case['expected']['solution']));
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function solutionCases(): array
    {
        return self::named(self::vectors('pow')['verify']);
    }

    /** @param  array<string, mixed>  $case */
    #[Test]
    #[DataProvider('solutionCases')]
    public function a_solution_verifies_as_the_vector_says(array $case): void
    {
        $this->usePowConfig();
        $this->useKeys($case['app_key'], $case['previous_keys']);
        Carbon::setTestNow(Carbon::createFromTimestamp($case['now']));

        $pow = $this->app->make(ProofOfWork::class);

        foreach ($case['expected'] as $attempt => $expected) {
            self::assertSame($expected, $pow->verify($case['parked_id'], $case['solution']), 'attempt '.($attempt + 1));
        }
    }

    #[Test]
    public function the_fingerprint_mask_matches(): void
    {
        $vectors = self::vectors('simhash');
        config()->set('form-shield.hash_key', $vectors['hash_key']);

        self::assertSame($vectors['mask_hex'], Hasher::fingerprint('0000000000000000'));
    }

    #[Test]
    public function the_shingle_hash_matches(): void
    {
        foreach (self::vectors('simhash')['xxh64'] as $case) {
            self::assertSame($case['hex'], hash('xxh64', $case['input']));
        }
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function fingerprintCases(): array
    {
        return self::named(self::vectors('simhash')['fingerprints']);
    }

    /** @param  array<string, mixed>  $case */
    #[Test]
    #[DataProvider('fingerprintCases')]
    public function a_fingerprint_is_computed_as_the_vector_says(array $case): void
    {
        config()->set('form-shield.hash_key', self::vectors('simhash')['hash_key']);
        $text = self::text($case);

        self::assertSame($case['words'], (new ReflectionMethod(SimHash::class, 'words'))->invoke(null, $text));
        self::assertSame($case['shingles'], SimHash::shingles($text));
        self::assertSame($case['fingerprint'], SimHash::of($text));
        self::assertSame($case['stored'], Hasher::fingerprint($case['fingerprint']));

        // The listed words are the ones the shingles are cut from.
        $shingles = [];

        for ($i = 0; $i + 2 < count($case['words']); $i++) {
            $shingles[implode(' ', array_slice($case['words'], $i, 3))] = true;
        }

        self::assertSame($case['shingles'], array_map(strval(...), array_keys($shingles)));
    }

    /**
     * A fingerprint vector's text: `text`, `text_hex` (for invalid UTF-8), or
     * `text_parts`, joined, where a part is a string or `{repeat, times}`.
     *
     * @param  array<string, mixed>  $case
     */
    private static function text(array $case): string
    {
        if (isset($case['text_hex'])) {
            return (string) hex2bin($case['text_hex']);
        }

        if (! isset($case['text_parts'])) {
            return $case['text'];
        }

        return implode('', array_map(
            static fn (string|array $part): string => is_string($part) ? $part : str_repeat($part['repeat'], $part['times']),
            $case['text_parts'],
        ));
    }

    #[Test]
    public function the_distances_match(): void
    {
        foreach (self::vectors('simhash')['distances'] as $case) {
            self::assertSame($case['distance'], SimHash::distance($case['a'], $case['b']), $case['a'].' '.$case['b']);
        }
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function descriptionCases(): array
    {
        return self::named(self::vectors('form-description')['cases']);
    }

    /** @param  array<string, mixed>  $case */
    #[Test]
    #[DataProvider('descriptionCases')]
    public function a_form_is_described_as_the_vector_says(array $case): void
    {
        if ($case['profile'] !== null) {
            config()->set('form-shield.profiles.'.$case['policy'], $case['profile']);
        }

        self::assertSame(self::vectors('form-description')['app_url'], config('app.url'));
        config()->set('form-shield.agents.enabled', $case['agents']['enabled']);
        config()->set('form-shield.agents.origins', $case['agents']['origins']);

        // A Host header other than the app URL's must not change the body.
        $response = $this->get((isset($case['host']) ? 'http://'.$case['host'] : '').'/.well-known/form-shield/'.$case['policy']);
        $expected = $case['expected'];

        $response->assertStatus($expected['status']);

        if ($expected['body'] !== null) {
            self::assertSame($expected['body'], $response->getContent());
            $response->assertHeader('Content-Type', 'application/json');
            $response->assertHeader('Cache-Control', $expected['cache_control']);
        }

        self::assertSame($expected['tool_attributes'], FormShield::toolAttributes($case['policy'])->toHtml());
        self::assertSame($expected['tool_attributes_autosubmit'], FormShield::toolAttributes($case['policy'], autosubmit: true)->toHtml());

        foreach ($expected['tool_param_attributes'] as $field => $attribute) {
            self::assertSame($attribute, FormShield::toolParamAttribute($case['policy'], $field)->toHtml(), $field);
        }

        self::assertSame(self::vectors('form-description')['shield_fields'], array_values(FormShield::fieldNames()));
    }
}

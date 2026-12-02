<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Illuminate\Support\Carbon;
use InvalidArgumentException;
use Itxshakil\FormShield\Challenges\Challenge;
use Itxshakil\FormShield\Challenges\ProofOfWork;
use Itxshakil\FormShield\Contracts\ChallengeDriver;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

final class ProofOfWorkTest extends TestCase
{
    /** Parked ids are 40 ASCII letters and digits. */
    private const PARKED = 'Parked0000Parked0000Parked0000Parked0001';

    private const OTHER = 'Parked0000Parked0000Parked0000Parked0002';

    private ProofOfWork $pow;

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('form-shield.challenge.pow.max_number', 200);
        $this->pow = $this->app->make(ProofOfWork::class);
    }

    protected function tearDown(): void
    {
        Carbon::setTestNow();

        parent::tearDown();
    }

    /** @return array{0: Challenge, 1: int} */
    private function issue(string $parked = self::PARKED): array
    {
        $challenge = $this->pow->issue($parked);

        return [$challenge, $this->find($challenge)];
    }

    private function find(Challenge $challenge): int
    {
        for ($n = 0; $n <= $challenge->payload['maxnumber']; $n++) {
            if (hash('sha256', $challenge->payload['salt'].$n) === $challenge->payload['challenge']) {
                return $n;
            }
        }

        self::fail('No solution within maxnumber.');
    }

    private function solution(Challenge $challenge, int $number): string
    {
        return base64_encode((string) json_encode([
            'algorithm' => 'SHA-256',
            'challenge' => $challenge->payload['challenge'],
            'number' => $number,
            'salt' => $challenge->payload['salt'],
            'signature' => $challenge->payload['signature'],
        ]));
    }

    #[Test]
    public function it_implements_the_driver_contract_and_names_a_view(): void
    {
        self::assertInstanceOf(ChallengeDriver::class, $this->pow);
        self::assertNotSame('', $this->pow->view());
    }

    #[Test]
    public function the_payload_is_altcha_shaped(): void
    {
        $challenge = $this->pow->issue(self::PARKED);

        self::assertSame('pow', $challenge->driver);
        self::assertSame(self::PARKED, $challenge->parkedId);
        self::assertSame(['algorithm', 'challenge', 'salt', 'signature', 'maxnumber'], array_keys($challenge->payload));
        self::assertSame('SHA-256', $challenge->payload['algorithm']);
        self::assertSame(200, $challenge->payload['maxnumber']);
        self::assertMatchesRegularExpression('/\?expires=\d+/', $challenge->payload['salt']);
        self::assertSame(now()->getTimestamp() + 600, $challenge->expiresAt);
    }

    #[Test]
    public function a_solved_challenge_verifies(): void
    {
        [$challenge, $number] = $this->issue();

        self::assertTrue($this->pow->verify(self::PARKED, $this->solution($challenge, $number)));
    }

    #[Test]
    public function a_wrong_number_fails(): void
    {
        [$challenge, $number] = $this->issue();

        self::assertFalse($this->pow->verify(self::PARKED, $this->solution($challenge, $number + 1)));
        self::assertTrue($this->pow->verify(self::PARKED, $this->solution($challenge, $number)), 'A wrong guess must not spend the challenge.');
    }

    #[Test]
    public function a_replayed_solution_fails(): void
    {
        [$challenge, $number] = $this->issue();
        $solution = $this->solution($challenge, $number);

        self::assertTrue($this->pow->verify(self::PARKED, $solution));
        self::assertFalse($this->pow->verify(self::PARKED, $solution));
    }

    #[Test]
    public function an_expired_challenge_fails(): void
    {
        [$challenge, $number] = $this->issue();

        Carbon::setTestNow(now()->addSeconds(601));

        self::assertFalse($this->pow->verify(self::PARKED, $this->solution($challenge, $number)));
    }

    #[Test]
    public function a_solution_belongs_to_the_submission_it_was_issued_for(): void
    {
        [$challenge, $number] = $this->issue(self::PARKED);

        self::assertFalse($this->pow->verify(self::OTHER, $this->solution($challenge, $number)));
    }

    #[Test]
    public function only_the_exact_salt_layout_verifies(): void
    {
        $expires = now()->getTimestamp() + 600;
        $valid = '000102030405060708090a0b?expires='.$expires.'&parked='.self::PARKED;

        self::assertTrue($this->pow->verify(self::PARKED, $this->signedSolution($valid)));

        foreach ([
            'uppercase random' => '000102030405060708090A0B?expires='.$expires.'&parked='.self::PARKED,
            'short random' => '0001020304?expires='.$expires.'&parked='.self::PARKED,
            'parameters swapped' => '000102030405060708090a0b?parked='.self::PARKED.'&expires='.$expires,
            'extra parameter' => '000102030405060708090a0b?expires='.$expires.'&parked='.self::PARKED.'&x=1',
            'repeated parked' => '000102030405060708090a0b?expires='.$expires.'&parked=x&parked='.self::PARKED,
            'percent-encoded id' => '000102030405060708090a0b?expires='.$expires.'&parked='.rawurlencode(self::PARKED.' '),
            'fragment' => '000102030405060708090a0b?expires='.$expires.'&parked='.self::PARKED.'#x',
            'signed expiry' => '000102030405060708090a0b?expires=+'.$expires.'&parked='.self::PARKED,
        ] as $case => $salt) {
            self::assertFalse($this->pow->verify(self::PARKED, $this->signedSolution($salt)), $case);
        }
    }

    #[Test]
    public function digits_moved_from_the_salt_into_the_number_fail(): void
    {
        $salt = '000102030405060708090a0b?expires='.(now()->getTimestamp() + 600).'&parked='.self::PARKED;
        $challenge = hash('sha256', $salt.'7');
        $key = \Itxshakil\FormShield\Support\SigningKeys::derive(config(), 'form-shield-challenge')[0];
        // The last digit of the id moves to the front of the number: same hash, same signature.
        $moved = base64_encode((string) json_encode([
            'algorithm' => 'SHA-256', 'challenge' => $challenge, 'number' => 17, 'salt' => substr($salt, 0, -1),
            'signature' => hash_hmac('sha256', $challenge, $key),
        ]));

        self::assertFalse($this->pow->verify(substr(self::PARKED, 0, -1), $moved));
    }

    #[Test]
    public function a_parked_id_outside_the_layout_is_never_issued(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->pow->issue('parked-1');
    }

    /** A correctly signed and solved solution for any salt. */
    private function signedSolution(string $salt): string
    {
        $challenge = hash('sha256', $salt.'3');
        $key = \Itxshakil\FormShield\Support\SigningKeys::derive(config(), 'form-shield-challenge')[0];

        return base64_encode((string) json_encode([
            'algorithm' => 'SHA-256', 'challenge' => $challenge, 'number' => 3, 'salt' => $salt,
            'signature' => hash_hmac('sha256', $challenge, $key),
        ]));
    }

    #[Test]
    public function a_forged_challenge_fails(): void
    {
        $salt = 'abc?expires='.(now()->getTimestamp() + 600).'&parked='.self::PARKED;
        $challenge = hash('sha256', $salt.'5');
        $forged = base64_encode((string) json_encode([
            'algorithm' => 'SHA-256', 'challenge' => $challenge, 'number' => 5, 'salt' => $salt,
            'signature' => hash_hmac('sha256', $challenge, 'guess'),
        ]));

        self::assertFalse($this->pow->verify(self::PARKED, $forged));
    }

    #[Test]
    public function garbage_fails_without_throwing(): void
    {
        foreach (['', 'not base64!', base64_encode('nope'), base64_encode('{"number":"x"}'), base64_encode('[]')] as $garbage) {
            self::assertFalse($this->pow->verify(self::PARKED, $garbage));
        }
    }

    #[Test]
    public function a_challenge_signed_with_a_previous_key_verifies(): void
    {
        [$challenge, $number] = $this->issue();

        config(['app.previous_keys' => [config('app.key')], 'app.key' => 'base64:'.base64_encode(random_bytes(32))]);

        self::assertTrue($this->pow->verify(self::PARKED, $this->solution($challenge, $number)));
    }

    #[Test]
    public function a_challenge_signed_with_a_retired_key_fails(): void
    {
        [$challenge, $number] = $this->issue();

        config(['app.key' => 'base64:'.base64_encode(random_bytes(32))]);

        self::assertFalse($this->pow->verify(self::PARKED, $this->solution($challenge, $number)));
    }
}

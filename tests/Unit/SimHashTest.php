<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Itxshakil\FormShield\Content\SimHash;
use Itxshakil\FormShield\Signals\Campaign;
use Itxshakil\FormShield\Tests\Fixtures\ParaphrasedSpam;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class SimHashTest extends TestCase
{
    #[Test]
    public function paraphrases_land_within_distance(): void
    {
        foreach (ParaphrasedSpam::campaigns() as $campaign => $messages) {
            $first = SimHash::of($messages[0]);

            foreach ($messages as $i => $message) {
                $distance = SimHash::distance($first, SimHash::of($message));

                self::assertLessThanOrEqual(Campaign::MAX_DISTANCE, $distance, sprintf('%s message %d is %d bits from the first.', $campaign, $i, $distance));
            }
        }
    }

    #[Test]
    public function unrelated_messages_do_not(): void
    {
        $groups = ParaphrasedSpam::campaigns();

        foreach (ParaphrasedSpam::unrelated() as $i => $message) {
            $groups['unrelated '.$i] = [$message];
        }

        $fingerprints = [];

        foreach ($groups as $group => $messages) {
            foreach ($messages as $message) {
                $fingerprints[] = [$group, SimHash::of($message)];
            }
        }

        foreach ($fingerprints as $i => [$group, $fingerprint]) {
            foreach (array_slice($fingerprints, $i + 1) as [$other, $otherFingerprint]) {
                if ($group !== $other) {
                    self::assertGreaterThan(Campaign::MAX_DISTANCE, SimHash::distance($fingerprint, $otherFingerprint), sprintf('%s and %s are too close.', $group, $other));
                }
            }
        }
    }

    #[Test]
    public function a_fingerprint_is_sixty_four_bits_of_hex(): void
    {
        self::assertMatchesRegularExpression('/^[0-9a-f]{16}$/', SimHash::of('We make short animated explainer videos that turn visitors into customers.'));
        self::assertSame('0000000000000000', SimHash::of(''));
    }

    #[Test]
    public function links_addresses_and_numbers_do_not_change_it(): void
    {
        self::assertSame(
            SimHash::of('Call me at 555-0142 or visit fundbridge.example/apply, or write to casey@fundbridge.example for up to $500,000.'),
            SimHash::of('Call me at 555-0199 or visit https://other.example/start, or write to riley@other.example for up to $20,000.'),
        );
    }

    #[Test]
    public function distance_counts_differing_bits(): void
    {
        self::assertSame(0, SimHash::distance('ffffffffffffffff', 'ffffffffffffffff'));
        self::assertSame(64, SimHash::distance('ffffffffffffffff', '0000000000000000'));
        self::assertSame(3, SimHash::distance('8000000000000003', '0000000000000000'));
    }

    /** @return iterable<string, array{string}> */
    public static function runsThatNeverMatch(): iterable
    {
        yield 'dotted single letters' => [str_repeat('a.', 30_000)];
        yield 'dotted digits' => [str_repeat('1.', 30_000)];
        yield 'dashed letters' => [str_repeat('a-.', 20_000)];
        yield 'at signs' => [str_repeat('x@', 30_000)];
    }

    #[Test]
    #[DataProvider('runsThatNeverMatch')]
    public function a_long_run_that_never_matches_costs_linear_time(string $text): void
    {
        $started = microtime(true);
        SimHash::of($text);
        SimHash::shingles($text);

        self::assertLessThan(0.5, microtime(true) - $started);
    }

    #[Test]
    public function only_the_first_max_length_characters_count(): void
    {
        $head = str_repeat('word ', SimHash::MAX_LENGTH / 5 - 3).'alpha beta gamma';

        self::assertSame(SimHash::of($head), SimHash::of($head.' delta epsilon zeta'));
    }
}

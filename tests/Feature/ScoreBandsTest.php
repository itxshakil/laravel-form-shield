<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Support\Facades\Log;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Enums\SignalMode;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

final class ScoreBandsTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Policy::flushWarnings();
    }

    /** A submission with no script marker, so it scores `no_js` (weight 2 by default) and nothing else. */
    private function scored(string $profile): Submission
    {
        $payload = $this->humanPayload(profile: $profile);
        $payload[FormShield::fieldNames()['js']] = '';

        return Submission::fromArray($payload, '198.51.100.7', 'Mozilla/5.0');
    }

    private function fresh(string $profile): Submission
    {
        $payload = $this->humanPayload(['message' => 'A different note about a quote for a small shop.'], profile: $profile);

        return Submission::fromArray($payload, '198.51.100.8', 'Mozilla/5.0');
    }

    #[Test]
    public function without_bands_behaviour_matches_1x(): void
    {
        $policy = FormShield::policy('plain')->threshold(2);

        self::assertNull($policy->challengeThreshold());
        self::assertSame(2, $policy->quarantineThreshold());
        self::assertSame(Action::Allow, $policy->actionFor(1, false));
        self::assertSame(Action::Quarantine, $policy->actionFor(2, false));
        self::assertSame(Action::Quarantine, $policy->actionFor(0, true));

        $verdict = FormShield::inspect($this->scored('plain'), 'plain');

        self::assertSame(Action::Quarantine, $verdict->action);
        self::assertTrue($verdict->isSpam);
    }

    #[Test]
    public function the_grey_zone_is_challenged(): void
    {
        FormShield::policy('banded')->challengeAbove(2)->quarantineAbove(5);

        $verdict = FormShield::inspect($this->scored('banded'), 'banded');

        self::assertSame(2, $verdict->score);
        self::assertSame(Action::Challenge, $verdict->action);
        self::assertSame(Action::Allow, FormShield::inspect($this->fresh('banded'), 'banded')->action);

        $policy = FormShield::profile('banded');
        self::assertSame(Action::Allow, $policy->actionFor(1, false));
        self::assertSame(Action::Challenge, $policy->actionFor(2, false));
        self::assertSame(Action::Challenge, $policy->actionFor(4, false));
        self::assertSame(Action::Quarantine, $policy->actionFor(5, false));
    }

    #[Test]
    public function a_hard_finding_is_quarantined_even_with_bands(): void
    {
        $policy = FormShield::policy('banded')->challengeAbove(2)->quarantineAbove(5);

        self::assertSame(Action::Quarantine, $policy->actionFor(3, true));

        $payload = $this->humanPayload(profile: 'banded');
        $payload[FormShield::fieldNames()['honeypot']] = 'http://spam.test';
        $payload[FormShield::fieldNames()['js']] = '';

        $verdict = FormShield::inspect(Submission::fromArray($payload, '198.51.100.7', 'Mozilla/5.0'), 'banded');

        self::assertSame(Action::Quarantine, $verdict->action);
    }

    #[Test]
    public function report_mode_findings_never_reach_a_band(): void
    {
        FormShield::policy('banded')->challengeAbove(2)->quarantineAbove(5)->signal('no_js', mode: SignalMode::Report);

        self::assertSame(Action::Allow, FormShield::inspect($this->scored('banded'), 'banded')->action);
    }

    #[Test]
    public function bands_come_from_config_profiles(): void
    {
        config()->set('form-shield.profiles.contact', ['challenge_above' => 2, 'quarantine_above' => 6]);

        $policy = FormShield::profile('contact');

        self::assertSame(2, $policy->challengeThreshold());
        self::assertSame(6, $policy->quarantineThreshold());
        self::assertSame(Action::Challenge, FormShield::inspect($this->scored('contact'), 'contact')->action);
    }

    #[Test]
    public function a_challenge_band_not_below_the_quarantine_band_is_ignored_with_one_warning(): void
    {
        Log::spy();

        $policy = FormShield::policy('broken')->threshold(4)->challengeAbove(5);
        $policy->challengeAbove(6);

        self::assertNull($policy->challengeThreshold());
        self::assertSame(Action::Allow, $policy->actionFor(3, false));
        self::assertSame(Action::Quarantine, $policy->actionFor(4, false));

        Log::shouldHaveReceived('warning')->once()->withArgs(
            static fn (string $message): bool => str_contains($message, '[broken]') && str_contains($message, 'challenge_above'),
        );
    }
}

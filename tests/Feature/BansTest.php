<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Route;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;

final class BansTest extends TestCase
{
    private int $n = 0;

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('form-shield.profiles.contact', []);
        FormShield::policy('contact')->banAfter(3, 3600);
    }

    private function submit(string $ip = '198.51.100.7', bool $spam = false, string $profile = 'contact'): Verdict
    {
        $this->n++;
        $overrides = ['message' => "Message number {$this->n} about hosting."];

        if ($spam) {
            $overrides += ['form_reference' => 'bot', '_fs_js' => ''];
        }

        return FormShield::inspect(
            Submission::fromArray($this->humanPayload($overrides, profile: $profile), $ip, 'Mozilla/5.0'),
            $profile,
        );
    }

    private function quarantine(int $times, string $ip = '198.51.100.7'): void
    {
        for ($i = 0; $i < $times; $i++) {
            self::assertSame(Action::Quarantine, $this->submit($ip, spam: true)->action);
        }
    }

    #[Test]
    public function three_quarantines_in_an_hour_ban_the_ip(): void
    {
        $this->quarantine(3);

        $verdict = $this->submit();

        self::assertSame(Action::Ban, $verdict->action);
        self::assertTrue($verdict->isSpam);
        self::assertTrue($verdict->hasReason('banned'));
        self::assertSame(3600, $verdict->findings[0]->evidence['seconds_left']);
        self::assertSame(Action::Allow, $this->submit('203.0.113.9')->action);
    }

    #[Test]
    public function quarantines_outside_the_window_do_not_add_up(): void
    {
        $this->quarantine(2);
        Carbon::setTestNow(Carbon::now()->addSeconds(3601));
        $this->quarantine(2);

        self::assertSame(Action::Allow, $this->submit()->action);
    }

    #[Test]
    public function challenges_and_clean_submissions_are_not_strikes(): void
    {
        for ($i = 0; $i < 5; $i++) {
            $this->submit();
        }

        $this->quarantine(2);

        self::assertSame(Action::Allow, $this->submit()->action);
    }

    #[Test]
    public function a_ban_lifts_after_its_length(): void
    {
        $this->quarantine(3);
        Carbon::setTestNow(Carbon::now()->addSeconds(3601));

        self::assertSame(Action::Allow, $this->submit()->action);
    }

    #[Test]
    public function a_repeat_ban_doubles(): void
    {
        $this->quarantine(3);
        Carbon::setTestNow(Carbon::now()->addSeconds(3601));
        $this->quarantine(3);

        self::assertSame(7200, $this->submit()->findings[0]->evidence['seconds_left']);

        Carbon::setTestNow(Carbon::now()->addSeconds(7201));
        $this->quarantine(3);

        self::assertSame(14400, $this->submit()->findings[0]->evidence['seconds_left']);
    }

    #[Test]
    public function ban_length_is_capped(): void
    {
        config()->set('form-shield.bans.max_seconds', 5000);

        $this->quarantine(3);
        Carbon::setTestNow(Carbon::now()->addSeconds(3601));
        $this->quarantine(3);

        self::assertSame(5000, $this->submit()->findings[0]->evidence['seconds_left']);
    }

    #[Test]
    public function the_config_rule_applies_when_the_policy_sets_none(): void
    {
        config()->set('form-shield.profiles.newsletter', []);
        config()->set('form-shield.bans.after', 2);
        config()->set('form-shield.bans.window_seconds', 600);

        $this->submit(spam: true, profile: 'newsletter');
        $this->submit(spam: true, profile: 'newsletter');

        self::assertSame(Action::Ban, $this->submit(profile: 'newsletter')->action);
    }

    #[Test]
    public function there_are_no_bans_by_default(): void
    {
        config()->set('form-shield.profiles.newsletter', []);

        for ($i = 0; $i < 6; $i++) {
            $this->submit(spam: true, profile: 'newsletter');
        }

        self::assertSame(Action::Allow, $this->submit(profile: 'newsletter')->action);
    }

    #[Test]
    public function a_network_is_banned_only_when_enabled(): void
    {
        $this->quarantine(1, '198.51.100.1');
        $this->quarantine(1, '198.51.100.2');
        $this->quarantine(1, '198.51.100.3');

        self::assertSame(Action::Allow, $this->submit('198.51.100.4')->action);

        config()->set('form-shield.bans.network', true);
        $this->quarantine(1, '198.51.100.1');
        $this->quarantine(1, '198.51.100.2');
        $this->quarantine(1, '198.51.100.3');

        self::assertSame(Action::Ban, $this->submit('198.51.100.4')->action);
        self::assertSame(Action::Allow, $this->submit('203.0.113.4')->action);
    }

    #[Test]
    public function an_allowlisted_ip_is_never_banned(): void
    {
        config()->set('form-shield.rate_limits.allowlist', ['198.51.100.7']);

        $this->quarantine(5);

        self::assertSame(Action::Quarantine, $this->submit(spam: true)->action);
    }

    #[Test]
    public function a_ban_returns_the_normal_response(): void
    {
        Route::post('/contact', static fn (Request $request) => response()->json(['ok' => true, 'verdict' => $request->spamVerdict()?->action->value]))
            ->middleware('form-shield:contact');

        $this->quarantine(3);

        $this->withHeader('User-Agent', 'Mozilla/5.0')
            ->postJson('/contact', $this->humanPayload(profile: 'contact'), ['REMOTE_ADDR' => '198.51.100.7'])
            ->assertOk()
            ->assertJsonPath('verdict', 'ban');
    }

    #[Test]
    public function a_banned_sender_is_capped_like_anyone(): void
    {
        config()->set('form-shield.rate_limits.per_ip_per_day', 4);
        Route::post('/contact', static fn (Request $request) => response()->json(['verdict' => $request->spamVerdict()?->action->value]))
            ->middleware('form-shield:contact');

        $this->quarantine(3);

        // The fourth attempt of the day is the last under the cap: banned, answered normally.
        $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.7'])
            ->postJson('/contact', $this->humanPayload(profile: 'contact'))
            ->assertOk()
            ->assertJsonPath('verdict', 'ban');

        // Over the cap, a banned sender gets the 429 anyone would: no ban oracle.
        $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.7'])
            ->postJson('/contact', $this->humanPayload(['message' => 'Another one.'], profile: 'contact'))
            ->assertStatus(429);
    }

    #[Test]
    public function a_banned_sender_is_capped_without_the_middleware_too(): void
    {
        config()->set('form-shield.rate_limits.per_ip_per_day', 4);

        $this->quarantine(3);

        self::assertSame(Action::Ban, $this->submit()->action);
        self::assertTrue($this->submit()->isRateLimited);
    }

    #[Test]
    public function ban_verdicts_are_not_logged(): void
    {
        (require __DIR__.'/../../database/migrations/create_form_shield_submissions_table.php.stub')->up();
        config()->set('form-shield.store.auto', true);

        $this->quarantine(3);
        $rows = ShieldSubmission::query()->count();

        self::assertSame(Action::Ban, $this->submit()->action);
        self::assertSame(Action::Ban, $this->submit()->action);
        self::assertSame($rows, ShieldSubmission::query()->count());
    }

    #[Test]
    public function the_global_form_cap_limits_all_senders(): void
    {
        config()->set('form-shield.rate_limits.per_form_per_minute', 3);

        self::assertTrue($this->submit('198.51.100.1')->passes());
        self::assertTrue($this->submit('198.51.100.2')->passes());
        self::assertTrue($this->submit('203.0.113.3')->passes());

        $verdict = $this->submit('192.0.2.4');
        self::assertTrue($verdict->isRateLimited);
        self::assertGreaterThan(0, $verdict->retryAfter);

        // A rejected request isn't counted, and another form has its own count.
        config()->set('form-shield.profiles.other', []);
        self::assertTrue($this->submit('192.0.2.5', profile: 'other')->passes());

        Carbon::setTestNow(Carbon::now()->addSeconds(61));
        self::assertTrue($this->submit('192.0.2.4')->passes());
    }

    #[Test]
    public function the_form_cap_skips_allowlisted_ips(): void
    {
        config()->set('form-shield.rate_limits.per_form_per_minute', 1);
        config()->set('form-shield.rate_limits.allowlist', ['198.51.100.7']);

        for ($i = 0; $i < 3; $i++) {
            self::assertTrue($this->submit()->passes());
        }

        self::assertTrue($this->submit('203.0.113.1')->passes());
        self::assertTrue($this->submit('203.0.113.2')->isRateLimited);
    }
}

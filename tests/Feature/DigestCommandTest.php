<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Http\Client\Request;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Str;
use Itxshakil\FormShield\Notifications\QuarantineDigest;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\Fixtures\Inquiry;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;

final class DigestCommandTest extends TestCase
{
    use CreatesTables;

    protected function setUp(): void
    {
        parent::setUp();

        $this->createTables();
        Notification::fake();
        config()->set('form-shield.digest.to', ['owner@example.com']);
    }

    private function store(Verdict $verdict, ?Carbon $at = null): Inquiry
    {
        $inquiry = Inquiry::createWithVerdict([], $verdict);

        if ($at !== null) {
            $inquiry->forceFill(['created_at' => $at])->save();
        }

        return $inquiry;
    }

    private function digest(array $options = []): int
    {
        return Artisan::call('form-shield:digest', ['model' => Inquiry::class, ...$options]);
    }

    private function sent(): QuarantineDigest
    {
        $digest = null;

        Notification::assertSentOnDemand(QuarantineDigest::class, function (QuarantineDigest $notification, array $channels, AnonymousNotifiable $notifiable) use (&$digest): bool {
            $digest = $notification;

            return $notifiable->routes['mail'] === ['owner@example.com'];
        });

        self::assertInstanceOf(QuarantineDigest::class, $digest);

        return $digest;
    }

    #[Test]
    public function a_signal_in_report_mode_is_not_counted_as_a_quarantine_signal(): void
    {
        $this->store(Verdict::flagged('score', ['no_js' => 4, 'would_busy_network' => 2], 4));

        self::assertSame(0, $this->digest());
        self::assertSame(['no_js' => 1], $this->sent()->signals);
    }

    #[Test]
    public function it_summarises_the_last_day_of_unreviewed_quarantine(): void
    {
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'busy_network' => 2], 4));
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'duplicate' => 3], 5));
        $this->store(Verdict::flagged('honeypot'));
        $this->store(Verdict::clean(['no_js' => 2], 2));

        // Old, and already reviewed: neither is new to anyone.
        $this->store(Verdict::flagged('honeypot'), Carbon::now()->subDays(2));
        $this->store(Verdict::flagged('too_fast'))->markAsSpam('admin');

        self::assertSame(0, $this->digest());

        $digest = $this->sent();
        self::assertSame(3, $digest->quarantined);
        self::assertSame(4, $digest->waiting);
        self::assertSame(['score' => 2, 'honeypot' => 1], $digest->reasons);
        self::assertSame(['no_js' => 2, 'busy_network' => 1, 'duplicate' => 1], $digest->signals);
    }

    #[Test]
    public function the_mail_reads_well(): void
    {
        config()->set('app.name', 'Acme');
        config()->set('form-shield.digest.review_url', 'https://acme.test/admin/quarantine');
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'busy_network' => 2], 4));

        $this->digest();

        $mail = $this->sent()->toMail(null);
        self::assertSame('Acme: 1 submission quarantined', $mail->subject);
        self::assertSame('Form Shield quarantined 1 submission in the last day.', $mail->introLines[0]);
        self::assertContains('- score (several soft signals together): 1', array_map(strval(...), $mail->introLines));
        self::assertSame('https://acme.test/admin/quarantine', $mail->actionUrl);
    }

    #[Test]
    public function several_reasons_render_as_one_list(): void
    {
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'busy_network' => 2], 4));
        $this->store(Verdict::flagged('honeypot'));

        $this->digest();

        $html = (string) $this->sent()->toMail(null)->render();
        self::assertSame(1, substr_count($html, '<ul'));
        self::assertSame(2, substr_count($html, '<li'));
    }

    #[Test]
    public function nothing_is_sent_when_nothing_was_quarantined(): void
    {
        $this->store(Verdict::clean());

        self::assertSame(0, $this->digest());
        Notification::assertNothingSent();
    }

    #[Test]
    public function it_needs_a_recipient(): void
    {
        config()->set('form-shield.digest.to', []);
        $this->store(Verdict::flagged('honeypot'));

        self::assertSame(1, $this->digest());
        self::assertStringContainsString('FORM_SHIELD_DIGEST_TO', Artisan::output());
        Notification::assertNothingSent();
    }

    #[Test]
    public function to_overrides_the_configured_recipients(): void
    {
        $this->store(Verdict::flagged('honeypot'));

        $this->digest(['--to' => ['ops@example.com']]);

        Notification::assertSentOnDemand(QuarantineDigest::class, static fn ($n, $c, AnonymousNotifiable $notifiable): bool => $notifiable->routes['mail'] === ['ops@example.com']);
    }

    #[Test]
    public function a_dry_run_prints_instead_of_sending(): void
    {
        config()->set('form-shield.digest.to', []);
        $this->store(Verdict::flagged('honeypot'));

        self::assertSame(0, $this->digest(['--dry-run' => true]));
        self::assertStringContainsString('honeypot (filled with the shield script off): 1', Artisan::output());
        Notification::assertNothingSent();
    }

    #[Test]
    public function slack_digest_is_sent(): void
    {
        Http::fake();
        config()->set('form-shield.digest.slack_webhook_url', 'https://hooks.slack.test/T0/B0/x');
        config()->set('form-shield.digest.review_url', 'https://acme.test/admin/quarantine');
        $this->store(Verdict::flagged('honeypot'));

        self::assertSame(0, $this->digest(['--channel' => ['slack']]));

        Http::assertSentCount(1);
        Http::assertSent(static function (Request $request): bool {
            $blocks = $request['blocks'];

            return $request->url() === 'https://hooks.slack.test/T0/B0/x'
                && is_array($blocks)
                && $blocks[0]['type'] === 'header'
                && str_contains(json_encode($blocks, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), 'honeypot')
                && str_contains(json_encode($blocks, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), 'https://acme.test/admin/quarantine');
        });
        Notification::assertNothingSent();
    }

    #[Test]
    public function webhook_digest_posts_json(): void
    {
        $this->freezeTime();
        Http::fake();
        config()->set('form-shield.digest.webhook_url', 'https://ops.test/hooks/form-shield');
        config()->set('form-shield.digest.review_url', 'https://acme.test/admin/quarantine');
        $this->store(Verdict::flagged('score', ['no_js' => 4], 4));
        $this->store(Verdict::flagged('honeypot'));

        self::assertSame(0, $this->digest(['--channel' => ['webhook']]));

        Http::assertSent(static fn (Request $request): bool => $request->url() === 'https://ops.test/hooks/form-shield'
            && $request->isJson()
            && Str::isUuid($request->data()['id'] ?? null)
            && $request->data() === [
                'id' => $request->data()['id'],
                'sent_at' => now()->utc()->toIso8601ZuluString(),
                'quarantined' => 2,
                'waiting' => 2,
                'hours' => 24,
                'reasons' => ['score' => 1, 'honeypot' => 1],
                'signals' => ['no_js' => 1],
                'would_have' => [],
                'threats' => [],
                'review_url' => 'https://acme.test/admin/quarantine',
            ]);
    }

    #[Test]
    public function webhook_is_signed(): void
    {
        $this->freezeTime();
        Http::fake();
        config()->set('form-shield.digest.webhook_url', 'https://ops.test/hooks/form-shield');
        config()->set('form-shield.digest.webhook_secret', 's3cret');
        $this->store(Verdict::flagged('honeypot'));

        $this->digest(['--channel' => ['webhook']]);

        // The timestamp is signed with the body, so a captured request can't be replayed later as new.
        Http::assertSent(static fn (Request $request): bool => $request->header('X-Form-Shield-Timestamp') === [(string) now()->getTimestamp()]
            && $request->header('X-Form-Shield-Signature') === ['sha256='.hash_hmac('sha256', now()->getTimestamp().'.'.$request->body(), 's3cret')]);
    }

    #[Test]
    public function each_webhook_has_its_own_id(): void
    {
        Http::fake();
        config()->set('form-shield.digest.webhook_url', 'https://ops.test/hooks/form-shield');
        $this->store(Verdict::flagged('honeypot'));

        $this->digest(['--channel' => ['webhook']]);
        $this->digest(['--channel' => ['webhook']]);

        $ids = Http::recorded()->map(static fn (array $pair): mixed => $pair[0]->data()['id'] ?? null)->all();
        self::assertCount(2, array_unique($ids));
    }

    #[Test]
    public function an_unsigned_webhook_has_no_signature_header(): void
    {
        Http::fake();
        config()->set('form-shield.digest.webhook_url', 'https://ops.test/hooks/form-shield');
        $this->store(Verdict::flagged('honeypot'));

        $this->digest(['--channel' => ['webhook']]);

        Http::assertSent(static fn (Request $request): bool => ! $request->hasHeader('X-Form-Shield-Signature'));
    }

    #[Test]
    public function webhook_payload_has_no_personal_data(): void
    {
        Http::fake();
        config()->set('form-shield.digest.webhook_url', 'https://ops.test/hooks/form-shield');
        config()->set('form-shield.digest.slack_webhook_url', 'https://hooks.slack.test/T0/B0/x');
        Inquiry::createWithVerdict(['name' => 'Jane Doe', 'email' => 'jane@example.com', 'message' => 'Buy cheap pills at pills.example'], Verdict::flagged('honeypot'));

        $this->digest(['--channel' => ['webhook', 'slack']]);

        Http::assertSentCount(2);
        Http::assertSent(static function (Request $request): bool {
            foreach (['Jane', 'jane@example.com', 'pills'] as $personal) {
                if (str_contains($request->body(), $personal)) {
                    return false;
                }
            }

            return true;
        });
    }

    #[Test]
    public function a_channel_without_its_url_fails_loudly(): void
    {
        Http::fake();
        $this->store(Verdict::flagged('honeypot'));

        self::assertSame(1, $this->digest(['--channel' => ['slack']]));
        self::assertStringContainsString('slack_webhook_url', Artisan::output());
        Http::assertNothingSent();
    }

    #[Test]
    public function a_failing_endpoint_fails_the_command_but_the_other_channels_still_go(): void
    {
        Http::fake(['https://ops.test/*' => Http::response('nope', 500)]);
        config()->set('form-shield.digest.webhook_url', 'https://ops.test/hooks/form-shield');
        $this->store(Verdict::flagged('honeypot'));

        self::assertSame(1, $this->digest(['--channel' => ['webhook', 'mail']]));
        self::assertStringContainsString('webhook', Artisan::output());
        $this->sent();
    }

    #[Test]
    public function an_unknown_channel_is_rejected(): void
    {
        $this->store(Verdict::flagged('honeypot'));

        self::assertSame(1, $this->digest(['--channel' => ['pager']]));
        self::assertStringContainsString('pager', Artisan::output());
    }

    #[Test]
    public function the_doctor_lists_the_digest_channels_as_outbound(): void
    {
        Artisan::call('form-shield:doctor');
        self::assertStringNotContainsString('digest', Artisan::output());

        config()->set('form-shield.digest.slack_webhook_url', 'https://hooks.slack.test/T0/B0/x');
        config()->set('form-shield.digest.webhook_url', 'https://ops.test/hooks/form-shield');
        Artisan::call('form-shield:doctor');
        $output = Artisan::output();
        self::assertMatchesRegularExpression('/Outbound \[digest Slack\] \.+ WARN/', $output);
        self::assertMatchesRegularExpression('/Outbound \[digest webhook\] \.+ WARN/', $output);

        config()->set('form-shield.digest.slack_reason', 'Tell the team channel what was held.');
        config()->set('form-shield.digest.webhook_reason', 'Feed the ops dashboard.');
        Artisan::call('form-shield:doctor');
        $output = Artisan::output();
        self::assertMatchesRegularExpression('/Outbound \[digest Slack\] \.+ OK/', $output);
        self::assertMatchesRegularExpression('/Outbound \[digest webhook\] \.+ OK/', $output);
    }
}

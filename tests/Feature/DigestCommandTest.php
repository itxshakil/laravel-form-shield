<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Notification;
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
}

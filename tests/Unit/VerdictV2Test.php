<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Itxshakil\FormShield\Actor;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Enums\VerdictStatus;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class VerdictV2Test extends TestCase
{
    #[Test]
    public function a_quarantined_verdict_shims_to_is_spam(): void
    {
        $v = Verdict::make(Action::Quarantine, Actor::unknown(), [
            new Finding('no_js', 2, false, [], 'enforce'),
            new Finding('busy_network', 2, false, [], 'enforce'),
        ], 'contact');

        self::assertTrue($v->isSpam);
        self::assertSame('score', $v->reason);
        self::assertSame(['no_js' => 2, 'busy_network' => 2], $v->signals);
        self::assertSame(4, $v->score);
        self::assertSame(VerdictStatus::Spam, $v->status);
        self::assertFalse($v->passes());
        self::assertSame(1.0, $v->confidence);
    }

    #[Test]
    public function a_hard_verdict_keeps_its_soft_findings(): void
    {
        $v = Verdict::make(Action::Quarantine, Actor::human(), [
            new Finding('honeypot', 0, true, ['field' => 'website'], 'enforce'),
            new Finding('no_js', 2, false, [], 'enforce'),
        ], 'contact');

        self::assertSame('honeypot', $v->reason);
        self::assertTrue($v->isHardFlag());
        self::assertSame(['no_js' => 2], $v->signals);
        self::assertSame(2, $v->score);
        self::assertSame(1.0, $v->confidence);
        self::assertCount(2, $v->findings);
    }

    #[Test]
    public function report_mode_findings_do_not_count_toward_the_score(): void
    {
        $v = Verdict::make(Action::Allow, Actor::human(), [
            new Finding('no_js', 2, false, [], 'enforce'),
            new Finding('duplicate', 3, false, [], 'report'),
        ], 'contact', threshold: 4);

        self::assertSame(2, $v->score);
        self::assertSame(['no_js' => 2], $v->signals);
        self::assertSame(0.5, $v->confidence);
        self::assertTrue($v->passes());
        self::assertNull($v->reason);
    }

    #[Test]
    public function an_allow_with_no_findings_has_zero_confidence(): void
    {
        $v = Verdict::make(Action::Allow, Actor::human(), [], 'contact');

        self::assertSame(0.0, $v->confidence);
        self::assertSame(VerdictStatus::Clean, $v->status);
    }

    #[Test]
    public function a_challenge_does_not_pass_and_is_not_spam(): void
    {
        $v = Verdict::make(Action::Challenge, Actor::unknown(), [new Finding('no_js', 2, false, [], 'enforce')], 'contact');

        self::assertFalse($v->passes());
        self::assertFalse($v->isSpam);
        self::assertFalse($v->isExpired);
        self::assertFalse($v->isRateLimited);
    }

    #[Test]
    public function ban_is_spam_and_expired_and_rate_limited_shim_their_flags(): void
    {
        $ban = Verdict::make(Action::Ban, Actor::agent('x'), [new Finding('honeypot', 0, true, [], 'enforce')], 'default');
        $expired = Verdict::make(Action::Expired, Actor::unknown(), [], 'default');
        $limited = Verdict::make(Action::RateLimited, Actor::unknown(), [], 'default', 30);

        self::assertTrue($ban->isSpam);
        self::assertTrue($expired->isExpired);
        self::assertSame('expired', $expired->reason);
        self::assertTrue($limited->isRateLimited);
        self::assertSame(30, $limited->retryAfter);
        self::assertSame('rate_limited', $limited->reason);
    }

    #[Test]
    public function campaign_and_threat_are_carried_and_serialized(): void
    {
        $v = Verdict::make(Action::Allow, Actor::human(), [], 'contact', campaign: 'c1', threat: 't1');
        $array = $v->toArray();

        self::assertSame('c1', $v->campaign);
        self::assertSame('t1', $v->threat);
        self::assertSame('allow', $array['action']);
        self::assertSame('human', $array['actor']);
        self::assertSame([], $array['findings']);
        self::assertSame('c1', $array['campaign']);
    }

    #[Test]
    public function to_attributes_is_unchanged_by_the_new_fields(): void
    {
        $v = Verdict::make(Action::Quarantine, Actor::unknown(), [new Finding('no_js', 2, false, [], 'enforce')], 'contact');

        self::assertSame(['is_spam', 'spam_reason', 'spam_score', 'spam_signals', 'spam_source'], array_keys($v->toAttributes()));
    }

    #[Test]
    public function actor_strings(): void
    {
        self::assertSame('agent:chatgpt.com', (string) Actor::agent('chatgpt.com'));
        self::assertSame('human', (string) Actor::human());
        self::assertSame('unknown', (string) Actor::unknown());
        self::assertSame('agent', Actor::agent('x')->kind);
        self::assertSame('x', Actor::agent('x')->identity);
        self::assertNull(Actor::human()->identity);
    }
}

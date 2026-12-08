<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Itxshakil\FormShield\Contracts\DeferredSignal;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Enums\Reason;
use Itxshakil\FormShield\Events\SubmissionInspected;
use Itxshakil\FormShield\Events\SubmissionQuarantined;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\Fixtures\ScopedUser;
use Itxshakil\FormShield\Tests\Fixtures\User;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Token;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;

final class InspectorTest extends TestCase
{
    use CreatesTables;

    protected function setUp(): void
    {
        parent::setUp();

        $this->createTables();
        config()->set('form-shield.exemption.enabled', true);
    }

    /** @param array<string, mixed> $data */
    private function inspect(array $data, string $profile = 'default', ?string $userAgent = 'Mozilla/5.0', ?string $ip = '198.51.100.7'): Verdict
    {
        return FormShield::inspect(Submission::fromArray($data, $ip, $userAgent), $profile);
    }

    #[Test]
    public function a_human_submission_is_clean(): void
    {
        $verdict = $this->inspect($this->humanPayload());

        self::assertTrue($verdict->passes());
        self::assertSame(0, $verdict->score);
        self::assertSame([], $verdict->signals);
    }

    #[Test]
    public function a_filled_honeypot_is_a_hard_flag(): void
    {
        $verdict = $this->inspect($this->humanPayload(['form_reference' => '555-0100', '_fs_js' => '']));

        self::assertTrue($verdict->isSpam);
        self::assertSame('honeypot', $verdict->reason);
    }

    #[Test]
    public function an_autofilled_honeypot_from_a_scripted_browser_is_not_dropped(): void
    {
        // A person's password manager copied their email into the honeypot,
        // but the shield script ran and the timing passed.
        $verdict = $this->inspect($this->humanPayload(['form_reference' => 'jane@example.com']));

        self::assertTrue($verdict->passes());
        self::assertSame(['honeypot_with_js' => 3], $verdict->signals);
    }

    #[Test]
    public function a_scripted_honeypot_fill_plus_one_more_signal_is_quarantined(): void
    {
        $verdict = $this->inspect($this->humanPayload(['form_reference' => 'jane@example.com']), userAgent: null);

        self::assertTrue($verdict->isSpam);
        self::assertSame('score', $verdict->reason);
        self::assertSame(['honeypot_with_js' => 3, 'no_user_agent' => 2], $verdict->signals);
    }

    #[Test]
    public function honeypot_with_js_can_be_switched_off(): void
    {
        config()->set('form-shield.signals.honeypot_with_js.enabled', false);

        $verdict = $this->inspect($this->humanPayload(['form_reference' => 'jane@example.com']));

        self::assertTrue($verdict->passes());
        self::assertSame([], $verdict->signals);
    }

    #[Test]
    public function a_honeypot_with_a_forged_marker_stays_hard(): void
    {
        self::assertSame('honeypot', $this->inspect($this->humanPayload(['form_reference' => 'x', '_fs_js' => 'forged']))->reason);
    }

    #[Test]
    public function a_scripted_honeypot_fill_still_goes_through_the_timing_checks(): void
    {
        self::assertSame('too_fast', $this->inspect($this->humanPayload(['form_reference' => 'x'], secondsAgo: 1))->reason);
    }

    #[Test]
    public function the_scripted_honeypot_weight_falls_back_when_a_published_config_lacks_it(): void
    {
        config()->set('form-shield.weights', ['no_js' => 2]);

        self::assertSame(['honeypot_with_js' => 3], $this->inspect($this->humanPayload(['form_reference' => 'x']))->signals);
    }

    #[Test]
    public function a_known_sender_whose_password_manager_fills_the_honeypot_is_exempt(): void
    {
        User::query()->create(['email' => 'customer@example.com']);

        $verdict = $this->inspect($this->humanPayload(['email' => 'customer@example.com', 'form_reference' => 'customer@example.com']));

        self::assertTrue($verdict->passes());
        self::assertSame(['known_sender' => 0], $verdict->signals);
    }

    #[Test]
    public function an_array_in_the_honeypot_still_counts_as_filled(): void
    {
        self::assertSame('honeypot', $this->inspect($this->humanPayload(['form_reference' => ['x'], '_fs_js' => '']))->reason);
    }

    #[Test]
    public function a_missing_or_forged_token_is_a_hard_flag(): void
    {
        $payload = $this->humanPayload();
        unset($payload['_fs_started']);

        self::assertSame('no_token', $this->inspect($payload)->reason);
        self::assertSame('no_token', $this->inspect($this->humanPayload(['_fs_started' => (string) time()]))->reason);
    }

    #[Test]
    public function a_token_minted_for_another_profile_is_a_hard_flag(): void
    {
        $payload = $this->humanPayload(['_fs_started' => $this->formShieldFields(profile: 'booking')['_fs_started']]);

        self::assertSame('no_token', $this->inspect($payload)->reason);
    }

    #[Test]
    public function a_token_for_a_named_profile_passes_that_profile(): void
    {
        config(['form-shield.profiles.booking' => []]);

        self::assertTrue($this->inspect($this->humanPayload($this->formShieldFields(profile: 'booking')), 'booking')->passes());
    }

    #[Test]
    public function a_token_signed_with_a_rotated_away_key_is_a_hard_no_token(): void
    {
        $payload = $this->humanPayload();

        config(['app.key' => 'base64:'.base64_encode(str_repeat('z', 32))]);

        $verdict = $this->inspect($payload);

        self::assertSame(Action::Quarantine, $verdict->action);
        self::assertSame('no_token', $verdict->reason);
    }

    #[Test]
    public function a_forged_key_fingerprint_with_a_swapped_profile_is_quarantined_not_expired(): void
    {
        config(['form-shield.profiles.booking' => []]);
        $payload = $this->humanPayload();
        $parts = explode('.', $payload['_fs_started']);
        $parts[2] = rtrim(strtr(base64_encode('booking'), '+/', '-_'), '=');
        $parts[3] = rtrim(strtr(base64_encode(random_bytes(16)), '+/', '-_'), '=');
        $payload['_fs_started'] = implode('.', $parts);
        $payload['_fs_js'] = Token::marker($payload['_fs_started']);

        $verdict = $this->inspect($payload, 'booking');

        self::assertSame(Action::Quarantine, $verdict->action);
        self::assertSame('no_token', $verdict->reason);
        self::assertFalse($this->app->make(\Itxshakil\FormShield\FormShield::class)->isExpired(
            Request::create('/', 'POST', $payload),
            'booking',
        ));
    }

    #[Test]
    public function a_raw_non_v2_value_in_the_js_field_counts_only_during_the_legacy_window(): void
    {
        $policy = FormShield::profile();
        $copied = Submission::fromArray(['_fs_started' => 'not-a-v2-token', '_fs_js' => 'not-a-v2-token']);

        config(['form-shield.tokens.legacy_until' => null]);
        self::assertFalse(FormShield::profile()->scriptRan($copied));

        config(['form-shield.tokens.legacy_until' => now()->subSecond()->getTimestamp()]);
        self::assertFalse(FormShield::profile()->scriptRan($copied));

        config(['form-shield.tokens.legacy_until' => now()->addHour()->getTimestamp()]);
        self::assertTrue(FormShield::profile()->scriptRan($copied));
        self::assertInstanceOf(Profile::class, $policy);
    }

    #[Test]
    public function a_legacy_token_copied_into_the_js_field_counts_as_the_script_running(): void
    {
        config(['form-shield.tokens.legacy_until' => now()->addHour()->getTimestamp()]);
        $legacy = encrypt((string) now()->subSeconds(30)->getTimestamp(), false);
        $payload = $this->humanPayload(['_fs_started' => $legacy, '_fs_js' => $legacy]);

        $verdict = $this->inspect($payload);

        self::assertTrue($verdict->passes());
        self::assertArrayNotHasKey('no_js', $verdict->signals);
    }

    #[Test]
    public function the_raw_token_in_the_js_field_does_not_count_as_the_script_running(): void
    {
        $payload = $this->humanPayload();
        $payload['_fs_js'] = $payload['_fs_started'];

        self::assertSame(['no_js' => 2], $this->inspect($payload)->signals);
    }

    #[Test]
    public function a_submission_faster_than_min_seconds_is_a_hard_flag(): void
    {
        self::assertSame('too_fast', $this->inspect($this->humanPayload(secondsAgo: 1))->reason);
    }

    #[Test]
    public function a_form_open_past_max_age_is_expired_not_spam(): void
    {
        $verdict = $this->inspect($this->humanPayload(secondsAgo: 43201));

        self::assertTrue($verdict->isExpired);
        self::assertFalse($verdict->isSpam);
    }

    #[Test]
    public function soft_signals_accumulate_until_the_threshold(): void
    {
        // no_js (2) alone: under the threshold of 4.
        $verdict = $this->inspect($this->humanPayload(['_fs_js' => '']));
        self::assertFalse($verdict->isSpam);
        self::assertSame(['no_js' => 2], $verdict->signals);

        // no_js (2) + url_in_name (3) = 5.
        $verdict = $this->inspect($this->humanPayload(['_fs_js' => '', 'name' => 'Visit www.cheap-pills.test', 'message' => 'A second, different message.']));
        self::assertTrue($verdict->isSpam);
        self::assertSame(Reason::Score->value, $verdict->reason);
        self::assertSame(Reason::Score, $verdict->knownReason());
        self::assertSame(5, $verdict->score);
        self::assertSame(['no_js' => 2, 'url_in_name' => 3], $verdict->signals);
    }

    #[Test]
    public function no_single_default_weight_reaches_the_threshold(): void
    {
        $profile = FormShield::profile();

        foreach ($profile->weights() as $signal => $weight) {
            self::assertLessThan($profile->threshold(), $weight, "Signal [{$signal}] can quarantine on its own.");
        }
    }

    #[Test]
    public function the_same_message_twice_fires_duplicate(): void
    {
        self::assertArrayNotHasKey('duplicate', $this->inspect($this->humanPayload())->signals);
        self::assertSame(['duplicate' => 3], $this->inspect($this->humanPayload())->signals);
    }

    #[Test]
    public function disposable_domains_and_their_subdomains_fire(): void
    {
        self::assertArrayHasKey('disposable_email', $this->inspect($this->humanPayload(['email' => 'x@mailinator.com']))->signals);
        self::assertArrayHasKey('disposable_email', $this->inspect($this->humanPayload(['email' => 'x@eu.mailinator.com', 'message' => 'Another message entirely here.']))->signals);
    }

    #[Test]
    public function disposable_domains_can_come_from_a_file(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'fs');
        file_put_contents($file, "# comment\nburner.test\n\n");
        config()->set('form-shield.disposable_domains_file', $file);

        self::assertArrayHasKey('disposable_email', $this->inspect($this->humanPayload(['email' => 'a@burner.test']))->signals);

        unlink($file);
    }

    #[Test]
    public function the_mx_lookup_is_skipped_once_the_verdict_is_decided(): void
    {
        config()->set('form-shield.signals.no_mx.options.inline', true);
        $this->mx->deadDomains = ['nowhere.test'];

        // Under threshold: lookup runs and fires.
        $verdict = $this->inspect($this->humanPayload(['email' => 'a@nowhere.test']));
        self::assertSame(['no_mx' => 2], $verdict->signals);
        self::assertSame(['nowhere.test'], $this->mx->lookups);

        // Already over threshold (no_js 2 + url_in_name 3): no lookup.
        $this->mx->lookups = [];
        $this->inspect($this->humanPayload(['email' => 'b@other.test', '_fs_js' => '', 'name' => 'http://spam.test']));
        self::assertSame([], $this->mx->lookups);
    }

    #[Test]
    public function mx_results_are_cached_per_domain(): void
    {
        config()->set('form-shield.signals.no_mx.options.inline', true);
        $this->inspect($this->humanPayload(['email' => 'a@cached.test']));
        $this->inspect($this->humanPayload(['email' => 'b@cached.test', 'message' => 'A different message so no duplicate.']));

        self::assertSame(['cached.test'], $this->mx->lookups);
    }

    #[Test]
    public function the_dns_check_can_be_disabled(): void
    {
        config()->set('form-shield.email_dns_check', false);
        $this->mx->deadDomains = ['nowhere.test'];

        self::assertSame([], $this->inspect($this->humanPayload(['email' => 'a@nowhere.test']))->signals);
        self::assertSame([], $this->mx->lookups);
    }

    private function latinOnly(): void
    {
        config()->set('form-shield.signals.foreign_script', ['enabled' => true, 'options' => ['scripts' => ['Latin']]]);
    }

    #[Test]
    public function mostly_foreign_script_messages_fire(): void
    {
        config()->set('form-shield.allowed_scripts', ['Latin']);
        $verdict = $this->inspect($this->humanPayload(['message' => 'Привет, купите наши услуги продвижения сайта прямо сейчас']));
        self::assertArrayHasKey('foreign_script', $verdict->signals);

        config()->set('form-shield.allowed_scripts', ['Latin', 'Cyrillic']);
        $verdict = $this->inspect($this->humanPayload(['message' => 'Привет, это другое сообщение о хостинге сайта']));
        self::assertArrayNotHasKey('foreign_script', $verdict->signals);

        config()->set('form-shield.allowed_scripts', null);
        $verdict = $this->inspect($this->humanPayload(['message' => '这是一个关于网站托管的完全不同的消息内容']));
        self::assertArrayNotHasKey('foreign_script', $verdict->signals);
    }

    #[Test]
    public function a_missing_user_agent_fires(): void
    {
        self::assertSame(['no_user_agent' => 2], $this->inspect($this->humanPayload(), userAgent: null)->signals);
    }

    #[Test]
    public function gibberish_in_name_or_message_fires(): void
    {
        self::assertArrayHasKey('gibberish', $this->inspect($this->humanPayload(['name' => 'xKqLmPzRw']))->signals);
    }

    #[Test]
    public function unexpected_fields_fire_only_when_an_allowlist_is_set(): void
    {
        $payload = $this->humanPayload(['website' => 'http://x.test', '_token' => 'abc']);

        self::assertArrayNotHasKey('unexpected_fields', $this->inspect($payload)->signals);

        config()->set('form-shield.allowed_fields', ['name', 'email', 'message']);

        self::assertArrayHasKey('unexpected_fields', $this->inspect($payload)->signals);
        self::assertArrayNotHasKey('unexpected_fields', $this->inspect($this->humanPayload(['_token' => 'abc', 'message' => 'Unique text to avoid dup']))->signals);
    }

    #[Test]
    public function a_known_sender_skips_soft_scoring(): void
    {
        User::query()->create(['email' => 'customer@example.com']);

        $verdict = $this->inspect($this->humanPayload([
            'email' => 'Customer@Example.com',
            '_fs_js' => '',
            'name' => 'www.my-shop.test',
        ]));

        self::assertTrue($verdict->passes());
        self::assertSame(['known_sender' => 0], $verdict->signals);
    }

    #[Test]
    public function a_known_sender_does_not_bypass_hard_signals(): void
    {
        User::query()->create(['email' => 'customer@example.com']);

        $verdict = $this->inspect($this->humanPayload(['email' => 'customer@example.com', 'form_reference' => 'gotcha', '_fs_js' => '']));

        self::assertSame('honeypot', $verdict->reason);
    }

    #[Test]
    public function the_exemption_can_be_disabled(): void
    {
        User::query()->create(['email' => 'customer@example.com']);
        config()->set('form-shield.exemption.enabled', false);

        self::assertSame(['no_js' => 2], $this->inspect($this->humanPayload(['email' => 'customer@example.com', '_fs_js' => '']))->signals);
    }

    #[Test]
    public function profiles_change_threshold_inputs_and_signal_set(): void
    {
        config()->set('form-shield.profiles.booking', [
            'threshold' => 2,
            'inputs' => ['message' => ['remarks']],
            'signals' => ['no_js', 'url_in_name'],
        ]);

        $verdict = $this->inspect($this->humanPayload(['_fs_js' => ''], profile: 'booking'), 'booking');
        self::assertTrue($verdict->isSpam);
        self::assertSame('booking', $verdict->profile);

        // no_user_agent isn't in this profile's signal list.
        $verdict = $this->inspect($this->humanPayload(profile: 'booking'), 'booking', userAgent: null);
        self::assertTrue($verdict->passes());
    }

    #[Test]
    public function custom_soft_signals_carry_their_weight(): void
    {
        FormShield::extend('mentions_crypto', static fn (Submission $s, Profile $p): bool => str_contains(strtolower($p->message($s)), 'crypto'), weight: 3);

        $verdict = $this->inspect($this->humanPayload(['message' => 'Invest in crypto today']));

        self::assertSame(['mentions_crypto' => 3], $verdict->signals);
    }

    #[Test]
    public function custom_hard_signals_flag_on_their_own_and_run_before_the_exemption(): void
    {
        User::query()->create(['email' => 'customer@example.com']);
        FormShield::extendHard('banned_word', static fn (Submission $s): bool => str_contains($s->string('message'), 'viagra'));

        $verdict = $this->inspect($this->humanPayload(['email' => 'customer@example.com', 'message' => 'cheap viagra']));

        self::assertSame('banned_word', $verdict->reason);
    }

    #[Test]
    public function custom_deferred_signals_run_last(): void
    {
        $calls = 0;

        FormShield::extend('slow_lookup', new class($calls) implements DeferredSignal
        {
            public function __construct(private int &$calls) {}

            public function name(): string
            {
                return 'slow_lookup';
            }

            public function fires(Submission $submission, Profile $profile): bool
            {
                $this->calls++;

                return true;
            }
        }, weight: 1);

        FormShield::policy('default')->signal('slow_lookup', options: ['inline' => true]);

        $this->inspect($this->humanPayload(['_fs_js' => '', 'name' => 'http://x.test']));
        self::assertSame(0, $calls);

        $verdict = $this->inspect($this->humanPayload(['message' => 'Fresh message']));
        self::assertSame(1, $calls);
        self::assertSame(['slow_lookup' => 1], $verdict->signals);
    }

    #[Test]
    public function signals_can_be_forgotten(): void
    {
        FormShield::forget('no_user_agent');

        self::assertSame([], $this->inspect($this->humanPayload(), userAgent: null)->signals);
    }

    #[Test]
    public function inspected_and_quarantined_events_are_dispatched(): void
    {
        Event::fake([SubmissionInspected::class, SubmissionQuarantined::class]);

        $this->inspect($this->humanPayload());
        Event::assertDispatchedTimes(SubmissionInspected::class, 1);
        Event::assertNotDispatched(SubmissionQuarantined::class);

        $this->inspect($this->humanPayload(['form_reference' => 'x', '_fs_js' => '']));
        Event::assertDispatched(SubmissionQuarantined::class, static fn (SubmissionQuarantined $e): bool => $e->verdict->reason === 'honeypot');
    }

    #[Test]
    public function events_can_be_disabled(): void
    {
        Event::fake([SubmissionInspected::class, SubmissionQuarantined::class]);
        config()->set('form-shield.events', false);

        $this->inspect($this->humanPayload(['form_reference' => 'x', '_fs_js' => '']));

        Event::assertNotDispatched(SubmissionInspected::class);
        Event::assertNotDispatched(SubmissionQuarantined::class);
    }

    /** @return array<string, mixed> */
    private function tokenlessPayload(): array
    {
        return ['name' => 'Jane Doe', 'email' => 'jane@example.com', 'message' => 'Hello, I would like a quote for hosting my small business website.'];
    }

    #[Test]
    public function a_tokenless_profile_skips_timing_and_no_js(): void
    {
        config()->set('form-shield.profiles.embedded', ['requires_token' => false]);

        $verdict = $this->inspect($this->tokenlessPayload(), 'embedded');

        self::assertTrue($verdict->passes());
        self::assertSame([], $verdict->signals);
    }

    #[Test]
    public function busy_network_fires_from_the_sixth_attempt_by_a_network(): void
    {
        for ($i = 1; $i <= 5; $i++) {
            $verdict = $this->inspect($this->humanPayload(['message' => "Quote request number {$i} for hosting."]), ip: '198.51.100.'.$i);
            self::assertArrayNotHasKey('busy_network', $verdict->signals, "Attempt {$i} is within busy_network_after.");
        }

        $verdict = $this->inspect($this->humanPayload(['message' => 'Quote request number 6 for hosting.']), ip: '198.51.100.6');

        self::assertSame(['busy_network' => 2], $verdict->signals);
        self::assertTrue($verdict->passes(), 'On its own it leaves a submission clean.');

        self::assertSame([], $this->inspect($this->humanPayload(['message' => 'From elsewhere.']), ip: '203.0.113.9')->signals);
    }

    #[Test]
    public function hard_flagged_attempts_count_towards_busy_network(): void
    {
        for ($i = 1; $i <= 5; $i++) {
            self::assertSame('too_fast', $this->inspect($this->humanPayload([], secondsAgo: 1), ip: '198.51.100.'.$i)->reason);
        }

        self::assertArrayHasKey('busy_network', $this->inspect($this->humanPayload(), ip: '198.51.100.99')->signals);
    }

    #[Test]
    public function busy_network_after_can_be_tuned_per_profile(): void
    {
        config()->set('form-shield.profiles.strict', ['busy_network_after' => 1]);

        $this->inspect($this->humanPayload(['message' => 'First message about hosting.'], profile: 'strict'), 'strict', ip: '198.51.100.1');

        self::assertArrayHasKey('busy_network', $this->inspect($this->humanPayload(profile: 'strict'), 'strict', ip: '198.51.100.2')->signals);
    }

    #[Test]
    public function a_bot_network_rotating_addresses_without_script_is_quarantined(): void
    {
        // The flood from issue #7: one /24, six addresses, `Test` / `Test`
        // from a new gmail address each time, no script marker, slow enough
        // to pass min_seconds. gmail has MX records, so `no_mx` stays quiet.
        config()->set('form-shield.email_dns_check', false);

        $verdicts = [];

        for ($i = 1; $i <= 12; $i++) {
            $verdicts[] = $this->inspect($this->humanPayload([
                'name' => 'Test',
                'message' => 'Test',
                'email' => "rotating{$i}@gmail.com",
                '_fs_js' => '',
            ]), ip: '198.51.100.'.(($i % 6) + 1));
        }

        foreach (array_slice($verdicts, 0, 5) as $verdict) {
            self::assertSame(['no_js' => 2], $verdict->signals);
            self::assertTrue($verdict->passes());
        }

        foreach (array_slice($verdicts, 5) as $verdict) {
            self::assertSame(['no_js' => 2, 'busy_network' => 2], $verdict->signals);
            self::assertTrue($verdict->isSpam);
        }
    }

    #[Test]
    public function a_tokenless_profile_still_honours_a_filled_honeypot(): void
    {
        config()->set('form-shield.profiles.embedded', ['requires_token' => false]);

        $verdict = $this->inspect($this->tokenlessPayload() + ['form_reference' => '555-0100'], 'embedded');

        self::assertTrue($verdict->isSpam);
        self::assertSame('honeypot', $verdict->reason);
    }

    #[Test]
    public function the_default_profile_still_requires_a_token(): void
    {
        self::assertSame('no_token', $this->inspect($this->tokenlessPayload())->reason);

        config()->set('form-shield.profiles.embedded', ['requires_token' => false]);

        self::assertSame('no_token', $this->inspect($this->tokenlessPayload())->reason);
    }

    #[Test]
    public function the_exemption_can_ignore_global_scopes(): void
    {
        User::query()->create(['email' => 'customer@example.com']);
        config()->set('form-shield.exemption.model', ScopedUser::class);
        $payload = $this->humanPayload(['email' => 'customer@example.com', '_fs_js' => '']);

        self::assertSame(['no_js' => 2], $this->inspect($payload)->signals);

        config()->set('form-shield.exemption.without_global_scopes', true);

        self::assertSame(['known_sender' => 0], $this->inspect($payload)->signals);
    }

    #[Test]
    public function content_signals_are_off_by_default(): void
    {
        $message = 'See https://a.test https://b.test https://c.test and <a href="https://d.test">this</a>, quality backlinks for you.';

        $verdict = $this->inspect($this->humanPayload(['message' => $message]));

        self::assertSame([], $verdict->signals);
    }

    #[Test]
    public function content_signals_score_when_on(): void
    {
        config()->set('form-shield.content.signals', true);

        $links = $this->inspect($this->humanPayload(['message' => 'See https://a.test https://b.test https://c.test please.']));
        self::assertSame(['excessive_links' => 2], $links->signals);

        $markup = $this->inspect($this->humanPayload(['message' => 'I wrote [url=https://a.test]this[/url] for you.']));
        self::assertSame(['link_markup' => 3], $markup->signals);

        $phrase = $this->inspect($this->humanPayload(['message' => 'We offer Quality Backlinks at a fair price.']));
        self::assertSame(['blocked_phrase' => 3], $phrase->signals);

        $all = $this->inspect($this->humanPayload(['message' => 'Quality backlinks <a href="https://a.test">a</a> https://b.test https://c.test https://d.test']));
        self::assertTrue($all->isSpam);
        self::assertSame(['excessive_links' => 2, 'link_markup' => 3, 'blocked_phrase' => 3], $all->signals);
    }

    #[Test]
    public function a_profile_can_turn_content_signals_on_without_repeating_the_phrases(): void
    {
        config()->set('form-shield.profiles.embedded', ['requires_token' => false, 'content' => ['signals' => true]]);

        $verdict = $this->inspect(['message' => 'We offer quality backlinks at a fair price.'], 'embedded');

        self::assertSame(['blocked_phrase' => 3], $verdict->signals);
    }

    #[Test]
    public function hostile_input_shapes_never_throw(): void
    {
        $verdict = $this->inspect([
            'email' => ['a@b.c'],
            'message' => ['nested' => ['deep']],
            'name' => 12345,
            '_fs_started' => ['x'],
            '_fs_js' => null,
        ]);

        self::assertSame('no_token', $verdict->reason);
    }

    #[Test]
    public function a_clean_decoy_alias_does_not_hide_the_stored_message(): void
    {
        config()->set('form-shield.content.signals', true);

        // The form stores `comments`; the bot adds a clean `message` beside it.
        $verdict = $this->inspect($this->humanPayload([
            'message' => 'Hello, I would like a quote for hosting.',
            'comments' => 'We offer Quality Backlinks at a fair price.',
        ]));

        self::assertArrayHasKey('blocked_phrase', $verdict->signals);
    }

    #[Test]
    public function links_split_across_aliases_still_add_up(): void
    {
        config()->set('form-shield.content.signals', true);

        $verdict = $this->inspect($this->humanPayload([
            'message' => 'See https://a.test and https://b.test please.',
            'comments' => 'Also https://c.test and https://d.test today.',
        ]));

        self::assertArrayHasKey('excessive_links', $verdict->signals);
    }

    #[Test]
    public function a_long_clean_alias_does_not_dilute_a_foreign_script_one(): void
    {
        $this->latinOnly();
        $verdict = $this->inspect($this->humanPayload([
            'message' => str_repeat('Hello, I would like a quote for hosting. ', 5),
            'comments' => 'Привет, купите наши услуги продвижения сайта прямо сейчас',
        ]));

        self::assertArrayHasKey('foreign_script', $verdict->signals);
    }

    #[Test]
    public function a_customer_email_in_a_decoy_alias_does_not_exempt(): void
    {
        User::query()->create(['email' => 'customer@example.com']);

        // The form stores `email_address`; the bot adds a scraped customer `email`.
        $verdict = $this->inspect($this->humanPayload([
            'email' => 'customer@example.com',
            'email_address' => 'bot@spam.test',
            '_fs_js' => '',
        ]), userAgent: null);

        self::assertTrue($verdict->isSpam);
        self::assertArrayNotHasKey('known_sender', $verdict->signals);
    }

    #[Test]
    public function the_same_email_in_two_aliases_still_exempts(): void
    {
        User::query()->create(['email' => 'customer@example.com']);

        $verdict = $this->inspect($this->humanPayload(['email' => 'customer@example.com', 'email_address' => 'Customer@Example.com']));

        self::assertSame(['known_sender' => 0], $verdict->signals);
    }

    #[Test]
    public function a_disposable_address_in_any_alias_fires(): void
    {
        $verdict = $this->inspect($this->humanPayload(['email' => 'jane@example.com', 'email_address' => 'x@mailinator.com']));

        self::assertArrayHasKey('disposable_email', $verdict->signals);
    }

    #[Test]
    public function a_nul_byte_in_the_email_domain_skips_the_dns_lookup(): void
    {
        config()->set('form-shield.signals.no_mx.options.inline', true);
        $verdict = $this->inspect($this->humanPayload(['email' => "a@exa\0mple.com"]));

        self::assertTrue($verdict->passes());
        self::assertSame([], $this->mx->lookups);
    }

    #[Test]
    public function an_overlong_email_domain_skips_the_dns_lookup(): void
    {
        config()->set('form-shield.signals.no_mx.options.inline', true);
        $this->inspect($this->humanPayload(['email' => 'a@'.str_repeat('a', 300).'.test']));

        self::assertSame([], $this->mx->lookups);
    }

    #[Test]
    public function invalid_utf8_does_not_switch_off_the_foreign_script_check(): void
    {
        $this->latinOnly();
        $verdict = $this->inspect($this->humanPayload(['message' => "Привет, купите наши услуги продвижения сайта \xff"]));

        self::assertArrayHasKey('foreign_script', $verdict->signals);
    }

    #[Test]
    public function a_known_sender_is_exempt_only_so_many_times_a_day(): void
    {
        User::query()->create(['email' => 'customer@example.com']);

        foreach (range(1, 3) as $i) {
            $verdict = $this->inspect($this->humanPayload(['email' => 'customer@example.com', 'message' => "Question number {$i} about hosting.", '_fs_js' => '']));
            self::assertSame(['known_sender' => 0], $verdict->signals);
        }

        // A bot replaying a scraped address: scored like anyone else from the 4th.
        $verdict = $this->inspect($this->humanPayload(['email' => 'customer@example.com', 'message' => 'Question number 4 about hosting.', '_fs_js' => '']), userAgent: null);

        self::assertTrue($verdict->isSpam);
        self::assertSame(['no_js' => 2, 'no_user_agent' => 2], $verdict->signals);
    }

    #[Test]
    public function the_exemption_budget_can_be_lifted(): void
    {
        config()->set('form-shield.exemption.max_per_day', null);
        User::query()->create(['email' => 'customer@example.com']);

        foreach (range(1, 5) as $i) {
            $verdict = $this->inspect($this->humanPayload(['email' => 'customer@example.com', 'message' => "Question number {$i} about hosting."]));
            self::assertSame(['known_sender' => 0], $verdict->signals);
        }
    }

    #[Test]
    public function the_exemption_budget_is_per_address(): void
    {
        User::query()->create(['email' => 'one@example.com']);
        User::query()->create(['email' => 'two@example.com']);

        foreach (range(1, 3) as $i) {
            $this->inspect($this->humanPayload(['email' => 'one@example.com', 'message' => "Question number {$i} about hosting."]));
        }

        self::assertSame(['known_sender' => 0], $this->inspect($this->humanPayload(['email' => 'two@example.com']))->signals);
    }
}

<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Cache\Events\KeyWritten;
use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Enums\SignalMode;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Token;
use PHPUnit\Framework\Attributes\Test;

final class PolicyApiTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Policy::flushWarnings();
    }

    private function bot(string $profile = 'default', string $message = 'Hello, I would like a quote for hosting my site.'): Submission
    {
        // No script marker: scores `no_js`.
        return Submission::fromArray(
            $this->humanPayload(['message' => $message], profile: $profile) + [],
            '198.51.100.7',
            'Mozilla/5.0',
        );
    }

    #[Test]
    public function a_code_defined_policy_is_used(): void
    {
        $names = FormShield::fieldNames();
        $payload = $this->humanPayload(profile: 'strict');
        $payload[$names['js']] = '';

        $submit = function (string $message) use ($payload): bool {
            $payload['message'] = $message;

            return FormShield::inspect(Submission::fromArray($payload, '198.51.100.7', 'Mozilla/5.0'), 'strict')->passes();
        };

        self::assertTrue($submit('First enquiry about hosting.'));

        $policy = FormShield::policy('strict')->threshold(1)->signal('no_js', weight: 5, mode: SignalMode::Enforce);

        self::assertSame(1, $policy->threshold());
        self::assertSame(5, FormShield::profile('strict')->weight('no_js'));
        self::assertFalse($submit('Second enquiry about domains.'));

        FormShield::policy('strict')->withoutSignal('no_js');

        self::assertTrue($submit('Third enquiry about email.'));
        self::assertInstanceOf(Profile::class, FormShield::profile('strict'));
    }

    #[Test]
    public function code_overrides_beat_the_config_profile(): void
    {
        config()->set('form-shield.profiles.contact', ['threshold' => 9, 'max_age_seconds' => 100]);

        $policy = FormShield::policy('contact');

        self::assertSame(9, $policy->threshold());

        $policy->threshold(2)->minSeconds(7)->requiresToken(false)->maxAge(50);

        $resolved = FormShield::profile('contact');
        self::assertSame(2, $resolved->threshold());
        self::assertSame(7, $resolved->int('min_seconds'));
        self::assertFalse($resolved->bool('requires_token', true));
        self::assertSame(50, $resolved->int('max_age_seconds'));
    }

    #[Test]
    public function bands_and_ban_rules_are_set_with_getters(): void
    {
        $policy = FormShield::policy('later')->challengeAbove(2)->quarantineAbove(5)->banAfter(3, 600);

        self::assertSame(2, $policy->challengeThreshold());
        self::assertSame(5, $policy->quarantineThreshold());
        self::assertSame(['quarantines' => 3, 'window' => 600], $policy->banRule());
    }

    #[Test]
    public function policy_using_picks_per_request(): void
    {
        FormShield::policy('strict')->threshold(1)->signal('no_js', weight: 5);

        FormShield::policyUsing(static fn (Request $request): string => $request->header('X-Form') === 'strict' ? 'strict' : 'default');

        Route::post('/pick', static fn (Request $request) => response()->json(['profile' => $request->spamVerdict()?->profile]))
            ->middleware('form-shield');

        $this->postJson('/pick', [], ['X-Form' => 'strict'])->assertJson(['profile' => 'strict']);
        $this->postJson('/pick')->assertJson(['profile' => 'default']);

        $request = Request::create('/x', 'POST');
        $request->headers->set('X-Form', 'strict');

        self::assertSame('strict', FormShield::inspect($request)->profile);
        self::assertSame('default', FormShield::inspect(Request::create('/x', 'POST'))->profile);
    }

    #[Test]
    public function an_explicit_profile_beats_policy_using(): void
    {
        FormShield::policyUsing(static fn (): string => 'strict');
        FormShield::policy('strict');
        FormShield::policy('contact');

        $request = Request::create('/x', 'POST');

        self::assertSame('contact', FormShield::inspect($request, 'contact')->profile);
        self::assertSame('strict', FormShield::inspect(Request::create('/x', 'POST'))->profile);
    }

    #[Test]
    public function the_component_mints_for_the_policy_the_resolver_picks(): void
    {
        FormShield::policy('strict');
        FormShield::policyUsing(static fn (Request $request): string => $request->header('X-Form') === 'strict' ? 'strict' : 'default');

        $page = Request::create('/form', 'GET');
        $page->headers->set('X-Form', 'strict');
        $this->app->instance('request', $page);

        preg_match('/name="_fs_started" value="([^"]+)"/', Blade::render('<x-form-shield />'), $match);
        $token = $match[1];

        self::assertSame('strict', base64_decode(strtr(explode('.', $token)[2], '-_', '+/')));

        $this->travel(30)->seconds();
        $post = Request::create('/form', 'POST', $this->humanPayload(['_fs_started' => $token, '_fs_js' => Token::marker($token)]), server: ['REMOTE_ADDR' => '198.51.100.7', 'HTTP_USER_AGENT' => 'Mozilla/5.0']);
        $post->headers->set('X-Form', 'strict');

        $verdict = FormShield::inspect($post);

        self::assertSame('strict', $verdict->profile);
        self::assertTrue($verdict->passes(), json_encode($verdict));
    }

    #[Test]
    public function fields_without_a_profile_mint_for_the_resolved_policy(): void
    {
        FormShield::policy('strict');
        FormShield::policyUsing(static fn (): string => 'strict');

        $token = FormShield::fields()['_fs_started'];

        self::assertSame('strict', base64_decode(strtr(explode('.', $token)[2], '-_', '+/')));
        self::assertSame('default', base64_decode(strtr(explode('.', FormShield::fields('default')['_fs_started'])[2], '-_', '+/')));
    }

    #[Test]
    public function a_resolved_policy_still_accepts_a_token_minted_for_default(): void
    {
        FormShield::policy('strict');
        FormShield::policyUsing(static fn (): string => 'strict');

        $post = Request::create('/form', 'POST', $this->humanPayload(), server: ['REMOTE_ADDR' => '198.51.100.7', 'HTTP_USER_AGENT' => 'Mozilla/5.0']);

        $verdict = FormShield::inspect($post);

        self::assertSame('strict', $verdict->profile);
        self::assertTrue($verdict->passes(), json_encode($verdict));
    }

    #[Test]
    public function an_explicit_policy_accepts_a_default_token_and_labels_it_unbound(): void
    {
        FormShield::policy('contact');

        // A 1.x form, or <x-form-shield /> with no profile, mints for default: any policy accepts it.
        $unbound = FormShield::inspect(Request::create('/form', 'POST', $this->humanPayload(), server: ['REMOTE_ADDR' => '198.51.100.7', 'HTTP_USER_AGENT' => 'Mozilla/5.0']), 'contact');

        self::assertTrue($unbound->passes(), (string) json_encode($unbound));
        $labels = array_values(array_filter($unbound->findings, static fn (Finding $finding): bool => $finding->signal === Finding::UNBOUND_TOKEN));
        self::assertCount(1, $labels);
        self::assertSame(0, $labels[0]->weight);
        self::assertFalse($labels[0]->hard);
        self::assertSame(0, $unbound->toAttributes()['spam_signals'][Finding::UNBOUND_TOKEN] ?? null);

        // A token bound to the policy carries no label, and neither does default on default.
        $bound = FormShield::inspect(Request::create('/form', 'POST', $this->humanPayload(profile: 'contact'), server: ['REMOTE_ADDR' => '198.51.100.8', 'HTTP_USER_AGENT' => 'Mozilla/5.0']), 'contact');
        self::assertNotContains(Finding::UNBOUND_TOKEN, array_map(static fn (Finding $finding): string => $finding->signal, $bound->findings));
        $default = FormShield::inspect(Request::create('/form', 'POST', $this->humanPayload(), server: ['REMOTE_ADDR' => '198.51.100.9', 'HTTP_USER_AGENT' => 'Mozilla/5.0']));
        self::assertNotContains(Finding::UNBOUND_TOKEN, array_map(static fn (Finding $finding): string => $finding->signal, $default->findings));
    }

    #[Test]
    public function an_old_default_token_on_a_named_policy_is_still_expired(): void
    {
        FormShield::policy('contact')->maxAge(600);

        $post = Request::create('/form', 'POST', $this->humanPayload(secondsAgo: 700), server: ['REMOTE_ADDR' => '198.51.100.7', 'HTTP_USER_AGENT' => 'Mozilla/5.0']);

        self::assertSame(Action::Expired, FormShield::inspect($post, 'contact')->action);
    }

    #[Test]
    public function a_token_for_another_named_policy_is_rejected(): void
    {
        FormShield::policy('contact');
        FormShield::policy('newsletter');

        $post = Request::create('/form', 'POST', $this->humanPayload(profile: 'newsletter'), server: ['REMOTE_ADDR' => '198.51.100.7', 'HTTP_USER_AGENT' => 'Mozilla/5.0']);

        self::assertSame('no_token', FormShield::inspect($post, 'contact')->reason);
    }

    #[Test]
    public function the_middleware_accepts_a_default_token_on_a_resolved_policy(): void
    {
        FormShield::policy('strict');
        FormShield::policyUsing(static fn (): string => 'strict');

        Route::post('/resolved', static fn (Request $request) => response()->json(['passes' => $request->spamVerdict()?->passes()]))
            ->middleware('form-shield');

        $this->post('/resolved', $this->humanPayload(), ['User-Agent' => 'Mozilla/5.0'])->assertJson(['passes' => true]);
    }

    #[Test]
    public function cache_keys_carry_the_tenant_prefix(): void
    {
        config()->set('form-shield.rate_limits.per_ip_per_day', 5);
        config()->set('form-shield.tokens.single_use', true);

        $tenant = 'acme';
        FormShield::cachePrefixUsing(static function () use (&$tenant): string {
            return $tenant;
        });

        FormShield::inspect($this->bot());

        $limiter = app(RateLimiter::class);

        $ip = Hasher::ip('198.51.100.7');

        self::assertSame(1, $limiter->attempts('acme:form-shield:day:default:'.$ip));
        self::assertSame(1, $limiter->attempts('acme:form-shield:hour:'.$ip) + 1);
        self::assertSame(0, $limiter->attempts('form-shield:day:default:'.$ip));
        self::assertTrue(Cache::has('acme:form-shield:dup:default:'.hash('xxh128', Hasher::email('jane@example.com')."\0Hello, I would like a quote for hosting my site.")));

        $tenant = 'globex';
        FormShield::inspect($this->bot(message: 'A different enquiry about domain names.'));

        self::assertSame(1, $limiter->attempts('globex:form-shield:day:default:'.$ip));
    }

    #[Test]
    public function no_prefix_leaves_the_keys_as_they_were(): void
    {
        config()->set('form-shield.rate_limits.per_ip_per_day', 5);

        FormShield::inspect($this->bot());

        self::assertSame(1, app(RateLimiter::class)->attempts('form-shield:day:default:'.Hasher::ip('198.51.100.7')));
    }

    #[Test]
    public function no_cache_key_holds_a_raw_address_or_email(): void
    {
        config()->set('form-shield.rate_limits.per_ip_per_day', 5);
        config()->set('form-shield.rate_limits.global_per_ip_per_hour', 5);
        config()->set('form-shield.exemption.max_per_day', 3);
        $keys = [];
        Event::listen(KeyWritten::class, static function (KeyWritten $event) use (&$keys): void {
            $keys[] = $event->key;
        });

        FormShield::inspect($this->bot());
        app(\Itxshakil\FormShield\RateLimiting\SubmissionLimiter::class)->spendExemption($this->bot(), FormShield::profile());

        self::assertNotSame([], $keys);

        foreach ($keys as $key) {
            self::assertStringNotContainsString('198.51.100', $key);
            self::assertStringNotContainsString('jane@example.com', $key);
            self::assertStringNotContainsString(hash('xxh128', 'jane@example.com'), $key);
        }
    }

    #[Test]
    public function the_caps_and_bans_use_the_package_cache_store(): void
    {
        config()->set('cache.stores.shield', ['driver' => 'array']);
        config()->set('form-shield.cache_store', 'shield');
        config()->set('form-shield.rate_limits.per_ip_per_day', 5);
        FormShield::policy('banning')->banAfter(1, 3600);

        FormShield::inspect($this->bot());
        FormShield::inspect(Submission::fromArray(['form_reference' => 'bot'], '198.51.100.7', 'Mozilla/5.0'), 'banning');

        $ip = Hasher::ip('198.51.100.7');

        self::assertSame(1, (new RateLimiter(Cache::store('shield')))->attempts('form-shield:day:default:'.$ip));
        self::assertSame(0, app(RateLimiter::class)->attempts('form-shield:day:default:'.$ip));
        self::assertTrue(Cache::store('shield')->has('form-shield:ban:ip:'.$ip));
        self::assertFalse(Cache::has('form-shield:ban:ip:'.$ip));
    }

    #[Test]
    public function an_undefined_policy_falls_back_to_default_with_a_warning(): void
    {
        Log::spy();

        $first = FormShield::inspect($this->bot('typo'), 'typo');
        FormShield::inspect($this->bot('typo', 'Another message entirely, about domains.'), 'typo');

        self::assertSame('typo', $first->profile);
        self::assertSame(4, FormShield::profile('typo')->threshold());

        Log::shouldHaveReceived('warning')->once();
    }

    #[Test]
    public function a_declared_policy_does_not_warn(): void
    {
        Log::spy();

        FormShield::policy('declared')->threshold(3);
        FormShield::inspect($this->bot('declared'), 'declared');

        Log::shouldNotHaveReceived('warning');
    }

    #[Test]
    public function a_profile_cannot_rename_fields(): void
    {
        config()->set('form-shield.profiles.sneaky', ['fields' => ['honeypot' => 'other_name']]);

        self::assertSame('form_reference', FormShield::profile('sneaky')->field('honeypot'));
    }

    #[Test]
    public function a_one_x_signal_still_gets_a_profile(): void
    {
        FormShield::extend('legacy', new class implements \Itxshakil\FormShield\Contracts\Signal
        {
            public function name(): string
            {
                return 'legacy';
            }

            public function fires(Submission $submission, Profile $profile): bool
            {
                return true;
            }
        }, weight: 9);

        self::assertTrue(FormShield::inspect($this->bot())->isSpam);
    }
}

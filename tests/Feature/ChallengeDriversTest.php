<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Itxshakil\FormShield\Challenges\ChallengeManager;
use Itxshakil\FormShield\Challenges\FriendlyCaptcha;
use Itxshakil\FormShield\Challenges\HCaptcha;
use Itxshakil\FormShield\Challenges\ParkedSubmission;
use Itxshakil\FormShield\Challenges\ProofOfWork;
use Itxshakil\FormShield\Challenges\SolvedChallenges;
use Itxshakil\FormShield\Challenges\Turnstile;
use Itxshakil\FormShield\Contracts\ChallengeDriver;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

final class ChallengeDriversTest extends TestCase
{
    use CreatesTables;

    protected function setUp(): void
    {
        parent::setUp();

        $this->createTables();

        config()->set('form-shield.challenge.turnstile', ['site_key' => 'ts-site', 'secret' => 'ts-secret']);
        config()->set('form-shield.challenge.hcaptcha', ['site_key' => 'hc-site', 'secret' => 'hc-secret']);
        config()->set('form-shield.challenge.friendly_captcha', ['site_key' => 'fc-site', 'secret' => 'fc-secret']);
    }

    /** @return array<string, array{string, class-string<ChallengeDriver>, string, string}> */
    public static function providers(): array
    {
        return [
            'turnstile' => ['turnstile', Turnstile::class, 'https://challenges.cloudflare.com/turnstile/v0/siteverify', 'ts-site'],
            'hcaptcha' => ['hcaptcha', HCaptcha::class, 'https://api.hcaptcha.com/siteverify', 'hc-site'],
            'friendly_captcha' => ['friendly_captcha', FriendlyCaptcha::class, 'https://global.frcapi.com/api/v2/captcha/siteverify', 'fc-site'],
        ];
    }

    #[Test]
    public function a_solved_pass_is_spent_once(): void
    {
        $solved = $this->app->make(SolvedChallenges::class);
        $parked = new ParkedSubmission('parked-1', 'POST', '/contact', null, [], [], 'session-1', 'contact', false, 'hash-1');

        $solved->mark($parked);

        self::assertTrue($solved->consume('contact', 'hash-1', 'session-1'));
        self::assertFalse($solved->consume('contact', 'hash-1', 'session-1'));

        // A racing consumer that read the pass before the winner removed it: the spend is claimed once.
        $solved->mark($parked);
        self::assertFalse($solved->consume('contact', 'hash-1', 'session-1'));

        // A later challenge for the same input, once solved, earns a pass of its own.
        $solved->mark(new ParkedSubmission('parked-2', 'POST', '/contact', null, [], [], 'session-1', 'contact', false, 'hash-1'));

        self::assertFalse($solved->consume('contact', 'hash-1', 'session-2'));
        self::assertTrue($solved->consume('contact', 'hash-1', 'session-1'));
        self::assertFalse($solved->consume('contact', 'hash-1', 'session-1'));
    }

    #[Test]
    public function turnstile_verifies_with_the_secret(): void
    {
        Http::fake(['challenges.cloudflare.com/*' => Http::response(['success' => true, 'cdata' => 'parked-1'])]);

        self::assertTrue($this->app->make(Turnstile::class)->verify('parked-1', 'token-1'));

        Http::assertSent(fn (HttpRequest $request): bool => $request->url() === 'https://challenges.cloudflare.com/turnstile/v0/siteverify'
            && $request->isForm()
            && $request['secret'] === 'ts-secret'
            && $request['response'] === 'token-1'
            && $request['remoteip'] === '127.0.0.1');
    }

    #[Test]
    public function hcaptcha_verifies_with_the_secret(): void
    {
        Http::fake(['api.hcaptcha.com/*' => Http::response(['success' => true])]);

        self::assertTrue($this->app->make(HCaptcha::class)->verify('parked-1', 'token-1'));

        Http::assertSent(fn (HttpRequest $request): bool => $request->url() === 'https://api.hcaptcha.com/siteverify'
            && $request->isForm()
            && $request['secret'] === 'hc-secret'
            && $request['response'] === 'token-1');
    }

    #[Test]
    public function friendly_captcha_verifies_with_the_api_key(): void
    {
        Http::fake(['global.frcapi.com/*' => Http::response(['success' => true])]);

        self::assertTrue($this->app->make(FriendlyCaptcha::class)->verify('parked-1', 'token-1'));

        Http::assertSent(fn (HttpRequest $request): bool => $request->url() === 'https://global.frcapi.com/api/v2/captcha/siteverify'
            && $request->header('X-API-Key') === ['fc-secret']
            && $request->isJson()
            && $request->data() === ['response' => 'token-1', 'sitekey' => 'fc-site']);
    }

    /** @param class-string<ChallengeDriver> $class */
    #[Test]
    #[DataProvider('providers')]
    public function a_rejected_token_is_not_a_solution(string $name, string $class, string $endpoint, string $siteKey): void
    {
        Http::fake(['*' => Http::response(['success' => false, 'error-codes' => ['invalid-input-response']])]);

        self::assertFalse($this->app->make($class)->verify('parked-1', 'token-1'));
        self::assertFalse($this->app->make($class)->verify('parked-1', ''));
    }

    /** @param class-string<ChallengeDriver> $class */
    #[Test]
    #[DataProvider('providers')]
    public function a_driver_timeout_keeps_the_submission_parked(string $name, string $class, string $endpoint, string $siteKey): void
    {
        Exceptions::fake();
        Http::fake(['*' => fn () => throw new ConnectionException('cURL error 28: timed out')]);

        $parked = $this->park();

        self::assertFalse($this->app->make($class)->verify($parked, 'token-1'));
        self::assertNotNull(ParkedSubmission::find($parked));
        Exceptions::assertReported(ConnectionException::class);
    }

    /** @param class-string<ChallengeDriver> $class */
    #[Test]
    #[DataProvider('providers')]
    public function a_provider_error_response_fails_closed_and_is_reported(string $name, string $class, string $endpoint, string $siteKey): void
    {
        Exceptions::fake();
        Http::fake(['*' => Http::response('boom', 500)]);

        self::assertFalse($this->app->make($class)->verify('parked-1', 'token-1'));
        Exceptions::assertReportedCount(1);
    }

    /** @param class-string<ChallengeDriver> $class */
    #[Test]
    #[DataProvider('providers')]
    public function the_challenge_payload_gives_the_client_the_site_key(string $name, string $class, string $endpoint, string $siteKey): void
    {
        $challenge = $this->app->make($class)->issue('parked-1');

        self::assertSame($name, $challenge->driver);
        self::assertSame($name === 'turnstile' ? ['sitekey' => $siteKey, 'cdata' => 'parked-1'] : ['sitekey' => $siteKey], $challenge->payload);
        self::assertGreaterThan(Carbon::now()->getTimestamp(), $challenge->expiresAt);
    }

    #[Test]
    public function the_configured_driver_is_the_container_binding(): void
    {
        self::assertInstanceOf(ProofOfWork::class, $this->app->make(ChallengeDriver::class));

        config()->set('form-shield.challenge.driver', 'hcaptcha');

        self::assertInstanceOf(HCaptcha::class, $this->app->make(ChallengeDriver::class));
    }

    #[Test]
    public function a_profile_can_override_the_driver(): void
    {
        config()->set('form-shield.profiles.signup', ['challenge' => ['driver' => 'turnstile']]);

        $manager = $this->app->make(ChallengeManager::class);

        self::assertInstanceOf(Turnstile::class, $manager->forPolicy('signup'));
        self::assertInstanceOf(ProofOfWork::class, $manager->forPolicy('default'));
        self::assertSame(100000, config('form-shield.challenge.pow.max_number'));
    }

    #[Test]
    public function missing_keys_fall_back_to_pow_with_one_warning(): void
    {
        config()->set('form-shield.challenge.driver', 'turnstile');
        config()->set('form-shield.challenge.turnstile.secret', '');
        Log::spy();

        $manager = $this->app->make(ChallengeManager::class);

        self::assertInstanceOf(ProofOfWork::class, $manager->forPolicy());
        self::assertInstanceOf(ProofOfWork::class, $manager->forPolicy());
        self::assertSame('pow', $manager->forPolicy()->issue(str_repeat('a', 40))->driver);

        Log::shouldHaveReceived('warning')->once();
    }

    #[Test]
    public function doctor_fails_on_a_driver_without_its_keys(): void
    {
        config()->set('form-shield.challenge.driver', 'hcaptcha');
        config()->set('form-shield.challenge.hcaptcha.site_key', '');

        $code = Artisan::call('form-shield:doctor');
        $output = Artisan::output();

        self::assertSame(1, $code, $output);
        self::assertStringContainsString('Challenge driver [hcaptcha]', $output);
    }

    #[Test]
    public function doctor_fails_on_a_profile_driver_without_its_keys_and_on_an_unknown_driver(): void
    {
        config()->set('form-shield.challenge.friendly_captcha.secret', '');
        config()->set('form-shield.profiles.signup', ['challenge' => ['driver' => 'friendly_captcha']]);

        self::assertSame(1, Artisan::call('form-shield:doctor'), Artisan::output());

        config()->set('form-shield.profiles.signup', []);
        config()->set('form-shield.challenge.driver', 'recaptcha');

        self::assertSame(1, Artisan::call('form-shield:doctor'), Artisan::output());
    }

    #[Test]
    public function doctor_passes_with_a_configured_driver(): void
    {
        config()->set('form-shield.challenge.driver', 'turnstile');

        self::assertSame(0, Artisan::call('form-shield:doctor'), Artisan::output());
    }

    #[Test]
    public function the_endpoint_replays_the_submission_once_the_provider_accepts_the_token(): void
    {
        config()->set('form-shield.challenge.driver', 'turnstile');
        FormShield::policy('contact')->challengeAbove(2)->quarantineAbove(5);
        Route::post('/contact', static fn (Request $request) => response()->json(['action' => $request->spamVerdict()?->action->value]))
            ->middleware('form-shield:contact');

        $json = $this->postJson('/contact', $this->challenged());
        $json->assertStatus(409)->assertJsonPath('form_shield.challenge.driver', 'turnstile')->assertJsonPath('form_shield.challenge.payload.sitekey', 'ts-site');
        $url = $json->json('form_shield.challenge.url');
        $cdata = $json->json('form_shield.challenge.payload.cdata');
        self::assertSame($json->json('form_shield.challenge.parkedId'), $cdata);

        Http::fake(['challenges.cloudflare.com/*' => Http::sequence()->push(['success' => false])->push(['success' => true, 'cdata' => $cdata])]);

        $this->postJson($url, ['solution' => 'bad'])->assertStatus(422);
        $this->postJson($url, ['solution' => 'good'])->assertOk()->assertJsonPath('action', 'allow');
    }

    #[Test]
    public function the_provider_is_not_called_for_an_unknown_parked_id(): void
    {
        config()->set('form-shield.challenge.driver', 'turnstile');
        Http::fake(['*' => Http::response(['success' => true])]);

        $this->postJson(route('form-shield.challenge', str_repeat('z', 40)), ['solution' => 'good'])->assertStatus(410);

        Http::assertNothingSent();
    }

    /** @param class-string<ChallengeDriver> $class */
    #[Test]
    #[DataProvider('providers')]
    public function a_token_solved_on_another_host_is_refused(string $name, string $class, string $endpoint, string $siteKey): void
    {
        Http::fake(['*' => Http::response(['success' => true, 'hostname' => 'evil.example'])]);

        self::assertFalse($this->app->make($class)->verify('parked-1', 'token-1'));
    }

    /** @param class-string<ChallengeDriver> $class */
    #[Test]
    #[DataProvider('providers')]
    public function a_token_solved_on_this_host_is_accepted(string $name, string $class, string $endpoint, string $siteKey): void
    {
        Http::fake(['*' => Http::response(['success' => true, 'hostname' => 'LOCALHOST', 'cdata' => 'parked-1'])]);

        self::assertTrue($this->app->make($class)->verify('parked-1', 'token-1'));
    }

    #[Test]
    public function turnstile_accepts_the_test_secret_answer_without_host_or_cdata(): void
    {
        config()->set('form-shield.challenge.turnstile.secret', Turnstile::TEST_SECRET);
        // What siteverify answers for the test secret and the dummy token.
        Http::fake(['*' => Http::response(['success' => true, 'hostname' => 'example.com', 'error-codes' => [], 'metadata' => ['result_with_testing_key' => true]])]);

        self::assertTrue($this->app->make(Turnstile::class)->verify('parked-1', 'XXXX.DUMMY.TOKEN.XXXX'));

        config()->set('form-shield.challenge.turnstile.secret', 'ts-secret');

        self::assertFalse($this->app->make(Turnstile::class)->verify('parked-1', 'XXXX.DUMMY.TOKEN.XXXX'));
    }

    #[Test]
    public function the_turnstile_test_secret_is_refused_in_production(): void
    {
        config()->set('form-shield.challenge.turnstile.secret', Turnstile::TEST_SECRET);
        config()->set('app.env', 'production');
        Http::fake(['*' => Http::response(['success' => true, 'hostname' => 'example.com'])]);

        // It passes any token on any host: in production it would wave every bot through.
        self::assertFalse($this->app->make(Turnstile::class)->verify('parked-1', 'XXXX.DUMMY.TOKEN.XXXX'));
        Http::assertNothingSent();

        config()->set('form-shield.challenge.driver', 'turnstile');
        self::assertInstanceOf(ProofOfWork::class, $this->app->make(ChallengeManager::class)->forPolicy());
        $code = Artisan::call('form-shield:doctor');
        $output = Artisan::output();
        self::assertSame(1, $code, $output);
        self::assertStringContainsString('always-pass test secret', $output);

        config()->set('app.env', 'staging');
        self::assertTrue($this->app->make(Turnstile::class)->verify('parked-1', 'XXXX.DUMMY.TOKEN.XXXX'));
    }

    #[Test]
    public function a_turnstile_token_solved_for_another_challenge_is_refused(): void
    {
        Http::fake(['*' => Http::sequence()
            ->push(['success' => true, 'hostname' => 'localhost', 'cdata' => 'parked-2'])
            ->push(['success' => true, 'hostname' => 'localhost'])]);

        self::assertFalse($this->app->make(Turnstile::class)->verify('parked-1', 'token-1'));
        self::assertFalse($this->app->make(Turnstile::class)->verify('parked-1', 'token-2'));
    }

    #[Test]
    public function the_friendly_captcha_script_is_pinned_with_its_integrity_hash(): void
    {
        config()->set('form-shield.challenge.driver', 'friendly_captcha');
        FormShield::policy('contact')->challengeAbove(2)->quarantineAbove(5);
        Route::post('/web-contact', static fn (Request $request) => FormShield::respond($request->spamVerdict(), $request) ?? 'ok')->middleware(['web', 'form-shield:contact']);

        $this->post('/web-contact', $this->challenged())
            ->assertOk()
            ->assertSee('@friendlycaptcha/sdk@0.1.9/site.min.js', false)
            ->assertSee('integrity="sha384-bKzehXIt3ECYSFev63IQJpx6bSLs1dU4CI3hVRiBc84p5QBmeZl/nV3i9Cs9//Wl"', false)
            ->assertSee('crossorigin="anonymous"', false);
    }

    #[Test]
    public function the_challenge_page_renders_the_provider_widget(): void
    {
        config()->set('form-shield.challenge.driver', 'turnstile');
        FormShield::policy('contact')->challengeAbove(2)->quarantineAbove(5);
        Route::post('/web-contact', static fn (Request $request) => FormShield::respond($request->spamVerdict(), $request) ?? 'ok')->middleware(['web', 'form-shield:contact']);

        $this->post('/web-contact', $this->challenged())
            ->assertOk()
            ->assertSee('https://challenges.cloudflare.com/turnstile/v0/api.js', false)
            ->assertSee('data-sitekey="ts-site"', false)
            ->assertSee('data-cdata="', false)
            ->assertSee('name="solution"', false);
    }

    /** @return array<string, mixed> A submission that scores `no_js` and nothing else: the challenge band. */
    private function challenged(): array
    {
        return $this->humanPayload(['name' => 'Jane', 'message' => 'Hello, could you send me a quote for hosting?', '_fs_js' => ''], profile: 'contact');
    }

    private function park(): string
    {
        return ParkedSubmission::park(Request::create('/contact', 'POST', ['name' => 'Jason']), 'default');
    }
}

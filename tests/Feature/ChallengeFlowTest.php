<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Route;
use Itxshakil\FormShield\Actor;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Livewire\WithFormShield;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\Fixtures\Inquiry;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;

final class ChallengeFlowTest extends TestCase
{
    use CreatesTables;

    private int $sent = 0;

    protected function tearDown(): void
    {
        TrustProxies::flushState();
        Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);

        parent::tearDown();
    }

    protected function setUp(): void
    {
        parent::setUp();

        $this->createTables();

        config()->set('form-shield.challenge.pow.max_number', 200);
        FormShield::policy('contact')->challengeAbove(2)->quarantineAbove(5);

        $store = static function (Request $request) {
            $verdict = $request->spamVerdict();

            // The controller contract: side effects only when the verdict passes.
            if ($verdict?->passes()) {
                Inquiry::query()->create($request->only(['name', 'email', 'message']));
            }

            return response()->json(['action' => $verdict?->action->value, 'actor' => (string) $verdict?->actor]);
        };

        Route::post('/contact', $store)->middleware('form-shield:contact');

        Route::post('/web-contact', static function (Request $request) {
            if ($request->spamVerdict()?->passes()) {
                Inquiry::query()->create($request->only(['name', 'email', 'message']));
            }

            return redirect('/thanks')->with('status', 'sent');
        })->middleware(['web', 'form-shield:contact']);

        Route::post('/manual', static function (Request $request) {
            $verdict = FormShield::inspect($request, 'contact');

            if ($response = FormShield::respond($verdict, $request)) {
                return $response;
            }

            if ($verdict->passes()) {
                Inquiry::query()->create($request->only(['name', 'email', 'message']));
            }

            return response()->json(['action' => $verdict->action->value]);
        });
    }

    /**
     * Run the real CSRF check under whichever name this Laravel version's web group uses:
     * PreventRequestForgery on 13, ValidateCsrfToken on 12.
     */
    private function strictCsrf(): void
    {
        foreach ([PreventRequestForgery::class, ValidateCsrfToken::class, VerifyCsrfToken::class] as $middleware) {
            if (class_exists($middleware)) {
                $this->app->bind($middleware, StrictCsrf::class);
            }
        }
    }

    /**
     * A submission that scores `no_js` (2) and nothing else: the challenge band.
     * Each call has a fresh token and a new message, so nothing is a duplicate.
     *
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function challenged(array $overrides = []): array
    {
        $this->sent++;

        return $this->humanPayload([
            'name' => 'Jane',
            'message' => 'Hello, could you send me a quote for hosting, request number '.$this->sent.'?',
            '_fs_js' => '',
            ...$overrides,
        ], profile: 'contact');
    }

    /** @return array{parkedId: string, payload: array<string, mixed>, url: string, driver: string, expiresAt: int} */
    private function challengeFrom(\Illuminate\Testing\TestResponse $response): array
    {
        $challenge = $response->json('form_shield.challenge');
        self::assertIsArray($challenge);

        return $challenge;
    }

    #[Test]
    public function challenge_responses_per_client(): void
    {
        $html = $this->post('/contact', $this->challenged());
        $html->assertOk()->assertSee('data-form-shield-challenge', false);
        $html->assertHeader('Cache-Control');

        $json = $this->postJson('/contact', $this->challenged());
        $json->assertStatus(409)->assertJsonPath('form_shield.challenge.driver', 'pow');
        self::assertSame(40, strlen($json->json('form_shield.challenge.parkedId')));
        self::assertSame(route('form-shield.challenge', $json->json('form_shield.challenge.parkedId')), $json->json('form_shield.challenge.url'));
        self::assertSame(['algorithm', 'challenge', 'salt', 'signature', 'maxnumber'], array_keys($json->json('form_shield.challenge.payload')));

        $inertia = $this->post('/contact', $this->challenged(), ['X-Inertia' => 'true']);
        $inertia->assertStatus(409);

        self::assertSame(0, Inquiry::query()->count());
    }

    #[Test]
    public function a_solved_challenge_replays_the_original_submission(): void
    {
        $page = $this->post('/contact', $this->challenged());
        $challenge = $page->viewData('challenge');

        $this->post(route('form-shield.challenge', $challenge->parkedId), ['solution' => $this->solveFormShieldChallenge($challenge->payload)])
            ->assertOk()
            ->assertJsonPath('action', 'allow')
            ->assertJsonPath('actor', 'human');

        self::assertSame(1, Inquiry::query()->count());
        self::assertSame('Jane', Inquiry::query()->first()?->name);
        self::assertStringContainsString('request number 1', (string) Inquiry::query()->first()?->message);
    }

    #[Test]
    public function a_json_submission_is_replayed_as_json(): void
    {
        $challenge = $this->challengeFrom($this->postJson('/contact', $this->challenged(['name' => 'Jason'])));

        $this->postJson($challenge['url'], ['solution' => $this->solveFormShieldChallenge($challenge['payload'])])
            ->assertOk()
            ->assertJsonPath('action', 'allow');

        self::assertSame('Jason', Inquiry::query()->first()?->name);
    }

    #[Test]
    public function a_parked_submission_cannot_be_replayed_twice(): void
    {
        $challenge = $this->challengeFrom($this->postJson('/contact', $this->challenged()));
        $solution = ['solution' => $this->solveFormShieldChallenge($challenge['payload'])];

        $this->postJson($challenge['url'], $solution)->assertOk();
        $this->postJson($challenge['url'], $solution)->assertStatus(410);

        self::assertSame(1, Inquiry::query()->count());
    }

    #[Test]
    public function a_wrong_solution_does_not_replay_or_spend_the_submission(): void
    {
        $challenge = $this->challengeFrom($this->postJson('/contact', $this->challenged()));

        $this->postJson($challenge['url'], ['solution' => base64_encode('{"number":1}')])->assertStatus(422);
        $this->post($challenge['url'], ['solution' => 'nonsense'])->assertStatus(422)->assertSee(__('form-shield::messages.challenge_back'));
        self::assertSame(0, Inquiry::query()->count());

        $this->postJson($challenge['url'], ['solution' => $this->solveFormShieldChallenge($challenge['payload'])])->assertOk();
        self::assertSame(1, Inquiry::query()->count());
    }

    #[Test]
    public function the_solved_marker_cannot_be_forged_with_the_header(): void
    {
        $challenge = $this->challengeFrom($this->postJson('/contact', $this->challenged()));

        // The parked id is known to the client, but nothing was solved for it.
        $this->postJson('/contact', $this->challenged(), ['X-Form-Shield-Solved' => $challenge['parkedId']])
            ->assertStatus(409);

        $this->postJson('/contact', ['name' => 'Bot', 'message' => 'no shield fields at all'], ['X-Form-Shield-Solved' => $challenge['parkedId']])
            ->assertOk()
            ->assertJsonPath('action', 'quarantine')
            ->assertJsonPath('actor', 'unknown');

        self::assertSame(0, Inquiry::query()->count());
    }

    #[Test]
    public function a_hard_finding_on_the_replay_still_quarantines(): void
    {
        // A hard finding on the first pass would quarantine it outright, so
        // this hard signal fires only from its second run: the replay.
        $runs = 0;
        FormShield::extendHard('second_look', static function () use (&$runs): bool {
            return ++$runs > 1;
        });

        $challenge = $this->challengeFrom($this->postJson('/contact', $this->challenged()));

        $this->postJson($challenge['url'], ['solution' => $this->solveFormShieldChallenge($challenge['payload'])])
            ->assertOk()
            ->assertJsonPath('action', 'quarantine')
            ->assertJsonPath('actor', 'human');

        self::assertSame(0, Inquiry::query()->count());
    }

    #[Test]
    public function a_replay_keeps_the_session_and_its_flash(): void
    {
        $page = $this->post('/web-contact', $this->challenged());
        $page->assertOk()->assertSee('data-form-shield-challenge', false);
        $sessionId = $this->app['session']->getId();
        $challenge = $page->viewData('challenge');

        $this->withCookie(config('session.cookie'), $sessionId)
            ->post(route('form-shield.challenge', $challenge->parkedId), ['solution' => $this->solveFormShieldChallenge($challenge->payload)])
            ->assertRedirect('/thanks')
            ->assertSessionHas('status', 'sent');

        self::assertSame(1, Inquiry::query()->count());
        self::assertSame($sessionId, $this->app['session']->getId());
    }

    #[Test]
    public function a_replay_from_another_session_fails_its_csrf_check(): void
    {
        $this->strictCsrf();

        $page = $this->withSession(['_token' => 'token-a'])->post('/web-contact', $this->challenged(['_token' => 'token-a']));
        $page->assertOk()->assertSee('data-form-shield-challenge', false);
        $sessionId = $this->app['session']->getId();
        $challenge = $page->viewData('challenge');
        $solution = ['solution' => $this->solveFormShieldChallenge($challenge->payload)];

        // Forget what the test process holds in memory: each request reads its own session.
        $this->app['session']->driver()->flush();
        $this->app['session']->driver()->save();

        $this->withCookie(config('session.cookie'), str_repeat('x', 40))
            ->post(route('form-shield.challenge', $challenge->parkedId), $solution)
            ->assertStatus(419);

        self::assertSame(0, Inquiry::query()->count());
    }

    #[Test]
    public function a_replay_from_the_same_session_passes_its_csrf_check(): void
    {
        $this->strictCsrf();

        $page = $this->withSession(['_token' => 'token-a'])->post('/web-contact', $this->challenged(['_token' => 'token-a']));
        $sessionId = $this->app['session']->getId();
        $challenge = $page->viewData('challenge');

        $this->app['session']->driver()->setId(str_repeat('y', 40));
        $this->app['session']->driver()->flush();

        $this->withCookie(config('session.cookie'), $sessionId)
            ->post(route('form-shield.challenge', $challenge->parkedId), ['solution' => $this->solveFormShieldChallenge($challenge->payload)])
            ->assertRedirect('/thanks');

        self::assertSame(1, Inquiry::query()->count());
    }

    #[Test]
    public function solving_waives_only_the_challenge_band(): void
    {
        // A soft signal that fires only on its second run: the replay scores
        // in the quarantine band, and solving the challenge doesn't excuse that.
        $runs = 0;
        FormShield::extend('second_look', static function () use (&$runs): bool {
            return ++$runs > 1;
        }, weight: 5);

        $challenge = $this->challengeFrom($this->postJson('/contact', $this->challenged()));

        $this->postJson($challenge['url'], ['solution' => $this->solveFormShieldChallenge($challenge['payload'])])
            ->assertOk()
            ->assertJsonPath('action', 'quarantine')
            ->assertJsonPath('actor', 'human');

        self::assertSame(0, Inquiry::query()->count());
    }

    #[Test]
    public function a_solved_replay_is_not_a_duplicate_of_its_own_first_pass(): void
    {
        FormShield::policy('tight')->challengeAbove(2)->quarantineAbove(4)->signal('duplicate', weight: 3);
        Route::post('/tight', static fn (Request $request) => response()->json(['action' => $request->spamVerdict()?->action->value]))
            ->middleware('form-shield:tight');

        $challenge = $this->challengeFrom($this->postJson('/tight', $this->humanPayload(['name' => 'Jane', 'message' => 'A quote for hosting please, my shop needs it.', '_fs_js' => ''], profile: 'tight')));

        $this->postJson($challenge['url'], ['solution' => $this->solveFormShieldChallenge($challenge['payload'])])
            ->assertOk()
            ->assertJsonPath('action', 'allow');
    }

    #[Test]
    public function a_replay_keeps_the_client_ip_behind_a_trusted_proxy(): void
    {
        TrustProxies::at('10.0.0.1');
        Route::post('/whoami', static fn (Request $request) => response()->json(['ip' => $request->ip(), 'action' => $request->spamVerdict()?->action->value]))
            ->middleware('form-shield:contact');
        $proxied = ['REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5'];

        $challenge = $this->challengeFrom($this->call('POST', '/whoami', $this->challenged(), [], [], [...$proxied, 'HTTP_ACCEPT' => 'application/json']));

        $this->call('POST', $challenge['url'], ['solution' => $this->solveFormShieldChallenge($challenge['payload'])], [], [], [...$proxied, 'HTTP_ACCEPT' => 'application/json'])
            ->assertOk()
            ->assertJsonPath('ip', '203.0.113.5')
            ->assertJsonPath('action', 'allow');
    }

    /**
     * Challenge, then solve, both through the same client details; returns the replay's JSON.
     *
     * @param  array<string, string>  $server
     */
    private function replayThrough(array $server): \Illuminate\Testing\TestResponse
    {
        Route::post('/whoami', static fn (Request $request) => response()->json([
            'ip' => $request->ip(),
            'scheme' => $request->getScheme(),
            'action' => $request->spamVerdict()?->action->value,
        ]))->middleware('form-shield:contact');
        $server += ['HTTP_ACCEPT' => 'application/json'];

        $challenge = $this->challengeFrom($this->call('POST', '/whoami', $this->challenged(), [], [], $server));

        return $this->call('POST', $challenge['url'], ['solution' => $this->solveFormShieldChallenge($challenge['payload'])], [], [], $server)->assertOk();
    }

    #[Test]
    public function a_spoofed_forwarded_for_does_not_reach_the_replay_when_every_proxy_is_trusted(): void
    {
        TrustProxies::at('*');

        // The proxy appends the real client; the client wrote the leftmost entry itself.
        $this->replayThrough(['REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '6.6.6.6, 203.0.113.5'])
            ->assertJsonPath('ip', '203.0.113.5')
            ->assertJsonPath('action', 'allow');
    }

    #[Test]
    public function the_replay_keeps_the_forwarded_scheme_behind_a_listed_proxy(): void
    {
        TrustProxies::at('10.0.0.1');

        $this->replayThrough(['REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '6.6.6.6, 203.0.113.5', 'HTTP_X_FORWARDED_PROTO' => 'https'])
            ->assertJsonPath('ip', '203.0.113.5')
            ->assertJsonPath('scheme', 'https');
    }

    #[Test]
    public function a_replay_keeps_the_client_ip_behind_a_forwarded_only_proxy(): void
    {
        TrustProxies::at('10.0.0.1');
        TrustProxies::withHeaders(Request::HEADER_FORWARDED);

        // The client wrote the first element itself; the proxy appended the real one.
        $this->replayThrough(['REMOTE_ADDR' => '10.0.0.1', 'HTTP_FORWARDED' => 'for=6.6.6.6, for=203.0.113.5;proto=https'])
            ->assertJsonPath('ip', '203.0.113.5')
            ->assertJsonPath('scheme', 'https')
            ->assertJsonPath('action', 'allow');
    }

    #[Test]
    public function a_replay_keeps_an_ipv6_client_behind_a_forwarded_only_proxy(): void
    {
        TrustProxies::at('10.0.0.1');
        TrustProxies::withHeaders(Request::HEADER_FORWARDED);

        $this->replayThrough(['REMOTE_ADDR' => '10.0.0.1', 'HTTP_FORWARDED' => 'for="[2001:db8::7]"'])
            ->assertJsonPath('ip', '2001:db8::7')
            ->assertJsonPath('action', 'allow');
    }

    #[Test]
    public function a_replay_behind_a_proxy_trusted_for_both_forwarding_headers_does_not_conflict(): void
    {
        TrustProxies::at('10.0.0.1');
        TrustProxies::withHeaders(Request::HEADER_FORWARDED | Request::HEADER_X_FORWARDED_FOR);

        $this->replayThrough(['REMOTE_ADDR' => '10.0.0.1', 'HTTP_FORWARDED' => 'for=203.0.113.5', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5'])
            ->assertJsonPath('ip', '203.0.113.5')
            ->assertJsonPath('action', 'allow');
    }

    #[Test]
    public function without_a_trusted_proxy_the_replay_ignores_forwarding_headers(): void
    {
        $this->replayThrough(['REMOTE_ADDR' => '203.0.113.9', 'HTTP_X_FORWARDED_FOR' => '6.6.6.6', 'HTTP_X_FORWARDED_PROTO' => 'https'])
            ->assertJsonPath('ip', '203.0.113.9')
            ->assertJsonPath('scheme', 'http');
    }

    #[Test]
    public function an_unknown_parked_id_is_gone_before_any_check(): void
    {
        $this->postJson(route('form-shield.challenge', str_repeat('z', 40)), ['solution' => 'anything'])
            ->assertStatus(410)
            ->assertJsonPath('form_shield.error', 'expired');
    }

    #[Test]
    public function an_upload_is_solved_then_submitted_again(): void
    {
        $input = $this->challenged();
        $page = $this->withHeader('Referer', 'http://localhost/contact-form')
            ->post('/web-contact', [...$input, 'attachment' => UploadedFile::fake()->create('cv.pdf', 10)]);
        $sessionId = $this->app['session']->getId();
        $challenge = $page->viewData('challenge');

        $this->post(route('form-shield.challenge', $challenge->parkedId), ['solution' => $this->solveFormShieldChallenge($challenge->payload)])
            ->assertOk()
            ->assertSee(__('form-shield::messages.challenge_resubmit'))
            ->assertSee('href="http://localhost/contact-form"', false);

        self::assertSame(0, Inquiry::query()->count());

        // Other input from the same session does not get the pass.
        $this->withCookie(config('session.cookie'), $sessionId)
            ->post('/web-contact', $this->challenged())
            ->assertOk()
            ->assertSee('data-form-shield-challenge', false);

        // The person submits the same form again, with a fresh token: the pass is honoured once.
        $this->withCookie(config('session.cookie'), $sessionId)
            ->post('/web-contact', [...$input, ...$this->formShieldFields(20, false, 'contact'), 'attachment' => UploadedFile::fake()->create('cv.pdf', 10)])
            ->assertRedirect('/thanks');
        self::assertSame(1, Inquiry::query()->count());

        // The pass is spent: the same input again is scored like any repeat.
        $this->withCookie(config('session.cookie'), $sessionId)
            ->post('/web-contact', [...$input, ...$this->formShieldFields(20, false, 'contact')]);
        self::assertSame(1, Inquiry::query()->count());
    }

    #[Test]
    public function a_json_upload_is_told_to_resubmit_the_same_input(): void
    {
        $input = $this->challenged();
        $challenge = $this->challengeFrom($this->postJson('/contact', [...$input, 'attachment' => UploadedFile::fake()->create('cv.pdf', 10)]));

        $this->postJson($challenge['url'], ['solution' => $this->solveFormShieldChallenge($challenge['payload'])])
            ->assertOk()
            ->assertJsonPath('form_shield.solved', true)
            ->assertJsonPath('form_shield.resubmit', true);

        self::assertSame(0, Inquiry::query()->count());

        // Naming the parked id in the old header buys nothing for other input.
        $this->postJson('/contact', $this->challenged(), ['X-Form-Shield-Solved' => $challenge['parkedId']])
            ->assertStatus(409);

        $this->postJson('/contact', [...$input, ...$this->formShieldFields(20, false, 'contact')])
            ->assertOk()
            ->assertJsonPath('actor', 'human');
        self::assertSame(1, Inquiry::query()->count());
    }

    #[Test]
    public function quarantine_and_ban_return_the_normal_response(): void
    {
        $this->postJson('/contact', $this->humanPayload(['form_reference' => 'bot', '_fs_js' => ''], profile: 'contact'))
            ->assertOk()
            ->assertJsonPath('action', 'quarantine');

        $request = Request::create('/contact', 'POST');

        self::assertNull(FormShield::respond(Verdict::make(Action::Quarantine, Actor::unknown(), [], 'contact'), $request));
        self::assertNull(FormShield::respond(Verdict::make(Action::Ban, Actor::unknown(), [], 'contact'), $request));
        self::assertNull(FormShield::respond(Verdict::make(Action::Allow, Actor::human(), [], 'contact'), $request));
        self::assertNull(FormShield::respond(Verdict::expired('contact'), $request));
    }

    #[Test]
    public function rate_limited_keeps_its_429(): void
    {
        $response = FormShield::respond(Verdict::rateLimited(30, 'contact'), Request::create('/contact', 'POST'));

        self::assertSame(429, $response?->getStatusCode());
        self::assertSame('30', $response->headers->get('Retry-After'));
    }

    #[Test]
    public function controllers_that_inspect_manually_call_respond(): void
    {
        $this->postJson('/manual', $this->challenged())->assertStatus(409);

        $challenge = $this->challengeFrom($this->postJson('/manual', $this->challenged(['name' => 'Manual'])));

        $this->postJson($challenge['url'], ['solution' => $this->solveFormShieldChallenge($challenge['payload'])])
            ->assertOk()
            ->assertJsonPath('action', 'allow');

        self::assertSame('Manual', Inquiry::query()->first()?->name);
    }

    #[Test]
    public function respond_returns_null_when_challenges_are_off(): void
    {
        config()->set('form-shield.challenge.enabled', false);

        $verdict = Verdict::make(Action::Challenge, Actor::unknown(), [], 'contact');

        self::assertNull(FormShield::respond($verdict, Request::create('/contact', 'POST')));
    }

    #[Test]
    public function livewire_gets_a_browser_event_and_passes_once_solved(): void
    {
        $component = new class
        {
            use WithFormShield;

            public string $name = 'Jane';

            public string $message = 'Please send a quote for the hosting plan for my shop.';

            /** @var list<array{0: string, 1: array<string, mixed>}> */
            public array $dispatched = [];

            public function all(): array
            {
                return ['name' => $this->name, 'message' => $this->message, 'formShield' => $this->formShield];
            }

            public function save(): Verdict
            {
                return $this->inspectFormShield('contact');
            }

            /** What Livewire's dispatch() does: a browser event with named params. */
            public function dispatch(string $event, mixed ...$params): void
            {
                $this->dispatched[] = [$event, $params];
            }
        };

        $component->formShield = FormShield::fields('contact');
        $this->travel(20)->seconds();
        $this->app->instance('request', Request::create('/livewire/update', 'POST', server: ['HTTP_USER_AGENT' => 'Mozilla/5.0', 'HTTP_X_LIVEWIRE' => 'true']));

        $verdict = $component->save();

        self::assertSame(Action::Challenge, $verdict->action);
        self::assertFalse($verdict->passes());
        self::assertCount(1, $component->dispatched);
        [$event, $params] = $component->dispatched[0];
        self::assertSame('form-shield:challenge', $event);
        self::assertSame(['parkedId', 'payload', 'url', 'driver', 'expiresAt'], array_keys($params));

        $this->postJson($params['url'], ['solution' => $this->solveFormShieldChallenge($params['payload'])])
            ->assertOk()
            ->assertJsonPath('form_shield.solved', true)
            ->assertJsonMissingPath('form_shield.resubmit');

        $this->app->instance('request', Request::create('/livewire/update', 'POST', server: ['HTTP_USER_AGENT' => 'Mozilla/5.0', 'HTTP_X_LIVEWIRE' => 'true']));
        $rerun = $component->save();

        self::assertTrue($rerun->passes());
        self::assertSame('human', (string) $rerun->actor);
        self::assertCount(1, $component->dispatched);

        // The pass is spent: the next submission is scored again.
        $this->app->instance('request', Request::create('/livewire/update', 'POST', server: ['HTTP_USER_AGENT' => 'Mozilla/5.0', 'HTTP_X_LIVEWIRE' => 'true']));
        self::assertFalse($component->save()->passes());
    }

    #[Test]
    public function the_same_input_can_be_challenged_and_solved_twice_in_a_row(): void
    {
        // Without `duplicate`, the same message scores the same each time.
        FormShield::policy('contact')->withoutSignal('duplicate');
        $component = new class
        {
            use WithFormShield;

            public string $name = 'Jane';

            public string $message = 'Please send a quote for the hosting plan for my shop.';

            /** @var list<array{0: string, 1: array<string, mixed>}> */
            public array $dispatched = [];

            public function all(): array
            {
                return ['name' => $this->name, 'message' => $this->message];
            }

            protected function formShieldProfile(): string
            {
                return 'contact';
            }

            public function save(): Verdict
            {
                return $this->inspectFormShield();
            }

            public function dispatch(string $event, mixed ...$params): void
            {
                $this->dispatched[] = [$event, $params];
            }
        };
        $component->formShield = FormShield::fields('contact');
        $this->travel(20)->seconds();
        $livewire = fn () => $this->app->instance('request', Request::create('/livewire/update', 'POST', server: ['HTTP_USER_AGENT' => 'Mozilla/5.0', 'HTTP_X_LIVEWIRE' => 'true']));

        foreach ([1, 2] as $round) {
            $livewire();
            self::assertSame(Action::Challenge, $component->save()->action, "round {$round} is challenged");
            $params = end($component->dispatched)[1];
            $this->postJson($params['url'], ['solution' => $this->solveFormShieldChallenge($params['payload'])])->assertOk();

            $livewire();
            self::assertTrue($component->save()->passes(), "round {$round} passes once solved");
        }
    }

    #[Test]
    public function a_solved_livewire_pass_does_not_carry_to_another_component_in_the_batch(): void
    {
        $make = fn (string $message): object => new class($message)
        {
            use WithFormShield;

            public string $name = 'Jane';

            /** @var list<array{0: string, 1: array<string, mixed>}> */
            public array $dispatched = [];

            public function __construct(public string $message) {}

            public function all(): array
            {
                return ['name' => $this->name, 'message' => $this->message];
            }

            protected function formShieldProfile(): string
            {
                return 'contact';
            }

            public function save(): Verdict
            {
                return $this->inspectFormShield();
            }

            public function dispatch(string $event, mixed ...$params): void
            {
                $this->dispatched[] = [$event, $params];
            }
        };

        $first = $make('Please send a quote for the hosting plan for my shop.');
        $second = $make('A different message, about a different hosting plan entirely.');
        $first->formShield = FormShield::fields('contact');
        $second->formShield = FormShield::fields('contact');
        $this->travel(20)->seconds();
        $livewire = fn () => $this->app->instance('request', Request::create('/livewire/update', 'POST', server: ['HTTP_USER_AGENT' => 'Mozilla/5.0', 'HTTP_X_LIVEWIRE' => 'true']));

        $livewire();
        self::assertSame(Action::Challenge, $first->save()->action);
        $params = $first->dispatched[0][1];
        $this->postJson($params['url'], ['solution' => $this->solveFormShieldChallenge($params['payload'])])->assertOk();

        // One Livewire request, both components. The second names the first's
        // parked id in its client-writable state; it must not share the pass.
        $livewire();
        $second->formShield['_fs_parked'] = $params['parkedId'];

        self::assertTrue($first->save()->passes());
        self::assertSame(Action::Challenge, $second->save()->action);
    }
}

/** The CSRF check as it runs outside tests: Laravel skips it while unit tests run. */
final class StrictCsrf extends VerifyCsrfToken
{
    protected function runningUnitTests()
    {
        return false;
    }
}

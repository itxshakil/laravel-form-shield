<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\Route;
use Itxshakil\FormShield\Actor;
use Itxshakil\FormShield\Agents\SignatureVerifier;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Enums\Reason;
use Itxshakil\FormShield\Events\SignalFailed;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Tests\Concerns\FakesAgentDirectory;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

final class AgentPolicyTest extends TestCase
{
    use FakesAgentDirectory;

    private const AGENT = 'agent:signature-agent.test';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('form-shield.profiles.contact', []);

        $this->fakeAgentDirectory();
        $this->publishTestKey();
    }

    protected function tearDown(): void
    {
        Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);

        parent::tearDown();
    }

    /**
     * A POST signed by the test agent, the way a Web Bot Auth agent signs it.
     *
     * @param  array<string, mixed>  $payload
     * @param  array<string, string>  $server
     */
    private function signedRequest(array $payload, array $server = []): Request
    {
        $now = Carbon::now()->getTimestamp();

        return $this->sign(
            $this->unsignedRequest($payload, $server),
            'sig1',
            '"@authority" "signature-agent";key="sig1"',
            sprintf(';created=%d;expires=%d;keyid="%s";tag="web-bot-auth"', $now, $now + 300, self::TEST_KEY_ID),
            ['"@authority": example.com', '"signature-agent";key="sig1": "https://signature-agent.test"'],
        );
    }

    /**
     * @param  array<string, mixed>  $payload
     * @param  array<string, string>  $server
     */
    private function unsignedRequest(array $payload, array $server = []): Request
    {
        return Request::create('https://example.com/contact', 'POST', $payload, server: $server + ['REMOTE_ADDR' => '203.0.113.9']);
    }

    /** @return array<string, string> What an agent posts: the form's own fields, without the token the shield script handles. */
    private function agentPayload(): array
    {
        return [
            'name' => 'Jane Doe',
            'email' => 'jane@example.com',
            'message' => 'Hello, I would like a quote for hosting my small business website.',
        ];
    }

    /** @return array<string, mixed> A form rendered a second ago, posted without running the shield script. */
    private function fastPayloadWithoutJs(): array
    {
        return [...$this->agentPayload(), ...$this->formShieldFields(1, withJs: false, profile: 'contact')];
    }

    private function inspect(Request $request): Verdict
    {
        return FormShield::inspect($request, 'contact');
    }

    /** @return list<string> */
    private function signals(Verdict $verdict): array
    {
        return array_map(static fn (Finding $finding): string => $finding->signal, $verdict->findings);
    }

    #[Test]
    public function an_allowed_agent_skips_timing_and_js_penalties(): void
    {
        FormShield::policy('contact')->allowAgents(['signature-agent.test']);

        $unsigned = $this->inspect($this->unsignedRequest($this->fastPayloadWithoutJs()));
        self::assertSame(Action::Quarantine, $unsigned->action);
        self::assertContains('too_fast', $this->signals($unsigned));

        $fast = $this->inspect($this->signedRequest($this->fastPayloadWithoutJs()));
        self::assertSame(Action::Allow, $fast->action);
        self::assertSame(self::AGENT, (string) $fast->actor);
        self::assertSame([], array_intersect(['too_fast', 'no_js', 'no_token'], $this->signals($fast)));

        // No token at all: an allowed agent never ran the page's script.
        $tokenless = $this->inspect($this->signedRequest($this->agentPayload()));
        self::assertSame(Action::Allow, $tokenless->action);
        self::assertSame(self::AGENT, (string) $tokenless->actor);
        self::assertNotContains('no_token', $this->signals($tokenless));
    }

    #[Test]
    public function allow_waives_the_header_and_behaviour_signals_that_score_keeps(): void
    {
        $payload = [...$this->agentPayload(), '_fs_behaviour' => 'v1.200.0.1'];
        $server = ['HTTP_ORIGIN' => 'https://elsewhere.example'];

        FormShield::policy('contact')->scoreAgents();
        $scored = $this->inspect($this->signedRequest([...$payload, ...$this->formShieldFields(30, withJs: false, profile: 'contact')], $server));
        self::assertContains('header_mismatch', $this->signals($scored));
        self::assertContains('behaviour', $this->signals($scored));

        FormShield::policy('contact')->allowAgents(['signature-agent.test']);
        $allowed = $this->inspect($this->signedRequest($payload, $server));
        self::assertNotContains('header_mismatch', $this->signals($allowed));
        self::assertNotContains('behaviour', $this->signals($allowed));
    }

    #[Test]
    public function a_signature_relayed_from_another_site_gets_nothing_waived(): void
    {
        FormShield::policy('contact')->allowAgents(['signature-agent.test']);
        // trustProxies('*'): the connecting client is trusted to name the host.
        Request::setTrustedProxies(['203.0.113.9'], Request::HEADER_X_FORWARDED_FOR | Request::HEADER_X_FORWARDED_HOST | Request::HEADER_X_FORWARDED_PROTO);
        $now = Carbon::now()->getTimestamp();

        $relayed = $this->sign(
            $this->unsignedRequest($this->agentPayload(), ['HTTP_X_FORWARDED_HOST' => 'attacker.example']),
            'sig1',
            '"@authority" "signature-agent";key="sig1"',
            sprintf(';created=%d;expires=%d;keyid="%s";tag="web-bot-auth"', $now, $now + 300, self::TEST_KEY_ID),
            ['"@authority": attacker.example', '"signature-agent";key="sig1": "https://signature-agent.test"'],
        );

        $verdict = $this->inspect($relayed);

        self::assertSame('unknown', (string) $verdict->actor);
        self::assertSame(Action::Quarantine, $verdict->action);
        self::assertContains('no_token', $this->signals($verdict));
    }

    #[Test]
    public function any_path_on_an_allowlisted_host_is_not_that_identity(): void
    {
        // Anyone who can put a file on the agent's host publishes a key set there.
        $uploaded = 'https://signature-agent.test/uploads/mallory/keys.json';
        $this->publishTestKey($uploaded);
        $now = Carbon::now()->getTimestamp();
        $signed = fn (): Request => $this->sign(
            $this->unsignedRequest($this->agentPayload()),
            'sig1',
            '"@authority" "signature-agent";key="sig1"',
            sprintf(';created=%d;expires=%d;keyid="%s";tag="web-bot-auth"', $now, $now + 300, self::TEST_KEY_ID),
            ['"@authority": example.com', '"signature-agent";key="sig1": "'.$uploaded.'"'],
            'sig1="'.$uploaded.'"',
        );

        FormShield::policy('contact')->allowAgents(['signature-agent.test']);
        $verdict = $this->inspect($signed());
        self::assertSame('agent:signature-agent.test/uploads/mallory/keys.json', (string) $verdict->actor);
        self::assertSame(Action::Quarantine, $verdict->action);
        self::assertContains('no_token', $this->signals($verdict));

        // Named exactly, it is that identity; the host is compared without regard to case.
        FormShield::policy('contact')->allowAgents(['Signature-Agent.test/uploads/mallory/keys.json']);
        self::assertSame(Action::Allow, $this->inspect($signed())->action);

        // The path is compared byte for byte.
        FormShield::policy('contact')->allowAgents(['signature-agent.test/uploads/Mallory/keys.json']);
        self::assertSame(Action::Quarantine, $this->inspect($signed())->action);
    }

    #[Test]
    public function an_agent_still_hits_rate_caps(): void
    {
        config()->set('form-shield.rate_limits.per_ip_per_day', 1);
        FormShield::policy('contact')->allowAgents(['signature-agent.test']);

        self::assertSame(Action::Allow, $this->inspect($this->signedRequest($this->agentPayload()))->action);

        $second = $this->inspect($this->signedRequest($this->agentPayload()));
        self::assertSame(Action::RateLimited, $second->action);
        self::assertNotNull($second->retryAfter);
    }

    #[Test]
    public function an_agent_is_still_banned(): void
    {
        FormShield::policy('contact')->banAfter(1, 3600);

        // A quarantine as an unsigned sender earns the ban.
        $this->inspect($this->unsignedRequest(['name' => 'Bot']));

        FormShield::policy('contact')->allowAgents(['signature-agent.test']);
        self::assertSame(Action::Ban, $this->inspect($this->signedRequest($this->agentPayload()))->action);
    }

    #[Test]
    public function a_blocked_agent_is_quarantined_silently(): void
    {
        FormShield::policy('contact')->blockAgents()->banAfter(1, 3600);

        $verdict = $this->inspect($this->signedRequest($this->agentPayload()));

        self::assertSame(Action::Quarantine, $verdict->action);
        self::assertTrue($verdict->isSpam);
        self::assertSame(self::AGENT, (string) $verdict->actor);
        self::assertSame(Reason::AgentBlocked->value, $verdict->reason);
        self::assertTrue($verdict->findings[0]->hard);

        // A block is about this form: it is no strike toward a ban on every form.
        self::assertSame(Action::Quarantine, $this->inspect($this->signedRequest($this->agentPayload()))->action);

        // The response is the app's own success response, as for any quarantine.
        Route::post('/contact', static fn (Request $request): array => [
            'thanks' => true,
            'reason' => $request->spamVerdict()?->reason,
            'actor' => (string) $request->spamVerdict()?->actor,
        ])->middleware('form-shield:contact');
        $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.10']);
        $now = Carbon::now()->getTimestamp();
        $params = sprintf('("@authority" "signature-agent";key="sig1");created=%d;expires=%d;keyid="%s";tag="web-bot-auth"', $now, $now + 300, self::TEST_KEY_ID);
        $base = implode("\n", ['"@authority": localhost', '"signature-agent";key="sig1": "https://signature-agent.test"', '"@signature-params": '.$params]);

        $this->withHeaders([
            'Signature-Agent' => 'sig1="https://signature-agent.test"',
            'Signature-Input' => 'sig1='.$params,
            'Signature' => 'sig1=:'.base64_encode(sodium_crypto_sign_detached($base, $this->secretKey())).':',
        ])->post('https://localhost/contact', $this->agentPayload())
            ->assertOk()
            ->assertExactJson(['thanks' => true, 'reason' => Reason::AgentBlocked->value, 'actor' => self::AGENT]);
    }

    #[Test]
    public function the_actor_is_stored(): void
    {
        config()->set('form-shield.store.auto', true);
        (require __DIR__.'/../../database/migrations/create_form_shield_submissions_table.php.stub')->up();
        FormShield::policy('contact')->allowAgents(['signature-agent.test']);

        $this->inspect($this->signedRequest($this->agentPayload()));
        $this->inspect($this->unsignedRequest($this->humanPayload(profile: 'contact')));

        self::assertSame([self::AGENT], ShieldSubmission::query()->actorType('agent')->pluck('spam_actor')->all());
        self::assertSame(['human'], ShieldSubmission::query()->actorType('human')->pluck('spam_actor')->all());
    }

    #[Test]
    public function an_allowed_agent_is_still_quarantined_on_content(): void
    {
        FormShield::policy('contact')->allowAgents(['signature-agent.test']);

        $verdict = $this->inspect($this->signedRequest([
            ...$this->agentPayload(),
            'name' => 'Visit https://cheap-pills.example now',
            'message' => 'Get xKqLmPzRwT and dfghjklsqw today',
        ]));

        self::assertSame(Action::Quarantine, $verdict->action);
        self::assertSame(self::AGENT, (string) $verdict->actor);
        self::assertContains('url_in_name', $this->signals($verdict));
        self::assertContains('gibberish', $this->signals($verdict));
    }

    #[Test]
    public function edge_verified_bots_follow_the_same_policy(): void
    {
        config()->set('form-shield.edge.cloudflare.verified_bot_header', 'X-Edge-Verified-Bot');
        config()->set('form-shield.edge.cloudflare.verified_bot_category_header', 'X-Edge-Bot-Category');
        config()->set('form-shield.edge.secret_header', 'X-Edge-Secret');
        config()->set('form-shield.edge.secret', 'edge-secret');
        Request::setTrustedProxies(['10.0.0.1'], Request::HEADER_X_FORWARDED_FOR);
        $edge = ['REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5', 'HTTP_X_EDGE_VERIFIED_BOT' => 'true', 'HTTP_X_EDGE_BOT_CATEGORY' => 'Search Engine', 'HTTP_X_EDGE_SECRET' => 'edge-secret'];

        FormShield::policy('contact')->blockAgents();
        $blocked = $this->inspect($this->unsignedRequest($this->agentPayload(), $edge));
        self::assertSame(Action::Quarantine, $blocked->action);
        self::assertSame(Reason::AgentBlocked->value, $blocked->reason);
        self::assertSame('agent:cloudflare-verified:search-engine', (string) $blocked->actor);

        FormShield::policy('contact')->allowAgents(['cloudflare-verified:search-engine']);
        $allowed = $this->inspect($this->unsignedRequest($this->agentPayload(), $edge));
        self::assertSame(Action::Allow, $allowed->action);

        // Scored by default, and unlisted, so it is scored like anyone.
        FormShield::policy('contact')->scoreAgents();
        $unlisted = $this->inspect($this->unsignedRequest($this->fastPayloadWithoutJs(), $edge));
        self::assertSame('agent:cloudflare-verified:search-engine', (string) $unlisted->actor);
        self::assertSame(Action::Quarantine, $unlisted->action);
        self::assertContains('too_fast', $this->signals($unlisted));

        // Listed under score, it skips the timing and JS penalties, but the token is still required.
        config()->set('form-shield.profiles.edge', ['agent_policy' => 'score', 'allowed_agents' => ['cloudflare-verified:search-engine']]);
        $scored = FormShield::inspect($this->unsignedRequest([...$this->agentPayload(), ...$this->formShieldFields(1, withJs: false, profile: 'edge')], $edge), 'edge');
        self::assertSame(Action::Allow, $scored->action);
        self::assertSame([], array_intersect(['too_fast', 'no_js'], $this->signals($scored)));
        $tokenless = FormShield::inspect($this->unsignedRequest($this->agentPayload(), $edge), 'edge');
        self::assertSame(Action::Quarantine, $tokenless->action);
        self::assertContains('no_token', $this->signals($tokenless));

        // A Web Bot Auth identity names the agent more precisely than the edge.
        $signed = $this->inspect($this->signedRequest($this->agentPayload(), $edge));
        self::assertSame(self::AGENT, (string) $signed->actor);
    }

    #[Test]
    public function allow_list_restricts_identities(): void
    {
        FormShield::policy('contact')->allowAgents(['Signature-Agent.test']);
        self::assertSame(Action::Allow, $this->inspect($this->signedRequest($this->agentPayload()))->action);

        // An unlisted agent is scored, so it still needs a token.
        FormShield::policy('contact')->allowAgents(['other-agent.example']);
        $unlisted = $this->inspect($this->signedRequest($this->agentPayload()));
        self::assertSame(Action::Quarantine, $unlisted->action);
        self::assertSame(self::AGENT, (string) $unlisted->actor);
        self::assertContains('no_token', $this->signals($unlisted));

        // A later allowAgents() call replaces the list.
        FormShield::policy('contact')->allowAgents(['signature-agent.test']);
        self::assertSame(Action::Allow, $this->inspect($this->signedRequest($this->agentPayload()))->action);
    }

    #[Test]
    public function allow_with_no_list_fails_closed_to_score(): void
    {
        // Anyone with a domain can publish keys: verified proves key ownership, not trust.
        FormShield::policy('contact')->allowAgents();
        self::assertSame('score', FormShield::profile('contact')->agentRule(Actor::agent('signature-agent.test')));

        $tokenless = $this->inspect($this->signedRequest($this->agentPayload()));
        self::assertSame(Action::Quarantine, $tokenless->action);
        self::assertSame(self::AGENT, (string) $tokenless->actor);
        self::assertContains('no_token', $this->signals($tokenless));

        // The same in config, at the top level or per profile.
        config()->set('form-shield.agent_policy', 'allow');
        config()->set('form-shield.profiles.quote', ['agent_policy' => 'allow', 'allowed_agents' => []]);
        self::assertContains('no_token', $this->signals(FormShield::inspect($this->signedRequest($this->agentPayload()), 'quote')));
        self::assertContains('no_token', $this->signals(FormShield::inspect($this->signedRequest($this->agentPayload()), 'default')));
    }

    #[Test]
    public function an_unknown_agent_is_scored_like_anyone(): void
    {
        // A self-hosted key set makes a verified agent, not a known one.
        $verdict = $this->inspect($this->signedRequest($this->fastPayloadWithoutJs()));

        self::assertSame(self::AGENT, (string) $verdict->actor);
        self::assertSame(Action::Quarantine, $verdict->action);
        self::assertContains('too_fast', $this->signals($verdict));
        self::assertContains('no_js', $this->signals($verdict));
    }

    #[Test]
    public function a_known_agent_skips_timing_and_js_under_score(): void
    {
        // Known by its listed origin...
        config()->set('form-shield.agents.origins', ['https://signature-agent.test']);
        $byOrigin = $this->inspect($this->signedRequest($this->fastPayloadWithoutJs()));
        self::assertSame(Action::Allow, $byOrigin->action);
        self::assertSame([], array_intersect(['too_fast', 'no_js'], $this->signals($byOrigin)));

        // ...or by its identity in allowed_agents, under score.
        config()->set('form-shield.agents.origins', []);
        config()->set('form-shield.profiles.contact', ['agent_policy' => 'score', 'allowed_agents' => ['signature-agent.test']]);
        $byList = $this->inspect($this->signedRequest($this->fastPayloadWithoutJs()));
        self::assertSame(Action::Allow, $byList->action);
        self::assertSame([], array_intersect(['too_fast', 'no_js'], $this->signals($byList)));
    }

    #[Test]
    public function a_listed_origin_does_not_vouch_for_other_paths_on_it(): void
    {
        $uploaded = 'https://signature-agent.test/uploads/mallory/keys.json';
        $this->publishTestKey($uploaded);
        config()->set('form-shield.agents.origins', ['https://signature-agent.test']);
        $now = Carbon::now()->getTimestamp();

        $verdict = $this->inspect($this->sign(
            $this->unsignedRequest($this->fastPayloadWithoutJs()),
            'sig1',
            '"@authority" "signature-agent";key="sig1"',
            sprintf(';created=%d;expires=%d;keyid="%s";tag="web-bot-auth"', $now, $now + 300, self::TEST_KEY_ID),
            ['"@authority": example.com', '"signature-agent";key="sig1": "'.$uploaded.'"'],
            'sig1="'.$uploaded.'"',
        ));

        self::assertSame('agent:signature-agent.test/uploads/mallory/keys.json', (string) $verdict->actor);
        self::assertContains('too_fast', $this->signals($verdict));
    }

    #[Test]
    public function agents_disabled_means_no_verification(): void
    {
        config()->set('form-shield.agents.enabled', false);
        Queue::fake();
        $this->app->bind(SignatureVerifier::class, static fn (): never => throw new RuntimeException('The verifier must not run.'));
        FormShield::policy('contact')->allowAgents(['signature-agent.test']);

        $verdict = $this->inspect($this->signedRequest($this->fastPayloadWithoutJs()));

        self::assertSame('unknown', (string) $verdict->actor);
        self::assertSame(Action::Quarantine, $verdict->action);
        self::assertContains('too_fast', $this->signals($verdict));
        self::assertNotContains(Finding::SIGNAL_FAILED, $this->signals($verdict));
        Queue::assertNothingPushed();
    }

    #[Test]
    public function a_failing_verifier_fails_open(): void
    {
        Event::fake([SignalFailed::class]);
        $this->app->bind(SignatureVerifier::class, static fn (): never => throw new RuntimeException('The cache is down.'));

        $verdict = $this->inspect($this->signedRequest($this->humanPayload(profile: 'contact')));

        self::assertSame(Action::Allow, $verdict->action);
        self::assertSame('human', (string) $verdict->actor);
        $failed = array_values(array_filter($verdict->findings, static fn (Finding $finding): bool => $finding->signal === Finding::SIGNAL_FAILED));
        self::assertCount(1, $failed);
        self::assertSame('agents', $failed[0]->evidence['signal']);
        Event::assertDispatched(SignalFailed::class, static fn (SignalFailed $event): bool => $event->signal === 'agents');
    }

    #[Test]
    public function score_is_the_default(): void
    {
        self::assertSame('score', Policy::resolve('contact', (array) config('form-shield'))->agentPolicy());
        config()->set('form-shield.agents.origins', ['https://signature-agent.test']);

        // For a known agent, the JS and timing penalties are skipped...
        $fast = $this->inspect($this->signedRequest($this->fastPayloadWithoutJs()));
        self::assertSame(Action::Allow, $fast->action);
        self::assertSame(self::AGENT, (string) $fast->actor);
        self::assertSame([], array_intersect(['too_fast', 'no_js'], $this->signals($fast)));

        // ...but the token is still required.
        $tokenless = $this->inspect($this->signedRequest($this->agentPayload()));
        self::assertSame(Action::Quarantine, $tokenless->action);
        self::assertContains('no_token', $this->signals($tokenless));
    }

    #[Test]
    public function the_policy_can_be_set_in_config(): void
    {
        config()->set('form-shield.profiles.contact', ['agent_policy' => 'allow', 'allowed_agents' => ['signature-agent.test']]);
        self::assertSame(Action::Allow, $this->inspect($this->signedRequest($this->agentPayload()))->action);

        config()->set('form-shield.profiles.contact', ['agent_policy' => 'block']);
        self::assertSame(Reason::AgentBlocked->value, $this->inspect($this->signedRequest($this->agentPayload()))->reason);

        config()->set('form-shield.agent_policy', 'block');
        config()->set('form-shield.profiles.contact', []);
        self::assertSame(Reason::AgentBlocked->value, $this->inspect($this->signedRequest($this->agentPayload()))->reason);
    }

    #[Test]
    public function an_unknown_policy_scores(): void
    {
        config()->set('form-shield.profiles.contact', ['agent_policy' => 'welcome']);

        self::assertSame('score', Policy::resolve('contact', (array) config('form-shield'))->agentPolicy());
    }

    #[Test]
    public function verification_runs_once_per_request(): void
    {
        config()->set('form-shield.rate_limits.per_ip_per_day', 5);
        $request = $this->signedRequest($this->agentPayload());
        $calls = 0;
        $real = $this->app->make(SignatureVerifier::class);
        $this->app->bind(SignatureVerifier::class, static function () use (&$calls, $real): SignatureVerifier {
            $calls++;

            return $real;
        });

        FormShield::throttle($request, 'contact');
        FormShield::inspect($request, 'contact');

        self::assertSame(1, $calls);
    }
}

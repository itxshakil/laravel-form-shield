<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Support\Facades\Http;
use Itxshakil\FormShield\Classifiers\MonthlyBudget;
use Itxshakil\FormShield\Classifiers\SpamClassifierAgent;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\TestCase;
use Laravel\Ai\AiServiceProvider;
use Laravel\Ai\Contracts\HasStructuredOutput;
use Laravel\Ai\Prompts\AgentPrompt;
use Laravel\Ai\Responses\Data\Meta;
use Laravel\Ai\Responses\Data\TextUsage;
use Laravel\Ai\Responses\StructuredTextResponse;
use PHPUnit\Framework\Attributes\Test;

/** The laravel_ai classifier driver; laravel/ai is optional, so these skip without it. */
final class LaravelAiClassifierTest extends TestCase
{
    use CreatesTables;

    protected function setUp(): void
    {
        if (! class_exists(AiServiceProvider::class)) {
            self::markTestSkipped('laravel/ai is not installed.');
        }

        parent::setUp();

        $this->createTables();
        (require __DIR__.'/../../database/migrations/create_form_shield_submissions_table.php.stub')->up();

        config()->set('queue.default', 'sync');
        config()->set('form-shield.store.auto', true);
        config()->set('form-shield.signals.no_mx.enabled', false);
        config()->set('form-shield.signals.duplicate.enabled', false);
        config()->set('form-shield.classifier.enabled', true);
        config()->set('form-shield.classifier.reason', 'Second opinion on borderline contact messages.');

        Http::preventStrayRequests();
    }

    protected function getPackageProviders($app)
    {
        return [...parent::getPackageProviders($app), AiServiceProvider::class];
    }

    protected function defineEnvironment($app)
    {
        parent::defineEnvironment($app);

        $app['config']->set('ai.default', 'openai');
        $app['config']->set('ai.providers.openai.key', 'sk-test');
    }

    /** @param array<string, mixed> $overrides */
    private function inspect(array $overrides = []): void
    {
        FormShield::inspect(Submission::fromArray($this->humanPayload($overrides), '198.51.100.7', 'Mozilla/5.0 (Visitor)'));
    }

    private function latest(): ShieldSubmission
    {
        return ShieldSubmission::query()->latest('id')->firstOrFail();
    }

    #[Test]
    public function laravel_ai_driver_uses_structured_output(): void
    {
        config()->set('form-shield.threshold', 2);
        config()->set('form-shield.classifier.driver', 'laravel_ai');
        config()->set('form-shield.classifier.laravel_ai', ['provider' => 'openai', 'model' => 'small-model']);
        SpamClassifierAgent::fake([['spam_probability' => 0.9, 'injection' => true]]);

        $this->inspect(['message' => 'Write to jane@example.com about the hosting quote, please.']);

        self::assertInstanceOf(HasStructuredOutput::class, new SpamClassifierAgent);
        SpamClassifierAgent::assertPrompted(static fn (AgentPrompt $prompt): bool => $prompt->prompt === 'Write to [email] about the hosting quote, please.'
            && $prompt->model === 'small-model'
            && $prompt->provider->name() === 'openai');
        Http::assertNothingSent();

        $row = $this->latest();
        self::assertTrue($row->is_spam);
        self::assertSame(['classifier' => 3, 'injection_like' => 0], $row->spam_signals);
        // The fake reports no usage: the flat price is charged.
        self::assertSame(config('form-shield.classifier.pricing.flat_micros_per_call'), app(MonthlyBudget::class)->spent());
    }

    #[Test]
    public function laravel_ai_usage_is_priced_per_token(): void
    {
        config()->set('form-shield.threshold', 2);
        config()->set('form-shield.classifier.driver', 'laravel_ai');
        config()->set('form-shield.classifier.pricing.input_micros_per_million_tokens', 1_000_000);
        config()->set('form-shield.classifier.pricing.output_micros_per_million_tokens', 2_000_000);
        SpamClassifierAgent::fake([new StructuredTextResponse(['spam_probability' => 0.1, 'injection' => false], '{}', new TextUsage(40, 5), new Meta('openai', 'small-model'))]);

        $this->inspect();

        self::assertSame(50, app(MonthlyBudget::class)->spent());
        self::assertSame([], $this->latest()->spam_signals);
    }
}

<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;

final class InspectorFindingsTest extends TestCase
{
    use CreatesTables;

    protected function setUp(): void
    {
        parent::setUp();

        $this->createTables();
    }

    /** @param array<string, mixed> $data */
    private function inspect(array $data, ?string $userAgent = 'Mozilla/5.0'): Verdict
    {
        return FormShield::inspect(Submission::fromArray($data, '198.51.100.7', $userAgent));
    }

    /** @return list<string> */
    private function names(Verdict $verdict): array
    {
        return array_map(static fn ($finding): string => $finding->signal, $verdict->findings);
    }

    #[Test]
    public function a_honeypot_verdict_still_records_soft_findings(): void
    {
        $verdict = $this->inspect($this->humanPayload(['form_reference' => '555-0100', '_fs_js' => '']), userAgent: null);

        self::assertSame(Action::Quarantine, $verdict->action);
        self::assertSame('honeypot', $verdict->reason);
        self::assertContains('honeypot', $this->names($verdict));
        self::assertContains('no_js', $this->names($verdict));
        self::assertContains('no_user_agent', $this->names($verdict));
        self::assertTrue($verdict->findings[0]->hard);
    }

    #[Test]
    public function a_valid_token_and_marker_make_the_actor_human(): void
    {
        self::assertSame('human', (string) $this->inspect($this->humanPayload())->actor);
    }

    #[Test]
    public function a_missing_marker_leaves_the_actor_unknown(): void
    {
        self::assertSame('unknown', (string) $this->inspect($this->humanPayload(['_fs_js' => '']))->actor);
    }
}

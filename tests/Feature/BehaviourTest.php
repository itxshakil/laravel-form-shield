<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Http\Request;
use Itxshakil\FormShield\Challenges\SolvedChallenges;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Enums\BuiltInSignal;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Redactor;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

final class BehaviourTest extends TestCase
{
    private function inspect(?string $summary): Verdict
    {
        $payload = $this->humanPayload();

        if ($summary !== null) {
            $payload['_fs_behaviour'] = $summary;
        }

        return FormShield::inspect(Submission::fromArray($payload, '198.51.100.9', 'Mozilla/5.0'));
    }

    private function finding(Verdict $verdict): ?Finding
    {
        foreach ($verdict->findings as $finding) {
            if ($finding->signal === 'behaviour') {
                return $finding;
            }
        }

        return null;
    }

    #[Test]
    public function the_behaviour_field_is_a_shield_field(): void
    {
        self::assertSame('_fs_behaviour', FormShield::fieldNames()['behaviour']);
        self::assertSame(['form_reference', '_fs_started', '_fs_js', '_fs_behaviour'], array_keys(FormShield::fields()));
        self::assertSame('', FormShield::fields()['_fs_behaviour']);
        self::assertSame(FormShield::fieldNames(), FormShield::fieldSet()['names']);
    }

    #[Test]
    public function a_fast_paste_only_submission_fires(): void
    {
        $finding = $this->finding($this->inspect('v1.900.0.1'));

        self::assertSame(BuiltInSignal::Behaviour->value, $finding?->signal);
        self::assertSame(['paste_only' => true, 'fast' => true], $finding->evidence);
        self::assertSame(1, $finding->weight);
        self::assertSame(Finding::REPORT, $finding->mode);
    }

    #[Test]
    public function the_evidence_never_carries_the_raw_numbers(): void
    {
        $verdict = $this->inspect('v1.1234.0.1');

        self::assertNotNull($this->finding($verdict));
        self::assertStringNotContainsString('1234', (string) json_encode($verdict));
    }

    #[Test]
    public function report_mode_leaves_the_action_and_score_alone(): void
    {
        $verdict = $this->inspect('v1.100.0.1');

        self::assertSame(Action::Allow, $verdict->action);
        self::assertSame(0, $verdict->score);
    }

    /** @return iterable<string, array{string}> */
    public static function humanSummaries(): iterable
    {
        yield 'typed quickly' => ['v1.900.40.0'];
        yield 'pasted slowly' => ['v1.1500.0.1'];
        yield 'pasted and typed' => ['v1.900.12.0'];
        yield 'typed slowly' => ['v1.42000.180.0'];
    }

    #[Test]
    #[DataProvider('humanSummaries')]
    public function human_summaries_do_not_fire(string $summary): void
    {
        self::assertNull($this->finding($this->inspect($summary)));
    }

    #[Test]
    public function min_ms_is_an_option(): void
    {
        config()->set('form-shield.signals.behaviour.options.min_ms', 3000);

        self::assertNotNull($this->finding($this->inspect('v1.2500.0.1')));
    }

    /** @return iterable<string, array{string|null}> */
    public static function absentOrMalformed(): iterable
    {
        yield 'no field (no JavaScript, an old cached page)' => [null];
        yield 'empty (no interaction)' => [''];
        yield 'unknown version' => ['v2.100.0.1'];
        yield 'missing part' => ['v1.100.1'];
        yield 'negative' => ['v1.-5.0.1'];
        yield 'not a flag' => ['v1.100.0.2'];
        yield 'too long a number' => ['v1.99999999999.0.1'];
        yield 'trailing data' => ['v1.100.0.1.9'];
    }

    #[Test]
    #[DataProvider('absentOrMalformed')]
    public function an_absent_or_malformed_summary_stays_silent(?string $summary): void
    {
        self::assertNull($this->finding($this->inspect($summary)));
    }

    #[Test]
    public function an_array_summary_stays_silent(): void
    {
        $payload = [...$this->humanPayload(), '_fs_behaviour' => ['v1.100.0.1']];

        $verdict = FormShield::inspect(Submission::fromArray($payload, '198.51.100.9', 'Mozilla/5.0'));

        self::assertNull($this->finding($verdict));
    }

    #[Test]
    public function the_summary_is_never_stored(): void
    {
        $submission = Submission::fromArray([...$this->humanPayload(), '_fs_behaviour' => 'v1.900.0.1']);

        self::assertArrayNotHasKey('_fs_behaviour', Redactor::payload($submission, FormShield::profile()));
    }

    #[Test]
    public function the_summary_is_not_part_of_the_input_bound_to_a_challenge_pass(): void
    {
        $hashes = app(SolvedChallenges::class);
        $input = ['email' => 'jane@example.com', 'message' => 'Hello'];

        self::assertSame($hashes->inputHash($input), $hashes->inputHash([...$input, '_fs_behaviour' => 'v1.900.3.0']));
    }

    #[Test]
    public function the_summary_does_not_trip_unexpected_fields(): void
    {
        config()->set('form-shield.allowed_fields', ['name', 'email', 'message']);

        $verdict = $this->inspect('v1.9000.40.0');

        self::assertNotContains('unexpected_fields', array_map(static fn (Finding $finding): string => $finding->signal, $verdict->findings));
    }

    #[Test]
    public function the_field_name_is_configurable(): void
    {
        config()->set('form-shield.fields.behaviour', 'hb');

        $payload = [...$this->humanPayload(), 'hb' => 'v1.100.0.1'];
        $verdict = FormShield::inspect(Request::create('/contact', 'POST', $payload, server: ['HTTP_USER_AGENT' => 'Mozilla/5.0']));

        self::assertNotNull($this->finding($verdict));
    }
}

<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use InvalidArgumentException;
use Itxshakil\FormShield\Actor;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\Fixtures\Inquiry;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;

final class PrivacyTest extends TestCase
{
    use CreatesTables;

    protected function setUp(): void
    {
        parent::setUp();

        $this->createTables();
        (require __DIR__.'/../../database/migrations/create_form_shield_submissions_table.php.stub')->up();
        (require __DIR__.'/../../database/migrations/create_form_shield_reputation_table.php.stub')->up();

        config()->set('form-shield.profiles.contact', []);
    }

    private function log(string $email, string $message = 'Hello there', ?Inquiry $subject = null): ShieldSubmission
    {
        $record = FormShield::record(Submission::fromArray(['email' => $email, 'message' => $message], '203.0.113.9'), Verdict::flagged('honeypot'), $subject);
        self::assertInstanceOf(ShieldSubmission::class, $record);

        return $record;
    }

    private function reputation(string $kind, string $key, ?string $sender = null): void
    {
        DB::table('form_shield_reputation')->insert(['kind' => $kind, 'key' => $key, 'spam' => 1, 'ham' => 0, 'sender' => $sender, 'seen_at' => Carbon::now(), 'updated_at' => Carbon::now()]);
    }

    /** @return array<string, mixed> */
    private function export(string $email, array $options = []): array
    {
        self::assertSame(0, Artisan::call('form-shield:privacy:export', ['email' => $email, ...$options]));

        return json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);
    }

    #[Test]
    public function export_finds_rows_by_email(): void
    {
        $mine = $this->log('Jane@Example.com', 'My question about hosting');
        $this->log('someone@example.com');
        $this->reputation('email', Hasher::email('jane@example.com'));
        $this->reputation('email_domain', Hasher::domain('example.com'));
        $this->reputation('fingerprint', str_repeat('a', 16), Hasher::email('jane@example.com'));
        $this->reputation('fingerprint', str_repeat('b', 16), Hasher::email('someone@example.com'));

        // Hashes only: the raw email column is empty.
        self::assertNull($mine->fresh()?->email);

        $export = $this->export(' jane@EXAMPLE.com ');

        self::assertSame(Hasher::email('jane@example.com'), $export['email_hash']);
        self::assertCount(1, $export['log']);
        self::assertSame($mine->id, $export['log'][0]['id']);
        self::assertSame('My question about hosting', $export['log'][0]['payload']['message']);
        self::assertSame('honeypot', $export['log'][0]['spam_reason']);
        self::assertCount(2, $export['reputation']);
        self::assertSame('email', $export['reputation'][0]['kind']);
        // The campaign fingerprint of a message they sent.
        self::assertSame('fingerprint', $export['reputation'][1]['kind']);
        self::assertSame(str_repeat('a', 16), $export['reputation'][1]['key']);
    }

    #[Test]
    public function the_export_file_is_private_and_never_overwritten_silently(): void
    {
        $this->log('jane@example.com');
        $path = sys_get_temp_dir().'/form-shield-export-'.uniqid().'.json';
        $export = ['email' => 'jane@example.com', '--output' => $path];

        try {
            self::assertSame(0, Artisan::call('form-shield:privacy:export', $export));
            // Personal data: readable by the owner only.
            self::assertSame(0600, fileperms($path) & 0777);

            file_put_contents($path, 'keep me');
            self::assertSame(1, Artisan::call('form-shield:privacy:export', $export));
            self::assertStringContainsString('--force', Artisan::output());
            self::assertSame('keep me', file_get_contents($path));

            chmod($path, 0644);
            self::assertSame(0, Artisan::call('form-shield:privacy:export', [...$export, '--force' => true]));
            self::assertArrayHasKey('email_hash', json_decode((string) file_get_contents($path), true, flags: JSON_THROW_ON_ERROR));
            self::assertSame(0600, fileperms($path) & 0777);
        } finally {
            @unlink($path);
        }
    }

    #[Test]
    public function the_export_never_writes_through_a_planted_link(): void
    {
        $this->log('jane@example.com');
        $dir = sys_get_temp_dir().'/form-shield-export-'.uniqid();
        mkdir($dir);
        file_put_contents($dir.'/victim', 'keep me');
        symlink($dir.'/victim', $dir.'/export.json');
        $export = ['email' => 'jane@example.com', '--output' => $dir.'/export.json'];

        try {
            self::assertSame(1, Artisan::call('form-shield:privacy:export', $export));
            self::assertSame(0, Artisan::call('form-shield:privacy:export', [...$export, '--force' => true]));

            self::assertFalse(is_link($dir.'/export.json'));
            self::assertSame(0600, fileperms($dir.'/export.json') & 0777);
            self::assertSame('keep me', file_get_contents($dir.'/victim'));
        } finally {
            @unlink($dir.'/export.json');
            @unlink($dir.'/victim');
            @rmdir($dir);
        }
    }

    #[Test]
    public function export_writes_to_a_file_and_covers_app_models(): void
    {
        $inquiry = Inquiry::createWithVerdict(['email' => 'Jane@example.com', 'message' => 'hi'], Verdict::flagged('honeypot'));
        $linked = Inquiry::createWithVerdict(['email' => null], Verdict::flagged('no_token'));
        Inquiry::createWithVerdict(['email' => 'other@example.com'], Verdict::flagged('honeypot'));
        $this->log('jane@example.com', subject: $linked);

        $path = sys_get_temp_dir().'/form-shield-export-'.uniqid().'.json';

        try {
            self::assertSame(0, Artisan::call('form-shield:privacy:export', ['email' => 'jane@example.com', '--model' => [Inquiry::class], '--output' => $path]));
            $export = json_decode((string) file_get_contents($path), true, flags: JSON_THROW_ON_ERROR);
        } finally {
            @unlink($path);
        }

        $ids = array_column($export['models'][Inquiry::class], 'id');
        sort($ids);

        self::assertSame([$inquiry->id, $linked->id], $ids);
        self::assertArrayHasKey('spam_reason', $export['models'][Inquiry::class][0]);
    }

    #[Test]
    public function erase_removes_them(): void
    {
        $mine = $this->log('jane@example.com');
        $other = $this->log('someone@example.com');
        $this->reputation('email', Hasher::email('jane@example.com'));
        $this->reputation('email_domain', Hasher::domain('example.com'));
        $this->reputation('email', Hasher::email('someone@example.com'));
        $this->reputation('fingerprint', str_repeat('a', 16), Hasher::email('jane@example.com'));
        $this->reputation('fingerprint', str_repeat('b', 16), Hasher::email('someone@example.com'));

        $code = Artisan::call('form-shield:privacy:erase', ['email' => 'jane@example.com', '--force' => true]);
        $output = Artisan::output();

        self::assertSame(0, $code, $output);
        self::assertNull(ShieldSubmission::query()->find($mine->id));
        self::assertNotNull(ShieldSubmission::query()->find($other->id));
        self::assertSame(0, DB::table('form_shield_reputation')->where('key', Hasher::email('jane@example.com'))->count());
        // Domain rows are shared with every other sender at the domain.
        self::assertSame(1, DB::table('form_shield_reputation')->where('kind', 'email_domain')->count());
        self::assertSame(1, DB::table('form_shield_reputation')->where('key', Hasher::email('someone@example.com'))->count());
        self::assertMatchesRegularExpression('/Log rows deleted\D+1/', $output);
        self::assertSame([str_repeat('b', 16)], DB::table('form_shield_reputation')->where('kind', 'fingerprint')->pluck('key')->all());
        self::assertMatchesRegularExpression('/Reputation rows deleted\D+2/', $output);
    }

    #[Test]
    public function erase_finds_raw_emails_kept_by_older_rows(): void
    {
        config()->set('form-shield.store.raw_identifiers', true);
        $raw = $this->log('Jane@Example.com');
        ShieldSubmission::query()->whereKey($raw->id)->update(['email_hash' => null]);

        Artisan::call('form-shield:privacy:erase', ['email' => 'jane@example.com', '--force' => true]);

        self::assertNull(ShieldSubmission::query()->find($raw->id));
    }

    #[Test]
    public function erase_asks_first_and_stops_on_no(): void
    {
        $mine = $this->log('jane@example.com');

        $this->artisan('form-shield:privacy:erase', ['email' => 'jane@example.com'])
            ->expectsConfirmation('Erase what Form Shield holds about this email?', 'no')
            ->assertFailed();

        self::assertNotNull(ShieldSubmission::query()->find($mine->id));
    }

    #[Test]
    public function erase_on_app_model_clears_columns_only(): void
    {
        $inquiry = Inquiry::createWithVerdict(['name' => 'Jane', 'email' => 'jane@example.com', 'message' => 'Keep me'], Verdict::flagged('honeypot'));
        $inquiry->markAsSpam('admin');
        $other = Inquiry::createWithVerdict(['email' => 'other@example.com'], Verdict::flagged('honeypot'));

        $code = Artisan::call('form-shield:privacy:erase', ['email' => 'jane@example.com', '--model' => [Inquiry::class], '--force' => true]);

        self::assertSame(0, $code, Artisan::output());

        $fresh = Inquiry::query()->findOrFail($inquiry->id);
        self::assertSame('Jane', $fresh->getAttribute('name'));
        self::assertSame('Keep me', $fresh->getAttribute('message'));
        self::assertFalse($fresh->is_spam);
        self::assertNull($fresh->spam_reason);
        self::assertSame(0, $fresh->spam_score);
        self::assertNull($fresh->spam_signals);
        self::assertNull($fresh->reviewed_at);
        self::assertNull($fresh->reviewed_by);
        self::assertNull($fresh->spam_actor);

        self::assertSame('honeypot', Inquiry::query()->findOrFail($other->id)->spam_reason);
    }

    #[Test]
    public function erase_clears_app_records_found_only_through_the_log(): void
    {
        $linked = Inquiry::createWithVerdict(['email' => null, 'message' => 'Keep me'], Verdict::flagged('honeypot'));
        $row = $this->log('jane@example.com', subject: $linked);

        $code = Artisan::call('form-shield:privacy:erase', ['email' => 'jane@example.com', '--model' => [Inquiry::class], '--force' => true]);

        self::assertSame(0, $code, Artisan::output());
        self::assertNull(ShieldSubmission::query()->find($row->id));

        $fresh = Inquiry::query()->findOrFail($linked->id);
        self::assertNull($fresh->spam_reason);
        self::assertFalse($fresh->is_spam);
        self::assertSame('Keep me', $fresh->getAttribute('message'));
    }

    #[Test]
    public function retention_is_per_policy(): void
    {
        config()->set('form-shield.store.retention_days', 90);
        config()->set('form-shield.profiles.newsletter', ['retain_days' => 30]);
        FormShield::policy('signup')->retainDays(7);

        $rows = [];

        foreach (['default', 'contact', 'newsletter', 'signup', 'undeclared'] as $policy) {
            foreach ([10, 40, 100] as $days) {
                $row = FormShield::record(Submission::fromArray([]), Verdict::make(Action::Quarantine, Actor::unknown(), [new Finding('honeypot', 0, true)], $policy));
                self::assertNotNull($row);
                ShieldSubmission::query()->whereKey($row->getKey())->update(['created_at' => Carbon::now()->subDays($days)]);
                $rows[$policy.':'.$days] = $row->getKey();
            }
        }

        $pruned = (new ShieldSubmission)->prunable()->pluck('id')->all();
        sort($pruned);

        $expected = [
            $rows['default:100'], $rows['contact:100'], $rows['undeclared:100'],
            $rows['newsletter:40'], $rows['newsletter:100'],
            $rows['signup:10'], $rows['signup:40'], $rows['signup:100'],
        ];
        sort($expected);

        self::assertSame($expected, $pruned);
        self::assertSame(7, FormShield::profile('signup')->retainDays());
        self::assertSame(90, FormShield::profile('contact')->retainDays());
    }

    #[Test]
    public function doctor_warns_on_raw_identifiers(): void
    {
        Artisan::call('form-shield:doctor');
        self::assertDoesNotMatchRegularExpression('/Raw identifiers \.+ WARN/', Artisan::output());

        config()->set('form-shield.store.raw_identifiers', true);

        Artisan::call('form-shield:doctor');
        self::assertMatchesRegularExpression('/Raw identifiers \.+ WARN/', Artisan::output());
    }

    #[Test]
    public function doctor_warns_on_a_missing_hash_key(): void
    {
        config()->set('form-shield.hash_key', null);

        Artisan::call('form-shield:doctor');

        self::assertMatchesRegularExpression('/FORM_SHIELD_HASH_KEY \.+ WARN/', Artisan::output());
    }

    #[Test]
    public function doctor_warns_on_an_outbound_call_without_a_reason(): void
    {
        Artisan::call('form-shield:doctor');
        self::assertStringNotContainsString('Outbound', Artisan::output());

        config()->set('form-shield.signals.no_mx.options.inline', true);
        config()->set('form-shield.challenge.driver', 'turnstile');
        config()->set('form-shield.challenge.turnstile.site_key', 'site');
        config()->set('form-shield.challenge.turnstile.secret', 'secret');

        Artisan::call('form-shield:doctor');
        $output = Artisan::output();
        self::assertMatchesRegularExpression('/Outbound \[no_mx inline\] \.+ WARN/', $output);
        self::assertMatchesRegularExpression('/Outbound \[turnstile challenge\] \.+ WARN/', $output);

        config()->set('form-shield.signals.no_mx.options.reason', 'Catch typos in addresses before we reply.');
        config()->set('form-shield.challenge.turnstile.reason', 'Grey-zone visitors on the signup form.');

        Artisan::call('form-shield:doctor');
        $output = Artisan::output();
        self::assertMatchesRegularExpression('/Outbound \[no_mx inline\] \.+ OK/', $output);
        self::assertMatchesRegularExpression('/Outbound \[turnstile challenge\] \.+ OK/', $output);
    }

    #[Test]
    public function a_policy_names_its_threat_and_the_verdict_carries_it(): void
    {
        FormShield::policy('contact')->threat('oat-017');

        self::assertSame('OAT-017', FormShield::profile('contact')->threat());
        self::assertNull(FormShield::profile('default')->threat());

        $verdict = FormShield::inspect(Submission::fromArray($this->humanPayload(profile: 'contact')), 'contact');
        self::assertSame('OAT-017', $verdict->threat);

        $this->expectException(InvalidArgumentException::class);
        FormShield::policy('contact')->threat('OAT-999');
    }

    #[Test]
    public function report_groups_by_threat(): void
    {
        FormShield::policy('contact')->threat('OAT-017');
        FormShield::policy('signup')->threat('OAT-019');

        $make = static fn (string $policy, bool $spam): Verdict => Verdict::make(
            $spam ? Action::Quarantine : Action::Allow,
            Actor::unknown(),
            $spam ? [new Finding('honeypot', 0, true)] : [],
            $policy,
        );

        Inquiry::createWithVerdict([], $make('contact', true))->markAsSpam('admin');
        Inquiry::createWithVerdict([], $make('contact', true));
        Inquiry::createWithVerdict([], $make('contact', false));
        // Quarantined, then released: is_spam is what is true now.
        Inquiry::createWithVerdict([], $make('signup', true))->markAsHam('admin');
        Inquiry::createWithVerdict([], $make('default', true));

        Artisan::call('form-shield:report', ['model' => Inquiry::class]);
        $output = Artisan::output();

        self::assertStringContainsString('By threat', $output);
        self::assertMatchesRegularExpression('/OAT-017 Spamming\s*\|\s*3\s*\|\s*2\s*\|\s*1\s*\|\s*0/', $output);
        self::assertMatchesRegularExpression('/OAT-019 Account Creation\s*\|\s*1\s*\|\s*0\s*\|\s*1\s*\|\s*1/', $output);
        self::assertMatchesRegularExpression('/none\s*\|\s*1\s*\|\s*1\s*\|\s*0\s*\|\s*0/', $output);

        Artisan::call('form-shield:report', ['model' => Inquiry::class, '--json' => true]);
        $json = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame(3, $json['threats']['OAT-017']['submissions']);
        self::assertSame('Spamming', $json['threats']['OAT-017']['name']);

        Artisan::call('form-shield:digest', ['model' => Inquiry::class, '--dry-run' => true]);
        $digest = Artisan::output();
        self::assertStringContainsString('By threat: OAT-017 Spamming (1), none (1).', $digest);
    }

    #[Test]
    public function report_leaves_the_threat_section_out_when_no_policy_names_one(): void
    {
        Inquiry::createWithVerdict([], Verdict::flagged('honeypot'))->markAsSpam('admin');

        Artisan::call('form-shield:report', ['model' => Inquiry::class]);

        self::assertStringNotContainsString('By threat', Artisan::output());
    }
}

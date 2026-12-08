<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Database;

use Illuminate\Database\Schema\Blueprint;

/**
 * Registers `$table->reputationColumns()`, the schema of the package's
 * `form_shield_reputation` table, shared by its create migration and the 2.0
 * upgrade so the two never drift apart.
 *
 * Each row is one piece of local evidence of a `kind` (`ip`, `network`,
 * `email`, `email_domain`, `url_host` or `fingerprint`), under a `key` that is
 * a keyed hash or a keyed fingerprint, never a raw address or message:
 *
 *   - `bucket` narrows a lookup (for a fingerprint, its top 16 bits);
 *   - `spam` and `ham` are counters, stored as floats;
 *   - `policy` scopes a row to one form's policy, when it belongs to one:
 *     the `campaign` signal's fingerprints have one, the review-learned
 *     counters (see ReputationStore) never do;
 *   - `sender` is the keyed hash of who sent a `campaign` fingerprint (their
 *     email, else their address), so one sender counts once;
 *   - `seen_at` is when the evidence was last seen.
 *
 * @internal
 */
final class ReputationTable
{
    public const NAME = 'form_shield_reputation';

    public static function register(): void
    {
        Blueprint::macro('reputationColumns', function (): void {
            /** @var Blueprint $this */
            $this->id();
            $this->string('kind', 16);
            $this->string('key', 64);
            $this->unsignedInteger('bucket')->nullable();
            $this->double('spam')->default(0);
            $this->double('ham')->default(0);
            $this->string('policy', 64)->nullable();
            $this->string('sender', 64)->nullable();
            $this->timestamp('seen_at')->useCurrent();
            $this->timestamp('updated_at')->nullable();

            $this->index(['kind', 'bucket']);
            $this->index(['kind', 'key']);
            $this->index(['kind', 'policy', 'seen_at']);
        });
    }
}

<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Exemptions;

use Illuminate\Database\Eloquent\Model;
use Itxshakil\FormShield\Contracts\SenderExemption;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;

/**
 * An existing customer is never scored. They're the person this must never
 * drop silently, and the soft tier is where the false positives live.
 */
final class KnownSenderExemption implements SenderExemption
{
    public function name(): string
    {
        return 'known_sender';
    }

    public function exempts(Submission $submission, Profile $profile): bool
    {
        if (! $profile->bool('exemption.enabled')) {
            return false;
        }

        $model = $profile->get('exemption.model');
        $column = $profile->string('exemption.column', 'email');
        $emails = $profile->emails($submission);

        // Two different addresses means one is a decoy, and we can't tell which
        // the app stores. Exempting on either would let a bot borrow a customer.
        if (count($emails) !== 1) {
            return false;
        }

        $email = $emails[0];

        if (! is_string($model) || ! is_subclass_of($model, Model::class)) {
            return false;
        }

        $query = $model::query();

        if ($profile->bool('exemption.without_global_scopes')) {
            $query->withoutGlobalScopes();
        }

        return $query->where($column, $email)->exists();
    }
}

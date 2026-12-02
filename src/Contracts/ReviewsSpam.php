<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Itxshakil\FormShield\Verdict;

/**
 * A model that stores submissions with their verdict and takes a reviewer's
 * label. The HasSpamVerdict trait implements every method: declare this
 * interface beside it so code that only knows the model, such as an admin
 * panel, can type against it.
 *
 *     class Inquiry extends Model implements ReviewsSpam
 *     {
 *         use HasSpamVerdict;
 *     }
 */
interface ReviewsSpam
{
    /** Copy a verdict onto the model, unsaved. */
    public function applyVerdict(Verdict $verdict): static;

    /** Label the row spam, as a reviewer: discards its held actions. */
    public function markAsSpam(Authenticatable|int|string|null $by = null): static;

    /** Label the row legitimate, as a reviewer: releases its held actions. */
    public function markAsHam(Authenticatable|int|string|null $by = null): static;

    /** What the detector concluded, whatever a reviewer did later. */
    public function detectorFlagged(): bool;

    public function isReviewed(): bool;

    /** A person ruled this legitimate after the detector flagged it. */
    public function isFalsePositive(): bool;

    /** A person ruled this spam after the detector let it through. */
    public function isMissedSpam(): bool;
}

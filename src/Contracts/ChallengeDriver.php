<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Contracts;

use Itxshakil\FormShield\Challenges\Challenge;

/** Issues a challenge for a parked submission and verifies the visitor's answer. */
interface ChallengeDriver
{
    public function issue(string $parkedId): Challenge;

    /** Whether the solution is valid for this parked submission. A valid solution is spent. */
    public function verify(string $parkedId, string $solution): bool;

    /**
     * The Blade view that renders this challenge for the visitor.
     *
     * @return view-string
     */
    public function view(): string;
}

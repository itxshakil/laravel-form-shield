<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

/**
 * The 1.x name for a resolved per-form settings object.
 *
 * Resolved policies are always instances of this class, so 1.x code that
 * type-hints `Profile` keeps working.
 *
 * @deprecated Use Policy.
 */
final class Profile extends Policy {}

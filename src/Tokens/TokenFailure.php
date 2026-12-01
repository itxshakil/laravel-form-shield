<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tokens;

enum TokenFailure: string
{
    /** No token was sent. */
    case Missing = 'missing';

    /** Not a token this package could have minted. */
    case Malformed = 'malformed';

    /** Right shape and signing key, wrong signature: the token was altered. */
    case BadSignature = 'bad_signature';

    /** A genuine token, minted for another profile. */
    case WrongProfile = 'wrong_profile';

    /** A genuine token, minted for another session. */
    case WrongSession = 'wrong_session';

    /** A single-use token that was already verified once. */
    case Spent = 'spent';

    /** Signed with a key that is no longer in `APP_KEY` or `APP_PREVIOUS_KEYS`. */
    case KeyRotated = 'key_rotated';
}

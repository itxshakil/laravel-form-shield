<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tokens;

enum TokenFailure: string
{
    /** No token was sent. */
    case Missing = 'missing';

    /** Not a token this package could have minted. */
    case Malformed = 'malformed';

    /**
     * Right shape, but no key (APP_KEY or APP_PREVIOUS_KEYS) verifies the
     * signature: the token was altered, or signed with a key that is gone.
     */
    case BadSignature = 'bad_signature';

    /** A genuine token, minted for another profile. */
    case WrongProfile = 'wrong_profile';

    /** A genuine token, minted for another session. */
    case WrongSession = 'wrong_session';

    /** A single-use token that was already verified once. */
    case Spent = 'spent';
}

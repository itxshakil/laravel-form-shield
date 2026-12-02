<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Enums;

use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Signals\Behaviour;
use Itxshakil\FormShield\Signals\BlockedPhrase;
use Itxshakil\FormShield\Signals\BusyNetwork;
use Itxshakil\FormShield\Signals\Campaign;
use Itxshakil\FormShield\Signals\DisposableEmail;
use Itxshakil\FormShield\Signals\DuplicatePayload;
use Itxshakil\FormShield\Signals\EdgeBotScore;
use Itxshakil\FormShield\Signals\ExcessiveLinks;
use Itxshakil\FormShield\Signals\ForeignScript;
use Itxshakil\FormShield\Signals\Gibberish;
use Itxshakil\FormShield\Signals\HeaderMismatch;
use Itxshakil\FormShield\Signals\InjectionLike;
use Itxshakil\FormShield\Signals\LinkMarkup;
use Itxshakil\FormShield\Signals\NoJavaScript;
use Itxshakil\FormShield\Signals\NoMxRecord;
use Itxshakil\FormShield\Signals\NoUserAgent;
use Itxshakil\FormShield\Signals\Reputation;
use Itxshakil\FormShield\Signals\UnexpectedFields;
use Itxshakil\FormShield\Signals\UrlInName;

/**
 * The soft signals that ship with the package. Their values are the keys used
 * in the `signals` config block and in stored signal maps:
 *
 *     'signals' => [BuiltInSignal::NoJavaScript->value => ['weight' => 1]],
 */
enum BuiltInSignal: string
{
    case NoJavaScript = 'no_js';
    case Duplicate = 'duplicate';
    case DisposableEmail = 'disposable_email';
    case ForeignScript = 'foreign_script';
    case NoUserAgent = 'no_user_agent';
    case UrlInName = 'url_in_name';
    case Gibberish = 'gibberish';
    case UnexpectedFields = 'unexpected_fields';
    case NoMxRecord = 'no_mx';
    case ExcessiveLinks = 'excessive_links';
    case LinkMarkup = 'link_markup';
    case BlockedPhrase = 'blocked_phrase';
    case BusyNetwork = 'busy_network';
    case Campaign = 'campaign';
    case InjectionLike = 'injection_like';
    case HeaderMismatch = 'header_mismatch';
    case Behaviour = 'behaviour';
    case Reputation = 'reputation';
    case EdgeBotScore = 'edge_bot_score';

    public function kind(): SignalKind
    {
        return $this === self::NoMxRecord ? SignalKind::Deferred : SignalKind::Soft;
    }

    /** @return class-string<Evaluates> */
    public function signalClass(): string
    {
        return match ($this) {
            self::NoJavaScript => NoJavaScript::class,
            self::Duplicate => DuplicatePayload::class,
            self::DisposableEmail => DisposableEmail::class,
            self::ForeignScript => ForeignScript::class,
            self::NoUserAgent => NoUserAgent::class,
            self::UrlInName => UrlInName::class,
            self::Gibberish => Gibberish::class,
            self::UnexpectedFields => UnexpectedFields::class,
            self::NoMxRecord => NoMxRecord::class,
            self::ExcessiveLinks => ExcessiveLinks::class,
            self::LinkMarkup => LinkMarkup::class,
            self::BlockedPhrase => BlockedPhrase::class,
            self::BusyNetwork => BusyNetwork::class,
            self::Campaign => Campaign::class,
            self::InjectionLike => InjectionLike::class,
            self::HeaderMismatch => HeaderMismatch::class,
            self::Behaviour => Behaviour::class,
            self::Reputation => Reputation::class,
            self::EdgeBotScore => EdgeBotScore::class,
        };
    }
}

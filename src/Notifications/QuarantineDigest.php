<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Notifications;

use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;
use Illuminate\Support\HtmlString;
use Itxshakil\FormShield\Enums\Reason;
use Itxshakil\FormShield\Support\Value;

/**
 * A summary of what Form Shield quarantined, sent by form-shield:digest.
 *
 * Quarantine is silent: the sender sees a normal success message. A real
 * person caught by mistake never knows to try again, so this is how somebody
 * finds out and recovers them.
 */
class QuarantineDigest extends Notification
{
    /**
     * @param  int  $quarantined  New quarantined rows in the window, unreviewed.
     * @param  int  $waiting  Every quarantined row still waiting for review.
     * @param  array<string, int>  $reasons  Quarantined rows per reason, most first.
     * @param  array<string, int>  $signals  How often each soft signal fired on rows quarantined on score, most first.
     * @param  array<string, int>  $wouldHave  How often each report-only rule (`would_*`) fired in the window, most first.
     * @param  array<string, int>  $threats  Quarantined rows per OWASP threat their policy names ('OAT-017 Spamming', or 'none'), most first. Empty when no policy names one.
     */
    public function __construct(
        public readonly int $quarantined,
        public readonly int $waiting,
        public readonly array $reasons,
        public readonly array $signals,
        public readonly int $hours,
        public readonly ?string $reviewUrl = null,
        public readonly array $wouldHave = [],
        public readonly array $threats = [],
    ) {}

    /** @return list<string> */
    public function via(mixed $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(mixed $notifiable): MailMessage
    {
        $app = Value::string(config('app.name'), 'Laravel');

        $message = (new MailMessage)
            ->subject(sprintf('%s: %d %s quarantined', $app, $this->quarantined, $this->quarantined === 1 ? 'submission' : 'submissions'))
            ->line(sprintf(
                'Form Shield quarantined %d %s in the last %s.',
                $this->quarantined,
                $this->quarantined === 1 ? 'submission' : 'submissions',
                $this->hours === 24 ? 'day' : $this->hours.' hours',
            ))
            ->line('Senders saw a normal success message, so a real person caught here won\'t know to try again.');

        // One Markdown list. Separate lines would each render as their own
        // one-item list, and MailMessage collapses newlines in plain strings.
        $message->line(new HtmlString(implode("\n", array_map(
            fn (string $reason, int $count): string => sprintf('- %s: %d', e($this->describe($reason)), $count),
            array_keys($this->reasons),
            $this->reasons,
        ))));

        if ($this->signals !== []) {
            $message->line('Signals behind the score: '.implode(', ', array_map(
                static fn (string $signal, int $count): string => sprintf('%s (%d)', $signal, $count),
                array_keys($this->signals),
                $this->signals,
            )).'.');
        }

        if ($this->wouldHave !== []) {
            $message->line('Report-only, not applied: '.implode(', ', array_map(
                static fn (string $finding, int $count): string => sprintf('%s (%d)', $finding, $count),
                array_keys($this->wouldHave),
                $this->wouldHave,
            )).'.');
        }

        if ($this->threats !== []) {
            $message->line('By threat: '.implode(', ', array_map(
                static fn (string $threat, int $count): string => sprintf('%s (%d)', $threat, $count),
                array_keys($this->threats),
                $this->threats,
            )).'.');
        }

        $message->line(sprintf('Waiting for review in total: %d.', $this->waiting));

        if ($this->reviewUrl !== null && $this->reviewUrl !== '') {
            $message->action('Review quarantined submissions', $this->reviewUrl);
        }

        return $message->line('Mark each one with markAsHam() or markAsSpam(). Those labels are what form-shield:report measures each signal against.');
    }

    /**
     * The Slack incoming-webhook body, as Block Kit.
     * Counts and names only: no input, address or message text.
     *
     * @return array<string, mixed>
     */
    public function toSlack(): array
    {
        $app = Value::string(config('app.name'), 'Laravel');
        $title = sprintf('%s: %d %s quarantined', $app, $this->quarantined, $this->quarantined === 1 ? 'submission' : 'submissions');

        $lines = [
            sprintf('Senders saw a normal success message, so a real person caught here will not know to try again. %d waiting for review in total.', $this->waiting),
            '',
            ...array_map(
                fn (string $reason, int $count): string => sprintf('- %s: %d', $this->mrkdwn($reason), $count),
                array_keys($this->reasons),
                $this->reasons,
            ),
        ];

        foreach (['Signals behind the score' => $this->signals, 'Report-only, not applied' => $this->wouldHave, 'By threat' => $this->threats] as $label => $counts) {
            if ($counts !== []) {
                $lines[] = '';
                $lines[] = $label.': '.implode(', ', array_map(
                    fn (string $name, int $count): string => sprintf('%s (%d)', $this->mrkdwn($name), $count),
                    array_keys($counts),
                    $counts,
                ));
            }
        }

        $blocks = [
            ['type' => 'header', 'text' => ['type' => 'plain_text', 'text' => $title]],
            ['type' => 'section', 'text' => ['type' => 'mrkdwn', 'text' => implode("\n", $lines)]],
        ];

        if ($this->reviewUrl !== null && $this->reviewUrl !== '') {
            $blocks[] = ['type' => 'actions', 'elements' => [[
                'type' => 'button',
                'text' => ['type' => 'plain_text', 'text' => 'Review quarantined submissions'],
                'url' => $this->reviewUrl,
            ]]];
        }

        return ['text' => $title, 'blocks' => $blocks];
    }

    /**
     * The webhook body: counts, names and the review link.
     * No input, address or message text.
     *
     * @return array{quarantined: int, waiting: int, hours: int, reasons: array<string, int>, signals: array<string, int>, would_have: array<string, int>, threats: array<string, int>, review_url: ?string}
     */
    public function toWebhook(): array
    {
        return [
            'quarantined' => $this->quarantined,
            'waiting' => $this->waiting,
            'hours' => $this->hours,
            'reasons' => $this->reasons,
            'signals' => $this->signals,
            'would_have' => $this->wouldHave,
            'threats' => $this->threats,
            'review_url' => $this->reviewUrl !== '' ? $this->reviewUrl : null,
        ];
    }

    private function mrkdwn(string $text): string
    {
        return str_replace(['&', '<', '>'], ['&amp;', '&lt;', '&gt;'], $text);
    }

    private function describe(string $reason): string
    {
        return match ($reason) {
            Reason::Score->value => 'score (several soft signals together)',
            Reason::Honeypot->value => 'honeypot (filled with the shield script off)',
            Reason::NoToken->value => 'no_token (missing or forged token)',
            Reason::TooFast->value => 'too_fast (sent faster than a person types)',
            default => $reason,
        };
    }
}

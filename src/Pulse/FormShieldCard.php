<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Pulse;

use Illuminate\Contracts\Support\Renderable;
use Illuminate\Support\Facades\View;
use Itxshakil\FormShield\Support\Value;
use Laravel\Pulse\Livewire\Card;
use Livewire\Attributes\Lazy;

/**
 * A Pulse card: actions per policy, the top reasons and the top campaigns
 * over the selected period.
 *
 *     <livewire:form-shield-pulse cols="4" rows="2" />
 */
#[Lazy]
final class FormShieldCard extends Card
{
    private const TOP = 10;

    public function render(): Renderable
    {
        [$data, $time, $runAt] = $this->remember(fn (): array => [
            'policies' => $this->policies(),
            'reasons' => $this->top(FormShieldRecorder::REASON),
            'campaigns' => $this->top(FormShieldRecorder::CAMPAIGN),
        ]);

        $data = Value::map($data);

        return View::make('form-shield::pulse.card', [
            'policies' => Value::map($data['policies'] ?? null),
            'reasons' => Value::map($data['reasons'] ?? null),
            'campaigns' => Value::map($data['campaigns'] ?? null),
            'time' => $time,
            'runAt' => $runAt,
            'cols' => $this->cols,
            'rows' => $this->rows,
            'class' => $this->class,
            'expand' => $this->expand,
        ]);
    }

    /** @return array<string, array<string, int>> Actions per policy, busiest policy first. */
    private function policies(): array
    {
        $policies = [];

        foreach ($this->top(FormShieldRecorder::ACTION, 500) as $key => $count) {
            $split = (int) strrpos($key, ':');
            $policies[substr($key, 0, $split)][substr($key, $split + 1)] = $count;
        }

        uasort($policies, static fn (array $a, array $b): int => array_sum($b) <=> array_sum($a));

        return $policies;
    }

    /** @return array<string, int> */
    private function top(string $type, int $limit = self::TOP): array
    {
        $top = [];

        foreach ($this->aggregate($type, 'count', 'count', limit: $limit) as $row) {
            $top[Value::string(data_get($row, 'key'))] = Value::int(data_get($row, 'count'));
        }

        return $top;
    }
}

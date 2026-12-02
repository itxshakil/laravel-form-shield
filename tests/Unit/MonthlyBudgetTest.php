<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Itxshakil\FormShield\Classifiers\MonthlyBudget;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

final class MonthlyBudgetTest extends TestCase
{
    private function budget(): MonthlyBudget
    {
        return $this->app->make(MonthlyBudget::class);
    }

    #[Test]
    public function a_call_in_flight_holds_its_reservation(): void
    {
        config()->set('form-shield.classifier.monthly_cap_micros', 1000);

        // Two workers ask at once: the second must see the first one's cost before it is charged.
        $first = $this->budget()->reserve(600);
        self::assertNotNull($first);
        self::assertSame(600, $this->budget()->spent());
        self::assertNull($this->budget()->reserve(600));
        self::assertSame(600, $this->budget()->spent());

        // The provider reported less: the difference goes back.
        $this->budget()->settle($first, 600, 100);
        self::assertSame(100, $this->budget()->spent());

        $second = $this->budget()->reserve(600);
        self::assertNotNull($second);
        $this->budget()->settle($second, 600, 900);
        self::assertSame(1000, $this->budget()->spent());
        self::assertTrue($this->budget()->reached());
        self::assertNull($this->budget()->reserve(0));
    }

    #[Test]
    public function a_reservation_settles_against_the_month_it_was_made_in(): void
    {
        config()->set('form-shield.classifier.monthly_cap_micros', 1000);
        $this->travelTo('2026-11-30 23:59:59');
        $reservation = $this->budget()->reserve(600);
        self::assertNotNull($reservation);

        $this->travelTo('2026-12-01 00:00:01');
        $this->budget()->settle($reservation, 600, 0);

        self::assertSame(0, $this->budget()->spent());
        $this->travelTo('2026-11-30 23:59:59');
        self::assertSame(0, $this->budget()->spent());
    }
}

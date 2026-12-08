# Testing your app

## Posting a protected form

Without the shield fields, the inspector sees no token and quarantines the submission, quietly, by design.
Add the fields:

```php
use Itxshakil\FormShield\Testing\InteractsWithFormShield;

class ContactTest extends TestCase
{
    use InteractsWithFormShield;

    public function test_a_message_is_delivered(): void
    {
        Mail::fake();

        $this->post('/contact', [
            'email' => 'jane@example.com',
            'message' => 'Hello',
            ...$this->formShieldFields(),
        ])->assertRedirect('/thanks');

        Mail::assertQueued(NewInquiry::class);
    }
}
```

`formShieldFields($secondsAgo = 10, $withJs = true, $profile = 'default')` mints the token in the past, so there's no `sleep()`.
Tokens are bound to the profile they were minted for, so pass the profile of the form you post to: `formShieldFields(profile: 'contact')`.

Set `FORM_SHIELD_DNS_CHECK=false` in `phpunit.xml` so tests never make DNS queries.

A test that posts the same realistic message (ten words or more) from three different emails in one database fires [`campaign`](signals.md#campaigns) (+2).
Tests post from one address, so `busy_network` (+2) may fire beside it, and together they quarantine.
Vary the message, or leave `campaign` out of that profile's `signals`.

The `_fs_js` marker is `Token::marker($token)`, the sha256 of the token with a fixed prefix, not the token itself.
`formShieldFields()` fills it for you, and `withJs: false` leaves it empty, which is the shape a bot sends.

## Faking the inspector

```php
$shield = FormShield::fake();             // every submission passes
$shield = FormShield::fake()->flagAll();  // every submission is spam
$shield = FormShield::fake(Verdict::expired());
$shield = FormShield::fake()->using(fn (Submission $s, string $profile) => ...);

$shield->assertInspected('contact');
$shield->assertInspected('contact', fn (Submission $s) => $s->string('email') === 'jane@example.com');
$shield->assertInspectedTimes(1);
$shield->assertNothingInspected();
```

## Testing quarantine

```php
public function test_spam_is_stored_but_not_mailed(): void
{
    Mail::fake();

    // A bot: no script ran, honeypot filled.
    $this->post('/contact', [...$valid, ...$this->formShieldFields(withJs: false), 'form_reference' => 'bot'])
        ->assertRedirect('/thanks');   // same response as a real message

    $this->assertTrue(Inquiry::sole()->is_spam);
    Mail::assertNothingQueued();
}
```

## Testing a challenge

`solveFormShieldChallenge($payload)` solves a proof-of-work challenge the way the shield script does, so a test can post the answer and see the original submission replayed.
See [challenges](challenges.md#testing-a-challenge).

## Held actions

Release a quarantined row with `markAsHam()` and assert on what the held action did:

```php
$inquiry = Inquiry::sole();

$inquiry->markAsHam();

Mail::assertSent(NewInquiry::class);
```

See [held actions](held-actions.md).

## Livewire

```php
use Itxshakil\FormShield\Token;

$component = Livewire::test(ContactForm::class);

// What the shield script does in the browser on first interaction:
$component->set('formShield._fs_js', Token::marker($component->get('formShield._fs_started')));

$this->travel(10)->seconds();   // past min_seconds

$component->set('email', 'jane@example.com')->call('save');
```

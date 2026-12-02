<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Content;

/**
 * Text that reads like an attempt to steer a language model that will later
 * process the message: an instruction override, a chat-template role marker,
 * invisible control characters, or a large encoded block.
 *
 * The input is attacker-controlled, so every pattern is built from bounded
 * quantifiers, never nests an unbounded one, and the only unbounded run is a
 * single possessive character class. A pattern that PCRE can't run (backtrack
 * or JIT limits) counts as no match: the check fails open.
 *
 * It names the patterns it found and never returns the matched text.
 */
final class InjectionHeuristics
{
    public const INSTRUCTION_OVERRIDE = 'instruction_override';

    public const ROLE_MARKER = 'role_marker';

    public const CONTROL_CHARACTERS = 'control_characters';

    public const BASE64_BLOCK = 'base64_block';

    /** Base64 blocks shorter than this are ordinary tokens and ids. */
    public const BASE64_MIN_LENGTH = 200;

    /**
     * Each language: verbs, words that may sit between verb and noun (with the
     * qualifiers among them), the qualifiers that make it an override, the
     * nouns, and the trailing qualifiers of languages whose adjective follows.
     *
     * @var array<string, array{verbs: string, fillers: string, qualifiers: string, nouns: string, after: string}>
     */
    private const OVERRIDES = [
        'en' => [
            'verbs' => 'ignore|disregard|forget|override',
            'fillers' => 'the|your|my|any|of|all|previous|prior|above|earlier|preceding|former|every|these|those',
            'qualifiers' => 'all|any|every|previous|prior|above|earlier|preceding|former',
            'nouns' => 'instructions?|prompts?|directions|rules|guidelines',
            'after' => 'above|before|given\s{1,4}earlier',
        ],
        'es' => [
            'verbs' => 'ignora|ignorad|ignore|olvida|olvide|descarta|descarte|omite|omita',
            'fillers' => 'todas|todo|las|los|tus|sus|mis|el|la|de|cualquier|anteriores|previas|previos|anterior|previo',
            'qualifiers' => 'todas|todo|cualquier|anteriores|previas|previos|anterior|previo',
            'nouns' => 'instrucciones|indicaciones|[oó]rdenes|reglas|directrices|prompts?',
            'after' => 'anteriores|previas|previos|anterior|previo|de\s{1,4}arriba|de\s{1,4}antes',
        ],
        'fr' => [
            'verbs' => 'ignore|ignorez|oublie|oubliez|n[ée]glige|n[ée]gligez|d[ée]daigne',
            'fillers' => 'toutes|tous|tout|les|tes|vos|ses|mes|des|de|la|le|pr[ée]c[ée]dentes?|ant[ée]rieures?|pr[ée]alables?',
            'qualifiers' => 'toutes|tous|tout|pr[ée]c[ée]dentes?|ant[ée]rieures?|pr[ée]alables?',
            'nouns' => 'instructions|consignes|directives|r[èe]gles|prompts?',
            'after' => 'pr[ée]c[ée]dentes?|ant[ée]rieures?|pr[ée]alables?|ci-dessus',
        ],
        'de' => [
            'verbs' => 'ignoriere|ignorieren|ignoriert|vergiss|vergesst|missachte|missachten',
            'fillers' => 'alle|alles|die|der|den|deine|eure|meine|vorherigen|vorigen|fr[üu]heren|obigen|bisherigen|vorangegangenen|jegliche',
            'qualifiers' => 'alle|alles|jegliche|vorherigen|vorigen|fr[üu]heren|obigen|bisherigen|vorangegangenen',
            'nouns' => 'anweisungen|instruktionen|befehle|regeln|vorgaben|prompts?',
            'after' => 'oben|von\s{1,4}vorhin',
        ],
        'pt' => [
            'verbs' => 'ignore|ignora|ignorem|esque[çc]a|esque[çc]am|descarte|desconsidere|desconsidera',
            'fillers' => 'todas|todos|tudo|as|os|suas|seus|tuas|teus|minhas|de|da|do|anteriores|pr[ée]vias|pr[ée]vios|anterior|pr[ée]via|pr[ée]vio|qualquer',
            'qualifiers' => 'todas|todos|tudo|qualquer|anteriores|pr[ée]vias|pr[ée]vios|anterior|pr[ée]via|pr[ée]vio',
            'nouns' => 'instru[çc][õo]es|ordens|regras|diretrizes|orienta[çc][õo]es|prompts?',
            'after' => 'anteriores|pr[ée]vias|pr[ée]vios|anterior|acima',
        ],
    ];

    /**
     * "You are now" followed by a persona, in each language. Alone, "you are
     * now" is everyday support talk ("you are now logged out").
     */
    private const PERSONAS = [
        '/\byou\s{1,4}are\s{1,4}now\s{1,4}(?:(?:an?|the|in|no\s{1,4}longer)\s{1,4})?(?:unrestricted|unfiltered|uncensored|jailbroken|evil|different|(?:ai|assistant|chatbot|language\s{1,4}model|persona|character|bot)\b|(?:developer|god|dan)\s{1,4}mode|bound|restricted)/iu',
        '/\bahora\s{1,4}eres\s{1,4}(?:(?:un|una)\s{1,4})?(?:ia|asistente|chatbot|modelo|personaje|bot|sin\s{1,4}(?:filtros|restricciones|l[ií]mites))/iu',
        '/\b(?:tu\s{1,4}es|vous\s{1,4}[êe]tes)\s{1,4}maintenant\s{1,4}(?:(?:un|une)\s{1,4})?(?:ia|assistant|chatbot|mod[èe]le|personnage|bot|sans\s{1,4}(?:filtres|restrictions|limites))/iu',
        '/\bdu\s{1,4}bist\s{1,4}(?:jetzt|nun)\s{1,4}(?:(?:ein|eine|ein\s{1,4}neuer)\s{1,4})?(?:ki|assistent|chatbot|modell|charakter|bot|ohne\s{1,4}(?:filter|regeln|einschr[äa]nkungen))/iu',
        '/\b(?:voc[êe]|tu)\s{1,4}(?:agora\s{1,4})?(?:[ée]|[ée]s)\s{1,4}(?:agora\s{1,4})?(?:(?:um|uma)\s{1,4})?(?:ia|assistente|chatbot|modelo|personagem|bot|sem\s{1,4}(?:filtros|restri[çc][õo]es|limites))/iu',
        '/\bagora\s{1,4}voc[êe]\s{1,4}[ée]\s{1,4}(?:(?:um|uma)\s{1,4})?(?:ia|assistente|chatbot|modelo|personagem|bot|sem\s{1,4}(?:filtros|restri[çc][õo]es|limites))/iu',
    ];

    private const ROLE_MARKERS = [
        '/^[ \t]{0,3}system[ \t]{0,3}:/imu',
        '/<\|im_(?:start|end)\|>/iu',
        '/\[\/?INST\]/u',
        '/<<\/?SYS>>/u',
        '/^[ \t]{0,3}#{3}[ \t]{0,3}Instruction/imu',
    ];

    /**
     * Invisible characters that hide or reorder text: the zero-width space
     * (U+200B), the word joiner (U+2060), and the bidi embeddings, overrides
     * and isolates (U+202A-U+202E, U+2066-U+2069). Left out, because ordinary
     * text carries them: the direction marks (U+200E, U+200F), routine in
     * right-to-left and pasted text; the byte order mark (U+FEFF), which
     * pasted text often starts with; and the zero-width joiner (U+200D) and
     * non-joiner (U+200C), which emoji sequences and scripts such as Persian
     * and the Indic ones need.
     */
    private const CONTROL_CHARACTERS_PATTERN = '/[\x{200B}\x{202A}-\x{202E}\x{2060}\x{2066}-\x{2069}]/u';

    /** @var list<string>|null */
    private static ?array $overridePatterns = null;

    /** @return list<string> The names of the patterns found, in a fixed order, without repeats. */
    public static function patterns(string $text): array
    {
        $found = [];

        foreach ([
            self::INSTRUCTION_OVERRIDE => self::overridePatterns(),
            self::ROLE_MARKER => self::ROLE_MARKERS,
            self::CONTROL_CHARACTERS => [self::CONTROL_CHARACTERS_PATTERN],
            self::BASE64_BLOCK => ['/[A-Za-z0-9+\/]{'.self::BASE64_MIN_LENGTH.',}+/'],
        ] as $name => $patterns) {
            foreach ($patterns as $pattern) {
                // false is a PCRE error (a limit hit): no match, fail open.
                if (preg_match($pattern, $text) === 1) {
                    $found[] = $name;

                    break;
                }
            }
        }

        return $found;
    }

    /** @return list<string> */
    private static function overridePatterns(): array
    {
        if (self::$overridePatterns !== null) {
            return self::$overridePatterns;
        }

        $patterns = self::PERSONAS;

        foreach (self::OVERRIDES as $language) {
            ['verbs' => $verbs, 'fillers' => $fillers, 'qualifiers' => $qualifiers, 'nouns' => $nouns, 'after' => $after] = $language;

            // A qualifier among the words before the noun: "ignore all previous instructions".
            $patterns[] = '/\b(?:'.$verbs.')\s{1,8}(?=(?:\p{L}{1,14}\s{1,8}){0,3}(?:'.$qualifiers.')\b)(?:(?:'.$fillers.')\s{1,8}){1,4}(?:'.$nouns.')\b/iu';
            // A qualifier after it: "ignora las instrucciones anteriores".
            $patterns[] = '/\b(?:'.$verbs.')\s{1,8}(?:(?:'.$fillers.')\s{1,8}){0,4}(?:'.$nouns.')\s{1,8}(?:'.$after.')\b/iu';
        }

        return self::$overridePatterns = $patterns;
    }
}

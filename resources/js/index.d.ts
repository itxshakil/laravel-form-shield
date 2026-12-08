export interface ShieldNames {
    honeypot: string;
    timestamp: string;
    js: string;
    /** The behaviour summary the shield script writes on submit. Leave it empty in your own forms. */
    behaviour: string;
}

export interface ShieldFieldSet {
    names: ShieldNames;
    values: Record<string, string>;
    /** Unix time, in seconds, after which the token is no longer accepted. */
    expires_at: number;
}

export function fetchShield(url: string, init?: RequestInit): Promise<ShieldFieldSet>;

export function markerFor(token: string): string;

/** Writes the current token's marker into the js field; again after the token changes. */
export function armShield<T extends Record<string, any>>(data: T, names: Pick<ShieldNames, 'timestamp' | 'js'>): T;

/** Writes a fresh field set's values into the form state, re-arming it only if it was already armed. */
export function applyShield<T extends Record<string, any>>(data: T, fieldSet: Pick<ShieldFieldSet, 'names' | 'values'>): T;

export function fieldNamesFrom(fields: { names: ShieldNames } | Record<string, string>): ShieldNames;

/** Synchronous SHA-256 of a UTF-8 string, as lowercase hex. */
export function sha256(text: string): string;

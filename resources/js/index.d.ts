export interface ShieldNames {
    honeypot: string;
    timestamp: string;
    js: string;
}

export interface ShieldFieldSet {
    names: ShieldNames;
    values: Record<string, string>;
    /** Unix time, in seconds, after which the token is no longer accepted. */
    expires_at: number;
}

export function fetchShield(url: string, init?: RequestInit): Promise<ShieldFieldSet>;

export function markerFor(token: string): string;

export function armShield<T extends Record<string, any>>(data: T, names: Pick<ShieldNames, 'timestamp' | 'js'>): T;

export function fieldNamesFrom(fields: { names: ShieldNames } | Record<string, string>): ShieldNames;

/** Synchronous SHA-256 of a UTF-8 string, as lowercase hex. */
export function sha256(text: string): string;

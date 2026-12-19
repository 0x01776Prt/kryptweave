export interface WebCryptoOptions { key: CryptoKey; context: string }
export function generateKey(): Promise<CryptoKey>;
export function importKey(encoded: string): Promise<CryptoKey>;
export function seal(data: string | Uint8Array, options: WebCryptoOptions): Promise<string>;
export function open(envelope: string, options: WebCryptoOptions): Promise<Uint8Array>;

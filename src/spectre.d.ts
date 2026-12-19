import type {CipherGCM, DecipherGCM} from 'node:crypto';
import type {Buffer} from 'node:buffer';
export interface SpectreReport {
  schema: 'kw-spectre-v1'; scope: 'explicit_native_aes_gcm_initializations'; algorithm: 'aes-256-gcm';
  encrypt: number; decrypt: number; observedNonceReuse: number; blockedReuse: number;
  providerErrors: number; invalidInputs: number; budgetExceeded: number; maxOperations: number;
  blockReuse: boolean; gate: boolean; productionVerified: false; limitations: string[];
}
export function createSpectre(options?: {maxOperations?: number; blockReuse?: boolean}): {
  createCipher(key: Buffer, nonce: Buffer): CipherGCM;
  createDecipher(key: Buffer, nonce: Buffer): DecipherGCM;
  report(): SpectreReport; close(): void;
};
export function spectreDemo(options?: {repeat?: boolean}): SpectreReport;
export function readSpectreReport(file: string): Omit<SpectreReport,'schema'|'scope'|'productionVerified'|'limitations'>;

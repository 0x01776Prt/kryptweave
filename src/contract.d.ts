export type ContractClaim = 'round_trip' | 'wrong_key_rejection' | 'wrong_context_rejection' | 'tamper_rejection' | 'plaintext_persistence' | 'tenant_authorization' | 'restart_recovery' | 'key_rotation' | 'backup_recovery';
export interface CryptoContract { readonly schema: 'kw-contract-v1'; readonly claims: readonly ContractClaim[] }
export interface ContractAdapterOptions { key: Uint8Array; context: string }
/** Reviewed synchronous synthetic-only callbacks. Explicit rejection is null, operational errors throw. */
export interface ContractAdapter {
  seal(plaintext: Uint8Array, options: ContractAdapterOptions): Uint8Array;
  open(envelope: Uint8Array, options: ContractAdapterOptions): Uint8Array | null;
}
export type ContractResult = 'VERIFIED' | 'FAILED' | 'UNVERIFIED' | 'ERROR';
export interface ContractReport {
  schema: 'kw-contract-report-v1'; scope: 'declaration_only' | 'explicit_synthetic_adapter'; contractSha256: string | null;
  checks: {id: ContractClaim; status: ContractResult; reason: string; executed: number; passed: number}[];
  counts: Record<ContractResult, number>; gate: boolean; productionVerified: false; note: string;
}
export const CONTRACT_FILE: 'kryptweave.contract.json';
export const contractClaims: readonly ContractClaim[];
export function validateContract(value: unknown): CryptoContract;
export function contractDigest(contract: CryptoContract): string;
export function readContract(directory: string): CryptoContract;
export function contractStatus(directory: string): ContractReport & {state: 'missing' | 'invalid' | 'valid'};
export function initContract(directory: string, options?: {apply?: boolean}): {schema: 'kw-contract-init-v1'; mode: 'created' | 'preview'; file: typeof CONTRACT_FILE; exists: boolean; contract: CryptoContract; contractSha256: string; gate: false; note: string};
export function verifyContract(contract: CryptoContract, adapter: ContractAdapter): ContractReport & {runtime: {node: string; openssl: string; platform: string; arch: string}};

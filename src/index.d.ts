import type { KeyObject } from 'node:crypto';
export function generateKey(): KeyObject;
export function importKey(encoded: string): KeyObject;
export function exportKey(key: KeyObject): string;
export interface CryptoOptions { key: KeyObject; context: string }
export function seal(data: string | Uint8Array, options: CryptoOptions): string;
export function open(envelope: string, options: CryptoOptions): Buffer;
export function hash(data: string | Uint8Array): string;
export function hashPassword(password: string): Promise<string>;
export function verifyPassword(password: string, record: string): Promise<boolean>;

export interface PQKeyPairComponents { mlKem: KeyObject; x25519: KeyObject }
export function generatePQKeys(): { publicKey: PQKeyPairComponents; privateKey: PQKeyPairComponents };
export function pqSeal(data: string | Uint8Array, options: {publicKey: PQKeyPairComponents; context: string}): string;
export function pqOpen(envelope: string, options: {privateKey: PQKeyPairComponents; context: string}): Buffer;
export function generatePQSigningKeys(): {publicKey: KeyObject; privateKey: KeyObject};
export function pqSign(data: string | Uint8Array, options: {privateKey: KeyObject; context: string}): string;
export function pqVerify(data: string | Uint8Array, signature: string, options: {publicKey: KeyObject; context: string}): boolean;
export function pqStatus(): {available: boolean; node: string; openssl: string; profile: string; signature: string; experimental: boolean};

export interface VaultKeyMetadata { kid: string; version: number; status: 'active' | 'decrypt-only' }
export interface VaultStatus { tenant: string; vaultId: string; activeKid: string; version: number; keys: VaultKeyMetadata[] }
export class LocalVault {
  private constructor();
  status(): VaultStatus;
  rotate(): {kid: string; version: number};
  encrypt(data: string | Uint8Array, options: {context: string}): string;
  decrypt(record: string, options: {context: string}): Buffer;
  reencrypt(record: string, options: {context: string}): string;
  snapshot(password: string): Promise<string>;
  lock(): void;
}
export function createVault(options: {tenant: string}): LocalVault;
export function unlockVault(snapshot: string, options: {tenant: string; password: string}): Promise<LocalVault>;

export interface VaultFileOptions { tenant: string; password: string }
export function createVaultFile(file: string, options: VaultFileOptions): Promise<VaultStatus>;
export function openVaultFile(file: string, options: VaultFileOptions): Promise<LocalVault>;
export function rotateVaultFile(source: string, destination: string, options: VaultFileOptions & {expectedVersion: number}): Promise<VaultStatus>;
export function backupVaultFile(source: string, destination: string, options: VaultFileOptions): Promise<VaultStatus>;

export type FirewallOperation = 'seal' | 'open' | 'pqSeal' | 'pqOpen' | 'pqSign' | 'pqVerify' | 'hash' | 'hashPassword' | 'verifyPassword';
export interface FirewallPolicy { readonly schema: 'kw-firewall-v1'; readonly allow: readonly FirewallOperation[]; readonly contextRoot: string }
export interface FirewallBindings { symmetric?: KeyObject; kemPublic?: PQKeyPairComponents; kemPrivate?: PQKeyPairComponents; signPrivate?: KeyObject; signPublic?: KeyObject }
export interface CryptoFirewall {
  readonly policy: FirewallPolicy;
  seal(data: string | Uint8Array, context: string): string;
  open(envelope: string, context: string): Buffer;
  pqSeal(data: string | Uint8Array, context: string): string;
  pqOpen(envelope: string, context: string): Buffer;
  pqSign(data: string | Uint8Array, context: string): string;
  pqVerify(data: string | Uint8Array, signature: string, context: string): boolean;
  hash(data: string | Uint8Array): string;
  hashPassword(password: string): Promise<string>;
  verifyPassword(password: string, record: string): Promise<boolean>;
}
export const firewallOperations: readonly FirewallOperation[];
export function validateFirewallPolicy(policy: FirewallPolicy): FirewallPolicy;
export function createCryptoFirewall(policy: FirewallPolicy, bindings: FirewallBindings): Readonly<CryptoFirewall>;

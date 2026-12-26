import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { APP_VERSION } from '../../../shared/buildInfo.ts';
import type { BackupManifestCounts, BackupReason } from '../../../shared/types/index.ts';
import type { MasterKeyBundle } from '../../security/vault.ts';

export const BACKUP_MAGIC = 'PPBAK1';
export const BACKUP_FORMAT_VERSION = 1;
const MAX_DECOMPRESSED_BYTES = 100 * 1024 * 1024;

export interface BackupEnvelope {
  magic: typeof BACKUP_MAGIC;
  formatVersion: number;
  appVersion: string;
  createdAt: string;
  reason: BackupReason;
  includesKeys: boolean;
  kdf: {
    alg: 'scrypt';
    N: number;
    r: number;
    p: number;
    keyLen: number;
    salt: string;
  };
  cipher: 'aes-256-gcm';
  iv: string;
  tag: string;
  compressed: boolean;
  payloadSha256: string;
  ciphertext: string;
}

export interface BackupPlainPayload {
  manifest: {
    formatVersion: number;
    appVersion: string;
    createdAt: string;
    reason: BackupReason;
    dbSha256: string;
    sqliteBytes: number;
    counts: BackupManifestCounts;
    excludedPatchBinaries: number;
  };
  sqliteBase64: string;
  keys: MasterKeyBundle | null;
}

export function sha256Hex(buf: Buffer | string): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function formatBackupStamp(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}-${pad(
    d.getUTCHours()
  )}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}`;
}

function deriveEncryptionKey(
  passphrase: string,
  salt: Buffer,
  kdf: { N: number; r: number; p: number; keyLen: number }
): Buffer {
  return crypto.scryptSync(passphrase, salt, kdf.keyLen, {
    N: kdf.N,
    r: kdf.r,
    p: kdf.p,
  });
}

export function encryptBackupPayload(
  payload: BackupPlainPayload,
  passphrase: string,
  options: { createdAt: string; reason: BackupReason; includesKeys: boolean }
): { envelope: BackupEnvelope; content: Buffer } {
  const compressedBuf = zlib.gzipSync(Buffer.from(JSON.stringify(payload), 'utf8'), { level: 6 });
  const kdf = { N: 16384, r: 8, p: 1, keyLen: 32 };
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = deriveEncryptionKey(passphrase, salt, kdf);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(`${BACKUP_MAGIC}:v${BACKUP_FORMAT_VERSION}:${options.createdAt}`, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(compressedBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  const payloadSha256 = sha256Hex(encrypted);

  const envelope: BackupEnvelope = {
    magic: BACKUP_MAGIC,
    formatVersion: BACKUP_FORMAT_VERSION,
    appVersion: APP_VERSION,
    createdAt: options.createdAt,
    reason: options.reason,
    includesKeys: options.includesKeys,
    kdf: {
      alg: 'scrypt',
      ...kdf,
      salt: salt.toString('base64'),
    },
    cipher: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    compressed: true,
    payloadSha256,
    ciphertext: encrypted.toString('base64'),
  };

  return { envelope, content: Buffer.from(JSON.stringify(envelope), 'utf8') };
}

export function parseEnvelope(raw: string | Buffer): BackupEnvelope {
  const text = typeof raw === 'string' ? raw : raw.toString('utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error('Selected file is not a valid SeefPatchPulse (.ppbackup) archive.');
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Backup archive format is invalid.');
  }
  const env = parsed as Partial<BackupEnvelope>;
  if (env.magic !== BACKUP_MAGIC || env.formatVersion !== BACKUP_FORMAT_VERSION) {
    throw new Error('Unsupported or unrecognized backup archive format.');
  }
  if (
    env.cipher !== 'aes-256-gcm' ||
    !env.kdf ||
    env.kdf.alg !== 'scrypt' ||
    typeof env.kdf.salt !== 'string' ||
    typeof env.iv !== 'string' ||
    typeof env.tag !== 'string' ||
    typeof env.ciphertext !== 'string' ||
    typeof env.payloadSha256 !== 'string'
  ) {
    throw new Error('Backup archive header is incomplete or corrupted.');
  }
  const N = Number(env.kdf.N);
  const r = Number(env.kdf.r);
  const p = Number(env.kdf.p);
  const keyLen = Number(env.kdf.keyLen);
  const isPowerOfTwo = (n: number) => n > 0 && (n & (n - 1)) === 0;
  if (
    !Number.isInteger(N) ||
    !isPowerOfTwo(N) ||
    N < 1024 ||
    N > 65536 ||
    !Number.isInteger(r) ||
    r < 1 ||
    r > 16 ||
    !Number.isInteger(p) ||
    p < 1 ||
    p > 4 ||
    keyLen !== 32
  ) {
    throw new Error('Backup archive encryption parameters are invalid.');
  }
  const saltBytes = Buffer.from(env.kdf.salt, 'base64');
  const ivBytes = Buffer.from(env.iv, 'base64');
  const tagBytes = Buffer.from(env.tag, 'base64');
  if (saltBytes.byteLength < 16 || ivBytes.byteLength !== 12 || tagBytes.byteLength !== 16) {
    throw new Error('Backup archive cryptographic header lengths are invalid.');
  }
  return env as BackupEnvelope;
}

export function decryptEnvelope(envelope: BackupEnvelope, passphrase: string): BackupPlainPayload {
  if (!passphrase || passphrase.length < 1) {
    throw new Error('Enter the Backup Passphrase to unlock this archive.');
  }
  const cipherBuf = Buffer.from(envelope.ciphertext, 'base64');
  if (sha256Hex(cipherBuf) !== envelope.payloadSha256) {
    throw new Error('Backup integrity check failed — the archive appears corrupted or modified.');
  }
  const key = deriveEncryptionKey(passphrase, Buffer.from(envelope.kdf.salt, 'base64'), envelope.kdf);
  let plaintext: Buffer;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(envelope.iv, 'base64'));
    decipher.setAAD(Buffer.from(`${BACKUP_MAGIC}:v${envelope.formatVersion}:${envelope.createdAt}`, 'utf8'));
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
    plaintext = Buffer.concat([decipher.update(cipherBuf), decipher.final()]);
  } catch {
    throw new Error('Wrong Backup Passphrase or corrupted backup archive.');
  }

  let jsonBytes: Buffer;
  if (envelope.compressed) {
    try {
      jsonBytes = zlib.gunzipSync(plaintext, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
    } catch {
      throw new Error('Backup archive data could not be decompressed safely.');
    }
  } else {
    if (plaintext.byteLength > MAX_DECOMPRESSED_BYTES) {
      throw new Error('Backup archive payload exceeds safe size limit.');
    }
    jsonBytes = plaintext;
  }

  let payload: BackupPlainPayload;
  try {
    payload = JSON.parse(jsonBytes.toString('utf8')) as BackupPlainPayload;
  } catch {
    throw new Error('Decrypted backup payload is not valid JSON.');
  }
  if (!payload?.manifest || typeof payload.sqliteBase64 !== 'string' || !payload.sqliteBase64) {
    throw new Error('Backup archive is missing its database snapshot.');
  }
  const dbBytes = Buffer.from(payload.sqliteBase64, 'base64');
  if (sha256Hex(dbBytes) !== payload.manifest.dbSha256) {
    throw new Error('Database checksum inside backup did not match.');
  }
  return payload;
}

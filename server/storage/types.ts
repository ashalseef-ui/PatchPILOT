import type { TenantRecord } from '../../shared/types/index.ts';

export interface UserCredentialRecord {
  userId: string;
  tenantId: string;
  email: string;
  passwordHash: string;
  tokenVersion: number;
  updatedAt: string;
  lastLoginAt: string | null;
  resetTokenHash?: string | null;
  resetTokenExpiresAt?: string | null;
}

export interface PlatformState {
  schemaVersion: number;
  bootstrapClaimed: boolean;
  tenants: TenantRecord[];
  userCredentials: Record<string, UserCredentialRecord>; // key = `${tenantId}:${userId}`
  emailIndex: Record<string, { tenantId: string; userId: string }>; // lowercase email -> binding
  revokedSessionJtis: Record<string, number>; // jti -> expiryMs
  connectorRegistry: Record<string, { tenantId: string; tokenVersion: number; site: string }>;
}

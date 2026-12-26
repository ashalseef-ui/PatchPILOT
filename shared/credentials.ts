import type {
  Asset,
  AssetType,
  ConnectionMethod,
  CredentialAuthType,
  CredentialCategory,
  CredentialProtocol,
  CredentialRef,
  CredentialRotationHealth,
  PrivilegeEscalationMethod,
  SnmpV3Config,
} from './types/index.ts';

export type CredentialSecretFieldKey =
  | 'password'
  | 'privateKeyPem'
  | 'passphrase'
  | 'apiToken'
  | 'authPassphrase'
  | 'privPassphrase'
  | 'escalationPassword';

export interface VaultedSecretPayload {
  password?: string;
  privateKeyPem?: string;
  passphrase?: string;
  apiToken?: string;
  authPassphrase?: string;
  privPassphrase?: string;
  escalationPassword?: string;
  rawSecret?: string;
}

interface SecretFieldDescriptor {
  key: CredentialSecretFieldKey;
  label: string;
  required: boolean;
  multiline?: boolean;
  placeholder: string;
}

interface ProtocolDefinition {
  protocol: CredentialProtocol;
  category: CredentialCategory;
  authType: CredentialAuthType;
  transport: 'TCP' | 'UDP' | 'HTTPS' | 'HTTP/HTTPS';
  defaultPort: number;
  tlsPort?: number;
  supportsTls: boolean;
  defaultTls: boolean;
  supportsUsername: boolean;
  usernameLabel?: string;
  usernamePlaceholder?: string;
  supportsDomain: boolean;
  domainLabel?: string;
  domainPlaceholder?: string;
  supportsEndpointUrl: boolean;
  endpointLabel?: string;
  endpointPlaceholder?: string;
  supportsEscalation: boolean;
  supportsSnmpConfig: boolean;
  securityPosture: 'Recommended' | 'Standard' | 'Legacy';
  securityNote: string;
  description: string;
  compatibleAssetTypes: AssetType[];
  compatibleConnectionMethods: ConnectionMethod[];
  secretFields: SecretFieldDescriptor[];
}

export const CREDENTIAL_CATEGORIES: CredentialCategory[] = [
  'Windows / AD',
  'Linux / Unix',
  'Network / SNMP',
  'API & Cloud',
];

export const CREDENTIAL_PROTOCOL_CATALOG: ProtocolDefinition[] = [
  {
    protocol: 'Domain User / Password',
    category: 'Windows / AD',
    authType: 'Password',
    transport: 'TCP',
    defaultPort: 445,
    supportsTls: false,
    defaultTls: false,
    supportsUsername: true,
    usernameLabel: 'Domain Username',
    usernamePlaceholder: 'svc-patch or CORP\\svc-patch',
    supportsDomain: true,
    domainLabel: 'Domain / Realm',
    domainPlaceholder: 'corp.example.com',
    supportsEndpointUrl: false,
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Standard',
    securityNote:
      'Basic domain account (username, domain, and password) for Active Directory queries and Windows fleet authentication; pair with least-privilege service accounts and regular password rotation.',
    description:
      'Standard domain user and password credential for Active Directory discovery and Windows servers, desktops, and laptops.',
    compatibleAssetTypes: ['Windows Server', 'Windows Desktop', 'Windows Laptop', 'Virtual Machine', 'Hypervisor'],
    compatibleConnectionMethods: ['AD / WinRM', 'WMI / CIM'],
    secretFields: [
      {
        key: 'password',
        label: 'Password',
        required: true,
        placeholder: 'Vaulted domain account password',
      },
    ],
  },
  {
    protocol: 'WinRM / Kerberos',
    category: 'Windows / AD',
    authType: 'Kerberos',
    transport: 'HTTP/HTTPS',
    defaultPort: 5985,
    tlsPort: 5986,
    supportsTls: true,
    defaultTls: true,
    supportsUsername: true,
    usernameLabel: 'Service Account / UPN',
    usernamePlaceholder: 'svc-seefpatchpulse@corp.example.com',
    supportsDomain: true,
    domainLabel: 'Active Directory Realm',
    domainPlaceholder: 'CORP.EXAMPLE.COM',
    supportsEndpointUrl: false,
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Recommended',
    securityNote:
      'Preferred Windows patch transport using Kerberos tickets and TLS encryption (TCP 5986) without sending NTLM hashes.',
    description:
      'WS-Management PowerShell Remoting for Windows Server & Workstation cumulative updates, registry inventory, and service restarts.',
    compatibleAssetTypes: ['Windows Server', 'Windows Desktop', 'Windows Laptop', 'Virtual Machine', 'Hypervisor'],
    compatibleConnectionMethods: ['AD / WinRM'],
    secretFields: [
      {
        key: 'password',
        label: 'Account Password / Kerberos Secret',
        required: true,
        placeholder: 'Vaulted service account password',
      },
    ],
  },
  {
    protocol: 'WinRM / NTLM',
    category: 'Windows / AD',
    authType: 'Password',
    transport: 'HTTP/HTTPS',
    defaultPort: 5986,
    tlsPort: 5986,
    supportsTls: true,
    defaultTls: true,
    supportsUsername: true,
    usernameLabel: 'Local / Domain Username',
    usernamePlaceholder: 'Administrator or DOMAIN\\svc-patch',
    supportsDomain: true,
    domainLabel: 'Workgroup / Domain',
    domainPlaceholder: 'WORKGROUP',
    supportsEndpointUrl: false,
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Legacy',
    securityNote:
      'NTLM fallback for non-domain workgroup hosts; always enforce HTTPS (TCP 5986) and migrate domain assets to Kerberos.',
    description:
      'WinRM over NTLMv2 for DMZ or workgroup Windows machines where Kerberos KDC tickets are unavailable.',
    compatibleAssetTypes: ['Windows Server', 'Windows Desktop', 'Windows Laptop', 'Virtual Machine'],
    compatibleConnectionMethods: ['AD / WinRM'],
    secretFields: [
      {
        key: 'password',
        label: 'NTLM Account Password',
        required: true,
        placeholder: 'Vaulted password',
      },
    ],
  },
  {
    protocol: 'AD / LDAP Bind',
    category: 'Windows / AD',
    authType: 'Password',
    transport: 'TCP',
    defaultPort: 636,
    tlsPort: 636,
    supportsTls: true,
    defaultTls: true,
    supportsUsername: true,
    usernameLabel: 'Bind DN / Read-Only User',
    usernamePlaceholder: 'CN=svc-ldap-ro,OU=ServiceAccounts,DC=corp,DC=local',
    supportsDomain: true,
    domainLabel: 'AD Forest / DNS Domain',
    domainPlaceholder: 'corp.example.com',
    supportsEndpointUrl: false,
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Recommended',
    securityNote:
      'Read-only LDAP bind over LDAPS (TCP 636) for computer OU discovery and AD site topology synchronization.',
    description:
      'Active Directory directory-bind profile for automated computer object enumeration and OU filter queries.',
    compatibleAssetTypes: ['Windows Server', 'Windows Desktop', 'Windows Laptop', 'Virtual Machine'],
    compatibleConnectionMethods: ['AD / WinRM', 'WMI / CIM'],
    secretFields: [
      {
        key: 'password',
        label: 'Bind Password',
        required: true,
        placeholder: 'Vaulted LDAP bind password',
      },
    ],
  },
  {
    protocol: 'SSH Ed25519',
    category: 'Linux / Unix',
    authType: 'Private Key',
    transport: 'TCP',
    defaultPort: 22,
    supportsTls: false,
    defaultTls: false,
    supportsUsername: true,
    usernameLabel: 'SSH Username',
    usernamePlaceholder: 'seefpatchpulse',
    supportsDomain: false,
    supportsEndpointUrl: false,
    supportsEscalation: true,
    supportsSnmpConfig: false,
    securityPosture: 'Recommended',
    securityNote:
      'Gold-standard Linux/Unix key authentication using Ed25519 keys encrypted with a passphrase and least-privilege sudoers rules.',
    description:
      'Secure shell authentication with an Ed25519 private key for apt/dnf/zypper patching and dpkg/rpm verification.',
    compatibleAssetTypes: ['Linux Server', 'macOS Laptop', 'macOS Desktop', 'Virtual Machine', 'Hypervisor', 'Backup Appliance', 'Storage Array', 'Firewall', 'Router'],
    compatibleConnectionMethods: ['SSH'],
    secretFields: [
      {
        key: 'privateKeyPem',
        label: 'Ed25519 Private Key (OpenSSH / PEM)',
        required: true,
        multiline: true,
        placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----',
      },
      {
        key: 'passphrase',
        label: 'Key Passphrase (Optional)',
        required: false,
        placeholder: 'Passphrase decrypting private key',
      },
      {
        key: 'escalationPassword',
        label: 'Sudo / Su Elevation Password (Optional)',
        required: false,
        placeholder: 'Leave blank for NOPASSWD sudoers',
      },
    ],
  },
  {
    protocol: 'SSH Password',
    category: 'Linux / Unix',
    authType: 'Password',
    transport: 'TCP',
    defaultPort: 22,
    supportsTls: false,
    defaultTls: false,
    supportsUsername: true,
    usernameLabel: 'SSH Username',
    usernamePlaceholder: 'opsadmin',
    supportsDomain: false,
    supportsEndpointUrl: false,
    supportsEscalation: true,
    supportsSnmpConfig: false,
    securityPosture: 'Legacy',
    securityNote:
      'Interactive SSH password login; rotate frequently and migrate production Linux fleets to SSH Ed25519 keys.',
    description:
      'Username and password SSH access for initial bootstrap, embedded appliances, or switches without key support.',
    compatibleAssetTypes: ['Linux Server', 'macOS Laptop', 'macOS Desktop', 'Virtual Machine', 'Network Switch', 'Router', 'Firewall', 'Storage Array', 'Backup Appliance'],
    compatibleConnectionMethods: ['SSH'],
    secretFields: [
      {
        key: 'password',
        label: 'SSH Login Password',
        required: true,
        placeholder: 'Vaulted SSH password',
      },
      {
        key: 'escalationPassword',
        label: 'Sudo / Enable Secret (Optional)',
        required: false,
        placeholder: 'Different root/enable secret if applicable',
      },
    ],
  },
  {
    protocol: 'SNMPv3',
    category: 'Network / SNMP',
    authType: 'SNMPv3 USM',
    transport: 'UDP',
    defaultPort: 161,
    supportsTls: false,
    defaultTls: false,
    supportsUsername: true,
    usernameLabel: 'USM Security Username',
    usernamePlaceholder: 'snmpv3-seefpatchpulse',
    supportsDomain: false,
    supportsEndpointUrl: false,
    supportsEscalation: false,
    supportsSnmpConfig: true,
    securityPosture: 'Recommended',
    securityNote:
      'Use USM authPriv with SHA-256 authentication and AES-128/256 privacy encryption for routers, switches, firewalls, and UPS.',
    description:
      'Authenticated & encrypted SNMPv3 User-Based Security Model for hardware inventory, firmware revisions, and MIB health checks.',
    compatibleAssetTypes: ['Network Switch', 'Router', 'Firewall', 'Wireless AP', 'UPS', 'Storage Array'],
    compatibleConnectionMethods: ['SNMPv3'],
    secretFields: [
      {
        key: 'authPassphrase',
        label: 'Auth Passphrase (SHA/MD5, min 8 chars)',
        required: true,
        placeholder: 'SNMPv3 authentication passphrase',
      },
      {
        key: 'privPassphrase',
        label: 'Privacy Encryption Key (AES/DES)',
        required: false,
        placeholder: 'Required when Security Level = authPriv',
      },
    ],
  },
  {
    protocol: 'Vendor API Token',
    category: 'API & Cloud',
    authType: 'API Token',
    transport: 'HTTPS',
    defaultPort: 443,
    tlsPort: 443,
    supportsTls: true,
    defaultTls: true,
    supportsUsername: true,
    usernameLabel: 'Token Name / Header Hint',
    usernamePlaceholder: 'Authorization: Bearer (or X-API-Key)',
    supportsDomain: false,
    supportsEndpointUrl: true,
    endpointLabel: 'Vendor Base API URL',
    endpointPlaceholder: 'https://firewall.corp.local/api/v2',
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Recommended',
    securityNote:
      'Scoped HTTPS API bearer token for appliances (FortiOS, PAN-OS, Meraki, UniFi, Proxmox) with strict TLS verification.',
    description:
      'Static or rotated API key/bearer token for appliance firmware orchestration, config backups, and cloud controllers.',
    compatibleAssetTypes: ['Firewall', 'Router', 'Wireless AP', 'Storage Array', 'Backup Appliance', 'Hypervisor'],
    compatibleConnectionMethods: ['Vendor REST API'],
    secretFields: [
      {
        key: 'apiToken',
        label: 'Bearer / Vendor API Token',
        required: true,
        placeholder: 'Vaulted API token',
      },
    ],
  },
];

const PROTOCOL_MAP = new Map<CredentialProtocol, ProtocolDefinition>(
  CREDENTIAL_PROTOCOL_CATALOG.map((p) => [p.protocol, p])
);

export function getProtocolDefinition(protocol: CredentialProtocol): ProtocolDefinition {
  return PROTOCOL_MAP.get(protocol) ?? CREDENTIAL_PROTOCOL_CATALOG[0];
}

export function isValidCredentialProtocol(value: unknown): value is CredentialProtocol {
  return typeof value === 'string' && PROTOCOL_MAP.has(value as CredentialProtocol);
}

export function computeCredentialRotationHealth(
  cred: Pick<CredentialRef, 'rotatedAt' | 'rotationIntervalDays' | 'expiresAt' | 'secretPresent'>,
  nowMs = Date.now()
): {
  status: CredentialRotationHealth;
  daysSinceRotated: number;
  daysUntilDue: number | null;
  effectiveExpiresAt: string | null;
} {
  if (cred.secretPresent === false) {
    return {
      status: 'Missing Secret',
      daysSinceRotated: 0,
      daysUntilDue: 0,
      effectiveExpiresAt: cred.expiresAt ?? null,
    };
  }
  const rotatedMs = Date.parse(cred.rotatedAt);
  const daysSinceRotated = Number.isFinite(rotatedMs)
    ? Math.max(0, Math.floor((nowMs - rotatedMs) / 86_400_000))
    : 0;

  let expMs = cred.expiresAt ? Date.parse(cred.expiresAt) : NaN;
  const intervalDays =
    typeof cred.rotationIntervalDays === 'number' ? cred.rotationIntervalDays : 90;

  if (!Number.isFinite(expMs) && intervalDays > 0 && Number.isFinite(rotatedMs)) {
    expMs = rotatedMs + intervalDays * 86_400_000;
  }

  if (!Number.isFinite(expMs) || intervalDays === 0) {
    return {
      status: 'Manual',
      daysSinceRotated,
      daysUntilDue: null,
      effectiveExpiresAt: null,
    };
  }

  const daysUntilDue = Math.ceil((expMs - nowMs) / 86_400_000);
  const effectiveExpiresAt = new Date(expMs).toISOString();
  let status: CredentialRotationHealth = 'Current';
  if (daysUntilDue < 0) status = 'Overdue';
  else if (daysUntilDue <= 14) status = 'Due Soon';

  return { status, daysSinceRotated, daysUntilDue, effectiveExpiresAt };
}

export function sanitizeSnmpV3Config(raw?: Partial<SnmpV3Config> | null): SnmpV3Config {
  const securityLevel: SnmpV3Config['securityLevel'] =
    raw?.securityLevel === 'authPriv' ||
    raw?.securityLevel === 'authNoPriv' ||
    raw?.securityLevel === 'noAuthNoPriv'
      ? raw.securityLevel
      : 'authPriv';
  const authProtocol: SnmpV3Config['authProtocol'] =
    raw?.authProtocol === 'SHA-512' ||
    raw?.authProtocol === 'SHA-256' ||
    raw?.authProtocol === 'SHA-1' ||
    raw?.authProtocol === 'MD5'
      ? raw.authProtocol
      : 'SHA-256';
  const privProtocol: SnmpV3Config['privProtocol'] =
    raw?.privProtocol === 'AES-256' ||
    raw?.privProtocol === 'AES-128' ||
    raw?.privProtocol === 'DES' ||
    raw?.privProtocol === 'None'
      ? raw.privProtocol
      : securityLevel === 'authPriv'
        ? 'AES-128'
        : 'None';
  return {
    securityLevel,
    authProtocol,
    privProtocol,
    ...(raw?.contextName?.trim() ? { contextName: raw.contextName.trim().slice(0, 64) } : {}),
  };
}

export function sanitizePrivilegeEscalation(raw?: unknown): PrivilegeEscalationMethod {
  if (
    raw === 'sudo' ||
    raw === 'su' ||
    raw === 'doas' ||
    raw === 'pbrun' ||
    raw === 'dzdo' ||
    raw === 'RunAs Administrator'
  ) {
    return raw;
  }
  return 'None';
}

export function buildVaultedSecretPayload(input: {
  secrets?: Partial<VaultedSecretPayload> | null;
  secretMaterial?: string;
  protocol: CredentialProtocol;
}): VaultedSecretPayload {
  const def = getProtocolDefinition(input.protocol);
  const out: VaultedSecretPayload = {};

  if (input.secrets && typeof input.secrets === 'object') {
    const keys: Array<keyof VaultedSecretPayload> = [
      'password',
      'privateKeyPem',
      'passphrase',
      'apiToken',
      'authPassphrase',
      'privPassphrase',
      'escalationPassword',
      'rawSecret',
    ];
    for (const k of keys) {
      const v = input.secrets[k];
      if (typeof v === 'string' && v.trim().length > 0) {
        out[k] = v.trim();
      }
    }
  }

  // Backward-compatible mapping when caller passes single secretMaterial string
  if (typeof input.secretMaterial === 'string' && input.secretMaterial.trim().length > 0) {
    const trimmed = input.secretMaterial.trim();
    const primaryRequired = def.secretFields.find((f) => f.required) ?? def.secretFields[0];
    if (primaryRequired && !out[primaryRequired.key]) {
      out[primaryRequired.key] = trimmed;
    } else if (!Object.keys(out).length) {
      out.rawSecret = trimmed;
    }
  }

  return out;
}

export function hasRequiredSecretsForProtocol(
  protocol: CredentialProtocol,
  payload: VaultedSecretPayload | string | null | undefined,
  snmpConfig?: SnmpV3Config
): { ok: boolean; missingLabels: string[] } {
  if (!payload) {
    const def = getProtocolDefinition(protocol);
    return { ok: false, missingLabels: def.secretFields.filter((f) => f.required).map((f) => f.label) };
  }
  if (typeof payload === 'string') {
    const trimmed = payload.trim();
    if (!trimmed) return { ok: false, missingLabels: ['Secret material'] };
    if (trimmed.startsWith('{')) {
      try {
        const parsed = JSON.parse(trimmed) as VaultedSecretPayload;
        return hasRequiredSecretsForProtocol(protocol, parsed, snmpConfig);
      } catch {
        // Treat non-JSON plain string as legacy secret
        return { ok: true, missingLabels: [] };
      }
    }
    return { ok: true, missingLabels: [] };
  }

  const def = getProtocolDefinition(protocol);
  const missingLabels: string[] = [];

  for (const field of def.secretFields) {
    if (field.required && !payload[field.key]?.trim() && !payload.rawSecret?.trim()) {
      missingLabels.push(field.label);
    }
  }

  if (
    protocol === 'SNMPv3' &&
    snmpConfig?.securityLevel === 'authPriv' &&
    !payload.privPassphrase?.trim() &&
    !payload.rawSecret?.trim()
  ) {
    missingLabels.push('Privacy Encryption Key (required for authPriv)');
  }

  if (
    protocol === 'SNMPv3' &&
    snmpConfig?.securityLevel === 'noAuthNoPriv'
  ) {
    // Allow noAuthNoPriv if intentionally chosen, though authPriv is recommended
    return { ok: true, missingLabels: [] };
  }

  return { ok: missingLabels.length === 0, missingLabels };
}

export function doesAssetMatchCredential(
  asset: Pick<Asset, 'assetType' | 'connectionMethod' | 'site' | 'environment' | 'hostname'>,
  cred: Pick<CredentialRef, 'protocol' | 'targetAssetTypes' | 'targetSites' | 'scope'>
): boolean {
  const def = getProtocolDefinition(cred.protocol);
  const typeMatch =
    cred.targetAssetTypes && cred.targetAssetTypes.length > 0
      ? cred.targetAssetTypes.includes(asset.assetType)
      : def.compatibleAssetTypes.includes(asset.assetType);
  if (!typeMatch) return false;

  if (cred.targetSites && cred.targetSites.length > 0) {
    const siteLower = asset.site.toLowerCase();
    if (!cred.targetSites.some((s) => s.toLowerCase() === siteLower)) {
      return false;
    }
  }

  const scopeLower = (cred.scope || '').toLowerCase();
  if (scopeLower.includes('production') && asset.environment !== 'Production') return false;
  if (scopeLower.includes('corporate') && asset.environment !== 'Corporate') return false;

  return true;
}

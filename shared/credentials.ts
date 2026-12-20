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
} from './types.ts';

export type CredentialSecretFieldKey =
  | 'password'
  | 'privateKeyPem'
  | 'passphrase'
  | 'apiToken'
  | 'clientSecret'
  | 'authPassphrase'
  | 'privPassphrase'
  | 'communityString'
  | 'escalationPassword'
  | 'clientCertPem';

export interface VaultedSecretPayload {
  password?: string;
  privateKeyPem?: string;
  passphrase?: string;
  apiToken?: string;
  clientSecret?: string;
  authPassphrase?: string;
  privPassphrase?: string;
  communityString?: string;
  escalationPassword?: string;
  clientCertPem?: string;
  rawSecret?: string;
}

export interface SecretFieldDescriptor {
  key: CredentialSecretFieldKey;
  label: string;
  required: boolean;
  multiline?: boolean;
  placeholder: string;
}

export interface ProtocolDefinition {
  protocol: CredentialProtocol;
  category: CredentialCategory;
  authType: CredentialAuthType;
  transport: 'TCP' | 'UDP' | 'HTTPS' | 'HTTP/HTTPS' | 'Internal';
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
  'Out-of-Band / BMC',
  'Certificates & Elev.',
];

export const CREDENTIAL_PROTOCOL_CATALOG: ProtocolDefinition[] = [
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
    usernamePlaceholder: 'svc-patchpilot@corp.example.com',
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
    protocol: 'WMI / DCOM',
    category: 'Windows / AD',
    authType: 'Password',
    transport: 'TCP',
    defaultPort: 135,
    supportsTls: false,
    defaultTls: false,
    supportsUsername: true,
    usernameLabel: 'Windows Admin Account',
    usernamePlaceholder: 'CORP\\svc-wmi-patch',
    supportsDomain: true,
    domainLabel: 'NetBIOS / DNS Domain',
    domainPlaceholder: 'CORP',
    supportsEndpointUrl: false,
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Standard',
    securityNote:
      'Legacy Windows RPC/CIMv2 management over TCP 135 + dynamic RPC ports; restrict via host firewall or prefer WinRM over HTTPS.',
    description:
      'Queries Win32_QuickFixEngineering hotfixes, hardware CIM classes, and remote MSI installers on legacy Windows servers.',
    compatibleAssetTypes: ['Windows Server', 'Windows Desktop', 'Windows Laptop', 'Virtual Machine'],
    compatibleConnectionMethods: ['WMI / CIM'],
    secretFields: [
      {
        key: 'password',
        label: 'WMI Account Password',
        required: true,
        placeholder: 'Vaulted WMI password',
      },
    ],
  },
  {
    protocol: 'SMB / C$ Admin Share',
    category: 'Windows / AD',
    authType: 'Password',
    transport: 'TCP',
    defaultPort: 445,
    supportsTls: true,
    defaultTls: true,
    supportsUsername: true,
    usernameLabel: 'Share Access Username',
    usernamePlaceholder: 'CORP\\svc-patchstage',
    supportsDomain: true,
    domainLabel: 'Domain',
    domainPlaceholder: 'CORP',
    supportsEndpointUrl: false,
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Standard',
    securityNote:
      'SMBv3 encryption required for staging .msu/.msi installers directly into ADMIN$ without external download.',
    description:
      'Agentless administrative file-share push for offline Windows patch staging and log collection over TCP 445.',
    compatibleAssetTypes: ['Windows Server', 'Windows Desktop', 'Windows Laptop', 'Virtual Machine', 'Storage Array'],
    compatibleConnectionMethods: ['AD / WinRM', 'WMI / CIM'],
    secretFields: [
      {
        key: 'password',
        label: 'SMB Share Password',
        required: true,
        placeholder: 'Vaulted SMB password',
      },
    ],
  },
  {
    protocol: 'Windows gMSA / Local System',
    category: 'Windows / AD',
    authType: 'Managed Identity / gMSA',
    transport: 'Internal',
    defaultPort: 5986,
    supportsTls: true,
    defaultTls: true,
    supportsUsername: true,
    usernameLabel: 'gMSA Principal (ending with $)',
    usernamePlaceholder: 'CORP\\gmsa-patchpilot$',
    supportsDomain: true,
    domainLabel: 'AD Domain',
    domainPlaceholder: 'corp.example.com',
    supportsEndpointUrl: false,
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Recommended',
    securityNote:
      'Password-less Group Managed Service Account rotated automatically by Active Directory KDS every 30 days.',
    description:
      'Delegated identity binding for Windows on-prem connectors using a Group Managed Service Account.',
    compatibleAssetTypes: ['Windows Server', 'Windows Desktop', 'Windows Laptop', 'Virtual Machine'],
    compatibleConnectionMethods: ['Local Host Agent', 'AD / WinRM'],
    secretFields: [
      {
        key: 'password',
        label: 'KDS Key ID / Retrieval Token (Optional fallback)',
        required: false,
        placeholder: 'Optional gMSA KDS reference',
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
    usernamePlaceholder: 'patchpilot',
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
    protocol: 'SSH Private Key',
    category: 'Linux / Unix',
    authType: 'Private Key',
    transport: 'TCP',
    defaultPort: 22,
    supportsTls: false,
    defaultTls: false,
    supportsUsername: true,
    usernameLabel: 'SSH Username',
    usernamePlaceholder: 'ansible-patch',
    supportsDomain: false,
    supportsEndpointUrl: false,
    supportsEscalation: true,
    supportsSnmpConfig: false,
    securityPosture: 'Standard',
    securityNote:
      'RSA-4096 or ECDSA P-256 SSH private key for legacy appliances or hardened SSH daemons alongside sudo elevation.',
    description:
      'PEM/OpenSSH RSA or ECDSA key credential for Unix servers, hypervisors, and network OS CLI automation.',
    compatibleAssetTypes: ['Linux Server', 'macOS Laptop', 'macOS Desktop', 'Virtual Machine', 'Hypervisor', 'Network Switch', 'Router', 'Firewall', 'Storage Array'],
    compatibleConnectionMethods: ['SSH'],
    secretFields: [
      {
        key: 'privateKeyPem',
        label: 'SSH Private Key (PEM / OpenSSH)',
        required: true,
        multiline: true,
        placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----',
      },
      {
        key: 'passphrase',
        label: 'Private Key Passphrase (Optional)',
        required: false,
        placeholder: 'Key passphrase',
      },
      {
        key: 'escalationPassword',
        label: 'Sudo / Enable Password (Optional)',
        required: false,
        placeholder: 'Elevation secret if required',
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
    protocol: 'Sudo / Privilege Escalation',
    category: 'Certificates & Elev.',
    authType: 'Privilege Escalation',
    transport: 'Internal',
    defaultPort: 22,
    supportsTls: false,
    defaultTls: false,
    supportsUsername: true,
    usernameLabel: 'Target Elevated User',
    usernamePlaceholder: 'root',
    supportsDomain: false,
    supportsEndpointUrl: false,
    supportsEscalation: true,
    supportsSnmpConfig: false,
    securityPosture: 'Standard',
    securityNote:
      'Dedicated elevation profile kept separate from login SSH keys so package install commands run with scoped privilege.',
    description:
      'Secondary privilege escalation credential (sudo, su, doas, pbrun) for non-root Linux patch accounts.',
    compatibleAssetTypes: ['Linux Server', 'macOS Laptop', 'macOS Desktop', 'Virtual Machine', 'Hypervisor', 'Backup Appliance'],
    compatibleConnectionMethods: ['SSH', 'Local Host Agent'],
    secretFields: [
      {
        key: 'escalationPassword',
        label: 'Elevation Password / Sudo Secret',
        required: true,
        placeholder: 'Vaulted sudo/su/enable secret',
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
    usernamePlaceholder: 'snmpv3-patchpilot',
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
    protocol: 'SNMPv2c / Community',
    category: 'Network / SNMP',
    authType: 'SNMP Community',
    transport: 'UDP',
    defaultPort: 161,
    supportsTls: false,
    defaultTls: false,
    supportsUsername: false,
    supportsDomain: false,
    supportsEndpointUrl: false,
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Legacy',
    securityNote:
      'Community strings travel in cleartext over UDP 161. Restrict to read-only isolated management VLANs and upgrade devices to SNMPv3.',
    description:
      'Legacy SNMPv1/v2c read-only community credential for older UPS units, printers, and switches lacking USM support.',
    compatibleAssetTypes: ['Network Switch', 'Router', 'Wireless AP', 'UPS'],
    compatibleConnectionMethods: ['SNMPv3'],
    secretFields: [
      {
        key: 'communityString',
        label: 'SNMP Community String',
        required: true,
        placeholder: 'Vaulted read-only community string',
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
  {
    protocol: 'OAuth2 Client Credentials',
    category: 'API & Cloud',
    authType: 'OAuth2 Client',
    transport: 'HTTPS',
    defaultPort: 443,
    tlsPort: 443,
    supportsTls: true,
    defaultTls: true,
    supportsUsername: true,
    usernameLabel: 'OAuth2 Client ID',
    usernamePlaceholder: '00000000-0000-0000-0000-000000000000',
    supportsDomain: true,
    domainLabel: 'OAuth Scope / Tenant',
    domainPlaceholder: 'https://api.vendor.com/.default',
    supportsEndpointUrl: true,
    endpointLabel: 'Token Endpoint URL',
    endpointPlaceholder: 'https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token',
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Recommended',
    securityNote:
      'Short-lived OAuth2 client-credentials flow that acquires ephemeral access tokens without storing user passwords.',
    description:
      'M2M OAuth2 client ID + secret for cloud vendor APIs, Microsoft Graph / Intune, Meraki, and EDR telemetry correlation.',
    compatibleAssetTypes: ['Firewall', 'Wireless AP', 'Hypervisor', 'Backup Appliance', 'Windows Desktop', 'Windows Laptop', 'macOS Laptop', 'Mobile Device'],
    compatibleConnectionMethods: ['Vendor REST API'],
    secretFields: [
      {
        key: 'clientSecret',
        label: 'OAuth2 Client Secret',
        required: true,
        placeholder: 'Vaulted client secret',
      },
    ],
  },
  {
    protocol: 'HTTP Basic / Registry Auth',
    category: 'API & Cloud',
    authType: 'Password',
    transport: 'HTTPS',
    defaultPort: 443,
    tlsPort: 443,
    supportsTls: true,
    defaultTls: true,
    supportsUsername: true,
    usernameLabel: 'Registry / Proxy Username',
    usernamePlaceholder: 'repo-pull-svc',
    supportsDomain: false,
    supportsEndpointUrl: true,
    endpointLabel: 'Repository / Proxy URL',
    endpointPlaceholder: 'https://repo.corp.local/artifactory',
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Standard',
    securityNote:
      'HTTPS-only Basic authentication for private Apt, Yum/DNF, Chocolatey, NuGet, WSUS, or Air-Gapped mirror servers.',
    description:
      'Credentials for authenticated package repositories, upstream patch mirrors, and outbound HTTPS corporate proxies.',
    compatibleAssetTypes: ['Linux Server', 'Windows Server', 'Backup Appliance'],
    compatibleConnectionMethods: ['Vendor REST API', 'SSH'],
    secretFields: [
      {
        key: 'password',
        label: 'Registry / Basic Auth Password',
        required: true,
        placeholder: 'Vaulted repository password',
      },
    ],
  },
  {
    protocol: 'Redfish / BMC',
    category: 'Out-of-Band / BMC',
    authType: 'Password',
    transport: 'HTTPS',
    defaultPort: 443,
    tlsPort: 443,
    supportsTls: true,
    defaultTls: true,
    supportsUsername: true,
    usernameLabel: 'BMC / iDRAC / iLO Username',
    usernamePlaceholder: 'patch-bmc',
    supportsDomain: false,
    supportsEndpointUrl: true,
    endpointLabel: 'Redfish Base URL (Optional)',
    endpointPlaceholder: 'https://idrac-host.corp.local/redfish/v1',
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Recommended',
    securityNote:
      'Modern DMTF Redfish REST API over HTTPS (Dell iDRAC, HPE iLO, Lenovo XClarity) replacing legacy IPMI v2.0.',
    description:
      'Out-of-band BIOS, UEFI, NIC, and RAID controller firmware inventory & staging even while the OS is powered down.',
    compatibleAssetTypes: ['Linux Server', 'Windows Server', 'Hypervisor', 'Storage Array', 'Backup Appliance'],
    compatibleConnectionMethods: ['Vendor REST API'],
    secretFields: [
      {
        key: 'password',
        label: 'BMC / Redfish Password',
        required: true,
        placeholder: 'Vaulted BMC password',
      },
    ],
  },
  {
    protocol: 'IPMI v2.0',
    category: 'Out-of-Band / BMC',
    authType: 'Password',
    transport: 'UDP',
    defaultPort: 623,
    supportsTls: false,
    defaultTls: false,
    supportsUsername: true,
    usernameLabel: 'IPMI Operator User',
    usernamePlaceholder: 'ADMIN',
    supportsDomain: false,
    supportsEndpointUrl: false,
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Legacy',
    securityNote:
      'Legacy out-of-band protocol over UDP 623; isolate BMC interfaces on a dedicated OOB VLAN and prefer Redfish HTTPS.',
    description:
      'IPMI 2.0 RMCP+ credential for hardware power cycle recovery after failed kernel/firmware patches.',
    compatibleAssetTypes: ['Linux Server', 'Windows Server', 'Hypervisor', 'Storage Array'],
    compatibleConnectionMethods: ['Vendor REST API', 'Manual / CSV'],
    secretFields: [
      {
        key: 'password',
        label: 'IPMI User Password',
        required: true,
        placeholder: 'Vaulted IPMI password',
      },
      {
        key: 'apiToken',
        label: 'RMCP+ KG Encryption Key (Optional)',
        required: false,
        placeholder: '20-byte BMC KG key if configured',
      },
    ],
  },
  {
    protocol: 'VMware vCenter / ESXi API',
    category: 'Out-of-Band / BMC',
    authType: 'Password',
    transport: 'HTTPS',
    defaultPort: 443,
    tlsPort: 443,
    supportsTls: true,
    defaultTls: true,
    supportsUsername: true,
    usernameLabel: 'SSO / vSphere Username',
    usernamePlaceholder: 'svc-vcenter-patch@vsphere.local',
    supportsDomain: true,
    domainLabel: 'vSphere SSO Domain',
    domainPlaceholder: 'vsphere.local',
    supportsEndpointUrl: true,
    endpointLabel: 'vCenter / ESXi Endpoint URL',
    endpointPlaceholder: 'https://vcenter.corp.local/rest',
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Recommended',
    securityNote:
      'Least-privilege vSphere Lifecycle Manager / REST session for hypervisor VIB baseline scans and maintenance-mode orchestration.',
    description:
      'Integrates with vCenter & ESXi HTTPS APIs for hypervisor build tracking, snapshot orchestration, and cluster patch sequencing.',
    compatibleAssetTypes: ['Hypervisor', 'Storage Array', 'Backup Appliance'],
    compatibleConnectionMethods: ['Vendor REST API'],
    secretFields: [
      {
        key: 'password',
        label: 'vCenter / ESXi Password',
        required: true,
        placeholder: 'Vaulted vSphere password',
      },
    ],
  },
  {
    protocol: 'TLS Client Certificate (mTLS)',
    category: 'Certificates & Elev.',
    authType: 'Client Certificate',
    transport: 'HTTPS',
    defaultPort: 443,
    tlsPort: 443,
    supportsTls: true,
    defaultTls: true,
    supportsUsername: true,
    usernameLabel: 'Certificate Subject CN',
    usernamePlaceholder: 'patchpilot-control-plane.corp.local',
    supportsDomain: false,
    supportsEndpointUrl: true,
    endpointLabel: 'mTLS Endpoint URL (Optional)',
    endpointPlaceholder: 'https://zero-trust-repo.corp.local:8443',
    supportsEscalation: false,
    supportsSnmpConfig: false,
    securityPosture: 'Recommended',
    securityNote:
      'Mutual TLS cryptographic identity preventing stolen bearer token replay across private patch mirrors or WinRM cert auth.',
    description:
      'X.509 client certificate and encrypted private key for mutual-TLS repository authentication and zero-trust endpoints.',
    compatibleAssetTypes: ['Linux Server', 'Windows Server', 'Firewall', 'Storage Array', 'Backup Appliance'],
    compatibleConnectionMethods: ['Vendor REST API', 'AD / WinRM'],
    secretFields: [
      {
        key: 'clientCertPem',
        label: 'Client Certificate PEM',
        required: true,
        multiline: true,
        placeholder: '-----BEGIN CERTIFICATE-----',
      },
      {
        key: 'privateKeyPem',
        label: 'Client Private Key PEM',
        required: true,
        multiline: true,
        placeholder: '-----BEGIN PRIVATE KEY-----',
      },
      {
        key: 'passphrase',
        label: 'Private Key Passphrase (Optional)',
        required: false,
        placeholder: 'Passphrase if key is encrypted',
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
      'clientSecret',
      'authPassphrase',
      'privPassphrase',
      'communityString',
      'escalationPassword',
      'clientCertPem',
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

import { ChevronDown, ChevronUp, KeyRound } from 'lucide-react';
import { useState } from 'react';
import {
  CREDENTIAL_CATEGORIES,
  CREDENTIAL_PROTOCOL_CATALOG,
  type CredentialSecretFieldKey,
  getProtocolDefinition,
} from '../../../shared/credentials.ts';
import type {
  AssetType,
  CredentialProtocol,
  PrivilegeEscalationMethod,
  SnmpV3Config,
} from '../../../shared/types/index.ts';
import { StatusBadge } from '../ui/StatusBadge.tsx';
import { ModalShell } from '../ui/ModalShell.tsx';

const ALL_ASSET_TYPES: AssetType[] = [
  'Windows Server',
  'Windows Desktop',
  'Windows Laptop',
  'macOS Laptop',
  'macOS Desktop',
  'Linux Server',
  'Virtual Machine',
  'Mobile Device',
  'Network Switch',
  'Firewall',
  'Router',
  'Wireless AP',
  'Storage Array',
  'Hypervisor',
  'UPS',
  'Backup Appliance',
];

const ROTATION_INTERVAL_OPTIONS = [
  { value: 30, label: '30 days (High-privilege PAM)' },
  { value: 60, label: '60 days' },
  { value: 90, label: '90 days (Enterprise default)' },
  { value: 180, label: '180 days' },
  { value: 365, label: '365 days (Annual cert/key)' },
  { value: 0, label: 'Manual rotation only' },
];

export interface CredentialFormState {
  editingId: string | null;
  savingForm: boolean;
  name: string;
  description: string;
  protocol: CredentialProtocol;
  username: string;
  domain: string;
  port: string;
  useTls: boolean;
  escalation: PrivilegeEscalationMethod;
  snmpConfig: SnmpV3Config;
  endpointUrl: string;
  scope: string;
  assetTypes: AssetType[];
  rotationDays: number;
  autoBindOnSave: boolean;
  secrets: Partial<Record<CredentialSecretFieldKey, string>>;
}

export function CredentialFormDrawer({
  form,
  onChange,
  onProtocolChange,
  onClose,
  onSave,
}: {
  form: CredentialFormState;
  onChange: (patch: Partial<CredentialFormState>) => void;
  onProtocolChange: (protocol: CredentialProtocol) => void;
  onClose: () => void;
  onSave: () => void;
}) {
  const activeDef = getProtocolDefinition(form.protocol);
  const [showMoreProtocols, setShowMoreProtocols] = useState(
    Boolean(form.editingId) || form.protocol !== 'Domain User / Password'
  );
  const [showMoreOptions, setShowMoreOptions] = useState(false);
  const isRecommendedWin = form.protocol === 'Domain User / Password';

  return (
    <ModalShell
      variant="drawer"
      titleId="cred-form-title"
      closeLabel="Close credential editor"
      icon={<KeyRound className="w-4 h-4 text-blue-700" />}
      title={form.editingId ? 'Edit Credential' : 'Add Credential'}
      subtitle="Encrypted and stored securely on the server."
      bodyClassName="p-3.5 space-y-3"
      onClose={onClose}
      footer={
        <>
          <button
            type="button"
            onClick={onClose}
            className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={form.savingForm || !form.name.trim()}
            onClick={onSave}
            className="px-4 py-2 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 disabled:opacity-50"
          >
            {form.savingForm
              ? 'Saving…'
              : form.editingId
                ? 'Save Changes'
                : 'Save Credential'}
          </button>
        </>
      }
    >
      <div className="space-y-2.5">
        <div>
          <label className="block font-medium text-slate-700 mb-1">Profile Name *</label>
          <input
            value={form.name}
            onChange={(e) => onChange({ name: e.target.value })}
            placeholder="e.g. Office Windows Admin Login"
            className="w-full rounded-lg border border-slate-300 px-3 py-2"
          />
        </div>

        <div>
          <div className="flex items-center justify-between gap-2 mb-1">
            <label className="block font-medium text-slate-700">Connection Type *</label>
            <button
              type="button"
              onClick={() => setShowMoreProtocols((v) => !v)}
              className="text-[11px] font-medium text-blue-700 hover:underline whitespace-nowrap"
            >
              {showMoreProtocols
                ? 'Use simple default'
                : `More connection types (${CREDENTIAL_PROTOCOL_CATALOG.length - 1})`}
            </button>
          </div>

          {!showMoreProtocols ? (
            <button
              type="button"
              onClick={() => onProtocolChange('Domain User / Password')}
              className={`w-full text-left rounded-lg border p-3 transition-colors ${
                isRecommendedWin
                  ? 'border-blue-600 bg-blue-50/50'
                  : 'border-slate-200 bg-white hover:bg-slate-50'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-900">
                  Domain User / Password
                </span>
                <StatusBadge label="Recommended for Windows" toneOverride="success" compact />
              </div>
              <p className="text-[11px] text-slate-600 mt-0.5">
                Easiest setup for Windows PCs, servers, and Active Directory scans. Use a dedicated admin or service account.
              </p>
            </button>
          ) : (
            <select
              value={form.protocol}
              onChange={(e) => onProtocolChange(e.target.value as CredentialProtocol)}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2"
            >
              <option value="Domain User / Password">
                Domain User / Password — Recommended for Windows (TCP 445)
              </option>
              {CREDENTIAL_CATEGORIES.map((cat) => (
                <optgroup key={cat} label={cat}>
                  {CREDENTIAL_PROTOCOL_CATALOG.filter(
                    (p) => p.category === cat && p.protocol !== 'Domain User / Password'
                  ).map((p) => (
                    <option key={p.protocol} value={p.protocol}>
                      {p.protocol} ({p.transport} {p.defaultPort})
                    </option>
                  ))}
                </optgroup>
              ))}
            </select>
          )}
        </div>
      </div>

      {activeDef.securityPosture === 'Legacy' && (
        <div className="rounded-lg border border-amber-200 bg-amber-50/70 p-2.5 text-[11px] text-amber-950 flex items-start justify-between gap-2">
          <span>{activeDef.securityNote}</span>
          <StatusBadge label="Legacy" toneOverride="warning" compact />
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        {activeDef.supportsUsername && (
          <div className="sm:col-span-2">
            <label className="block font-medium text-slate-700 mb-1">
              {activeDef.usernameLabel || 'Username'}
            </label>
            <input
              value={form.username}
              onChange={(e) => onChange({ username: e.target.value })}
              placeholder={activeDef.usernamePlaceholder}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
            />
          </div>
        )}

        <div>
          <label className="block font-medium text-slate-700 mb-1">Target Port</label>
          <input
            type="number"
            min={1}
            max={65535}
            value={form.port}
            onChange={(e) => onChange({ port: e.target.value })}
            className="w-32 rounded-lg border border-slate-300 px-3 py-2 font-mono tabular-nums"
          />
        </div>

        {activeDef.supportsDomain && (
          <div className="sm:col-span-2">
            <label className="block font-medium text-slate-700 mb-1">
              {activeDef.domainLabel || 'Domain / Realm'}
            </label>
            <input
              value={form.domain}
              onChange={(e) => onChange({ domain: e.target.value })}
              placeholder={activeDef.domainPlaceholder}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
            />
          </div>
        )}

        {activeDef.supportsTls && (
          <label className="flex items-center gap-2 rounded-lg border border-slate-200 px-3 py-2 bg-slate-50 cursor-pointer self-end">
            <input
              type="checkbox"
              checked={form.useTls}
              onChange={(e) => {
                const next = e.target.checked;
                onChange({
                  useTls: next,
                  ...(activeDef.tlsPort
                    ? { port: String(next ? activeDef.tlsPort : activeDef.defaultPort) }
                    : {}),
                });
              }}
            />
            <span className="font-medium text-slate-800">Enforce TLS / HTTPS</span>
          </label>
        )}

        {activeDef.supportsEndpointUrl && (
          <div className="sm:col-span-3">
            <label className="block font-medium text-slate-700 mb-1">
              {activeDef.endpointLabel || 'Endpoint URL'}
            </label>
            <input
              value={form.endpointUrl}
              onChange={(e) => onChange({ endpointUrl: e.target.value })}
              placeholder={activeDef.endpointPlaceholder}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
            />
          </div>
        )}

        {activeDef.supportsEscalation && (
          <div className="sm:col-span-3">
            <label className="block font-medium text-slate-700 mb-1">
              Privilege Escalation Method
            </label>
            <select
              value={form.escalation}
              onChange={(e) => onChange({ escalation: e.target.value as PrivilegeEscalationMethod })}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2"
            >
              <option value="None">None (direct privileged user)</option>
              <option value="sudo">sudo (Linux / macOS standard)</option>
              <option value="su">su (Switch user)</option>
              <option value="doas">doas (OpenBSD / hardened Linux)</option>
              <option value="pbrun">pbrun (BeyondTrust PowerBroker)</option>
              <option value="dzdo">dzdo (Centrify DirectAuthorize)</option>
            </select>
          </div>
        )}
      </div>

      {activeDef.supportsSnmpConfig && (
        <div className="rounded-lg border border-slate-200 p-3.5 space-y-2.5 bg-slate-50/60">
          <div className="font-semibold text-slate-900">SNMPv3 USM Security Parameters</div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <div>
              <label className="block text-[11px] text-slate-600 mb-1">Security Level</label>
              <select
                value={form.snmpConfig.securityLevel}
                onChange={(e) =>
                  onChange({
                    snmpConfig: {
                      ...form.snmpConfig,
                      securityLevel: e.target.value as SnmpV3Config['securityLevel'],
                    },
                  })
                }
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5"
              >
                <option value="authPriv">authPriv (Auth + Encryption · Recommended)</option>
                <option value="authNoPriv">authNoPriv (Auth only)</option>
                <option value="noAuthNoPriv">noAuthNoPriv (Unauthenticated)</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-slate-600 mb-1">Context Name (Optional)</label>
              <input
                value={form.snmpConfig.contextName || ''}
                onChange={(e) =>
                  onChange({ snmpConfig: { ...form.snmpConfig, contextName: e.target.value } })
                }
                placeholder="e.g. vlan-mgmt"
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-600 mb-1">Auth Protocol</label>
              <select
                value={form.snmpConfig.authProtocol}
                onChange={(e) =>
                  onChange({
                    snmpConfig: {
                      ...form.snmpConfig,
                      authProtocol: e.target.value as SnmpV3Config['authProtocol'],
                    },
                  })
                }
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5"
              >
                <option value="SHA-256">SHA-256 (Recommended)</option>
                <option value="SHA-512">SHA-512</option>
                <option value="SHA-1">SHA-1</option>
                <option value="MD5">MD5 (Legacy)</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-slate-600 mb-1">Privacy Encryption</label>
              <select
                value={form.snmpConfig.privProtocol}
                onChange={(e) =>
                  onChange({
                    snmpConfig: {
                      ...form.snmpConfig,
                      privProtocol: e.target.value as SnmpV3Config['privProtocol'],
                    },
                  })
                }
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5"
              >
                <option value="AES-128">AES-128 (Recommended)</option>
                <option value="AES-256">AES-256</option>
                <option value="DES">DES (Legacy)</option>
                <option value="None">None</option>
              </select>
            </div>
          </div>
        </div>
      )}

      {!form.editingId ? (
        <div className="rounded-lg border border-slate-200 p-3 space-y-2.5 bg-slate-50/70">
          <div className="font-medium text-slate-800">Password / Secret</div>
          {activeDef.secretFields.map((field) => (
            <div key={field.key}>
              <label className="block font-medium text-slate-700 mb-1">
                {field.label} {field.required ? '*' : ''}
              </label>
              {field.multiline ? (
                <textarea
                  rows={4}
                  autoComplete="off"
                  value={form.secrets[field.key] || ''}
                  onChange={(e) =>
                    onChange({ secrets: { ...form.secrets, [field.key]: e.target.value } })
                  }
                  placeholder={field.placeholder}
                  className="w-full rounded-lg border border-slate-300 bg-white p-2.5 font-mono text-[11px]"
                />
              ) : (
                <input
                  type="password"
                  autoComplete="new-password"
                  value={form.secrets[field.key] || ''}
                  onChange={(e) =>
                    onChange({ secrets: { ...form.secrets, [field.key]: e.target.value } })
                  }
                  placeholder={field.placeholder}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono"
                />
              )}
            </div>
          ))}
        </div>
      ) : (
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-[11px] text-slate-600">
          Existing secret material stays sealed in the server vault. Use the <strong>Rotate</strong> action on the profile row to update passwords, SSH keys, or tokens.
        </div>
      )}

      <div className="border border-slate-200 rounded-lg overflow-hidden">
        <button
          type="button"
          onClick={() => setShowMoreOptions((v) => !v)}
          className="w-full px-3 py-2 bg-slate-50/70 flex items-center justify-between text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          <span>More options</span>
          {showMoreOptions ? (
            <ChevronUp className="w-3.5 h-3.5 text-slate-500" />
          ) : (
            <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
          )}
        </button>

        {showMoreOptions && (
          <div className="p-3 border-t border-slate-200 space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block font-medium text-slate-700 mb-1">Scope label</label>
                <input
                  value={form.scope}
                  onChange={(e) => onChange({ scope: e.target.value })}
                  placeholder="e.g. Office HQ"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">Rotation schedule</label>
                <select
                  value={form.rotationDays}
                  onChange={(e) => onChange({ rotationDays: Number(e.target.value) })}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2"
                >
                  {ROTATION_INTERVAL_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="sm:col-span-2">
                <label className="block font-medium text-slate-700 mb-1">Notes</label>
                <input
                  value={form.description}
                  onChange={(e) => onChange({ description: e.target.value })}
                  placeholder="Optional notes"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2"
                />
              </div>
            </div>

            <div>
              <div className="font-medium text-slate-700 mb-1.5">Compatible device types</div>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
                {ALL_ASSET_TYPES.map((at) => {
                  const checked = form.assetTypes.includes(at);
                  return (
                    <label
                      key={at}
                      className={`flex items-center gap-2 rounded border px-2.5 py-1.5 cursor-pointer ${
                        checked
                          ? 'border-blue-300 bg-blue-50/70 text-blue-950'
                          : 'border-slate-200 bg-white text-slate-700'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(e) =>
                          onChange({
                            assetTypes: e.target.checked
                              ? [...form.assetTypes, at]
                              : form.assetTypes.filter((x) => x !== at),
                          })
                        }
                      />
                      <span className="truncate">{at}</span>
                    </label>
                  );
                })}
              </div>
            </div>

            {!form.editingId && (
              <label className="flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.autoBindOnSave}
                  onChange={(e) => onChange({ autoBindOnSave: e.target.checked })}
                />
                <span className="text-slate-800">
                  Auto-assign to matching unassigned devices
                </span>
              </label>
            )}
          </div>
        )}
      </div>
    </ModalShell>
  );
}

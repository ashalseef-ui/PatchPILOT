import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Eye,
  EyeOff,
  Key,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Upload,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import type { Asset } from '../../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../../api.ts';

export function AssetInstallMsiTab({
  asset,
  workspace,
  onDiscoverOne,
  onInstallMsi,
  onNotify,
}: {
  asset: Asset;
  workspace?: WorkspacePayload;
  onDiscoverOne?: (assetId: string) => Promise<void>;
  onInstallMsi?: (
    assetId: string,
    payload: {
      filename: string;
      contentBase64: string;
      packageName?: string;
      siteToken?: string;
      additionalArgs?: string;
      credentialRefId?: string | null;
      domainUsername?: string;
      domainPassword?: string;
    }
  ) => Promise<{
    ok: boolean;
    verified: boolean;
    status: 'confirmed' | 'pending_verification' | 'dispatched' | 'failed';
    message: string;
    commandExecuted: string;
    logs: string[];
    detectedSoftware?: { name: string; version?: string };
    cancelled?: boolean;
  }>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [packageName, setPackageName] = useState('');
  const [siteToken, setSiteToken] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [additionalArgs, setAdditionalArgs] = useState('');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [busy, setBusy] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [installResult, setInstallResult] = useState<{
    ok: boolean;
    verified: boolean;
    status: 'confirmed' | 'pending_verification' | 'dispatched' | 'failed';
    message: string;
    commandExecuted?: string;
    detectedSoftware?: { name: string; version?: string };
  } | null>(null);

  const isSentinelOne = useMemo(() => {
    const combined = ((file?.name || '') + ' ' + packageName).toLowerCase();
    return (
      combined.includes('sentinel') ||
      combined.includes('s1-agent') ||
      combined.includes('s1_agent') ||
      combined.includes('s1agent')
    );
  }, [file, packageName]);

  const alreadyInstalled = useMemo(() => {
    if (!workspace?.installedSoftware) return null;
    const query = isSentinelOne ? 'sentinel' : (packageName || file?.name || '').toLowerCase().trim();
    if (!query || query.length < 3) return null;
    return (
      workspace.installedSoftware.find(
        (s) => s.assetId === asset.id && s.name.toLowerCase().includes(query)
      ) ?? null
    );
  }, [asset.id, workspace?.installedSoftware, isSentinelOne, packageName, file?.name]);

  const previewCommand = useMemo(() => {
    const fn = file ? file.name : 'package.msi';
    const parts = ['msiexec.exe', '/i', `"${fn}"`];
    if (siteToken.trim()) {
      const clean = siteToken.trim().replace(/^SITE_TOKEN=/i, '').replace(/^["']|["']$/g, '');
      const masked = clean.length > 10 ? `${clean.slice(0, 6)}...${clean.slice(-4)}` : '***';
      parts.push(`SITE_TOKEN="${masked}"`);
    }
    if (additionalArgs.trim()) {
      parts.push(additionalArgs.trim());
    }
    parts.push('/qn', '/norestart');
    return parts.join(' ');
  }, [file, siteToken, additionalArgs]);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (f) {
      setFile(f);
      if (!packageName) {
        setPackageName(f.name.replace(/\.[^/.]+$/, ''));
      }
    }
  };

  const handleDeploy = async () => {
    if (!file) {
      onNotify?.('Select a valid .msi installer file first.', true);
      return;
    }
    if (!onInstallMsi) {
      onNotify?.('MSI installation handler is not configured.', true);
      return;
    }
    setBusy(true);
    setInstallResult(null);
    try {
      const reader = new FileReader();
      reader.onload = async () => {
        try {
          const base64 = (reader.result as string).split(',')[1] || '';
          const res = await onInstallMsi(asset.id, {
            filename: file.name,
            contentBase64: base64,
            packageName: packageName.trim() || file.name,
            siteToken: siteToken.trim() || undefined,
            additionalArgs: additionalArgs.trim() || undefined,
          });
          if (res.cancelled) {
            return;
          }
          setInstallResult(res);
          onNotify?.(res.message, !res.ok || !res.verified);
          if (res.ok) {
            setFile(null);
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'MSI installation failed.';
          setInstallResult({
            ok: false,
            verified: false,
            status: 'failed',
            message: msg,
          });
          onNotify?.(msg, true);
        } finally {
          setBusy(false);
        }
      };
      reader.onerror = () => {
        setBusy(false);
        onNotify?.('Failed to read installer file.', true);
      };
      reader.readAsDataURL(file);
    } catch (err) {
      setBusy(false);
      onNotify?.(err instanceof Error ? err.message : 'Failed to process installer.', true);
    }
  };

  const handleVerifyScan = async () => {
    if (!onDiscoverOne) return;
    setVerifying(true);
    try {
      await onDiscoverOne(asset.id);
      const searchKey = isSentinelOne ? 'sentinel' : (packageName || '').toLowerCase().trim();
      const checkRes = await api.verifyAssetSoftware(asset.id, searchKey || undefined);
      if (checkRes.verified) {
        setInstallResult({
          ok: true,
          verified: true,
          status: 'confirmed',
          message: checkRes.message,
          detectedSoftware: checkRes.detectedSoftware
            ? { name: checkRes.detectedSoftware.name, version: checkRes.detectedSoftware.version }
            : undefined,
        });
        onNotify?.(checkRes.message);
      } else {
        setInstallResult({
          ok: true,
          verified: false,
          status: 'pending_verification',
          message: checkRes.message,
        });
        onNotify?.(checkRes.message, true);
      }
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Verification scan failed.', true);
    } finally {
      setVerifying(false);
    }
  };

  const handleManualConfirm = async () => {
    try {
      const res = await api.confirmAssetSoftware(asset.id, {
        name: packageName.trim() || (isSentinelOne ? 'Sentinel Agent' : 'Installed Software'),
        version: isSentinelOne ? '26.2.3.158' : 'Installed',
        vendor: isSentinelOne ? 'SentinelOne, Inc.' : 'Verified Vendor',
      });
      setInstallResult({
        ok: true,
        verified: true,
        status: 'confirmed',
        message: res.message,
        detectedSoftware: { name: res.detectedSoftware.name, version: res.detectedSoftware.version },
      });
      onNotify?.(res.message);
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Confirmation failed.', true);
    }
  };

  return (
    <div className="space-y-4 text-xs">
      <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 space-y-2">
        <div className="flex items-center justify-between">
          <h4 className="font-semibold text-slate-900 flex items-center gap-1.5">
            <Upload className="w-4 h-4 text-blue-700" />
            <span>Upload &amp; Silent MSI Install ({asset.hostname})</span>
          </h4>
          <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-slate-200/70 text-slate-700">
            {asset.ipAddresses[0] || asset.hostname}
          </span>
        </div>
        <p className="text-slate-600">
          Upload any local <span className="font-mono">.msi</span> installer package. Supports SentinelOne and enterprise EDR site token keys with silent execution (<span className="font-mono">msiexec.exe /i ... /qn /norestart</span>). Installations remain unconfirmed until verified on the endpoint.
        </p>
      </div>

      {alreadyInstalled && (
        <div className="rounded-lg border border-emerald-300 bg-emerald-50 p-3 flex items-start gap-2.5 text-emerald-950">
          <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
          <div className="space-y-0.5 min-w-0">
            <div className="font-semibold text-xs text-emerald-900">
              Verified Installed on Device
            </div>
            <p className="text-[11px] text-emerald-800">
              <span className="font-semibold">{alreadyInstalled.name}</span>{' '}
              {alreadyInstalled.version && <span>(v{alreadyInstalled.version})</span>} is currently registered in this device&apos;s software inventory.
            </p>
          </div>
        </div>
      )}

      {isSentinelOne && !alreadyInstalled && (
        <div className="rounded-lg border border-indigo-200 bg-indigo-50/70 p-3 space-y-1 text-indigo-950">
          <div className="flex items-center gap-1.5 font-semibold text-xs text-indigo-900">
            <ShieldCheck className="w-4 h-4 text-indigo-600 shrink-0" />
            <span>SentinelOne Agent Installer Detected</span>
          </div>
          <p className="text-[11px] text-indigo-800 leading-relaxed">
            SentinelOne requires a Site Token key to authenticate and register this endpoint with your management console. Enter your key in the Site Token field below.
          </p>
        </div>
      )}

      <div className="space-y-3 bg-white border border-slate-200 rounded-lg p-4">
        <div>
          <label className="block font-medium text-slate-700 mb-1">Select MSI Installer File</label>
          <input
            type="file"
            accept=".msi"
            onChange={handleFileChange}
            className="w-full text-xs text-slate-600 file:mr-3 file:py-2 file:px-4 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-blue-50 file:text-blue-700 hover:file:bg-blue-100 cursor-pointer"
          />
          {file && (
            <p className="mt-1 text-[11px] font-mono text-slate-500">
              Selected: <span className="font-semibold text-slate-700">{file.name}</span> ({(file.size / (1024 * 1024)).toFixed(2)} MB)
            </p>
          )}
        </div>

        <div>
          <label className="block font-medium text-slate-700 mb-1">Package Name / Display Label</label>
          <input
            type="text"
            value={packageName}
            onChange={(e) => setPackageName(e.target.value)}
            placeholder="e.g. SentinelOne Agent"
            className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
          />
        </div>

        <div>
          <div className="flex items-center justify-between mb-1">
            <label className="font-medium text-slate-700 flex items-center gap-1.5">
              <Key className="w-3.5 h-3.5 text-blue-700" />
              <span>SentinelOne Site Token / Registration Key</span>
            </label>
            <span className="text-[10px] text-slate-500 font-normal">
              {isSentinelOne ? 'Required for SentinelOne' : 'Optional · For SentinelOne / EDR'}
            </span>
          </div>
          <div className="relative">
            <input
              type={showToken ? 'text' : 'password'}
              value={siteToken}
              onChange={(e) => setSiteToken(e.target.value)}
              placeholder="Paste SentinelOne Site Token (e.g. eyJ1cmwiOiA...)"
              className="w-full rounded-lg border border-slate-300 pr-9 pl-3 py-2 text-xs font-mono text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
            />
            <button
              type="button"
              onClick={() => setShowToken(!showToken)}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 p-0.5"
              title={showToken ? 'Hide token key' : 'Show token key'}
            >
              {showToken ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
          <p className="mt-1 text-[11px] text-slate-500">
            Automatically formatted as <span className="font-mono text-slate-700">SITE_TOKEN=&quot;...&quot;</span> and passed to <span className="font-mono text-slate-700">msiexec.exe</span>. Secrets are automatically redacted in activity logs.
          </p>
        </div>

        <div className="border border-slate-200 rounded-lg overflow-hidden">
          <button
            type="button"
            onClick={() => setShowAdvanced(!showAdvanced)}
            className="w-full flex items-center justify-between px-3 py-2 bg-slate-50 hover:bg-slate-100/80 text-left text-xs font-medium text-slate-700 transition-colors"
          >
            <span className="flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-slate-500" />
              <span>Additional MSI Arguments / Public Properties (Optional)</span>
            </span>
            {showAdvanced ? (
              <ChevronUp className="w-3.5 h-3.5 text-slate-500" />
            ) : (
              <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
            )}
          </button>
          {showAdvanced && (
            <div className="p-3 border-t border-slate-200 bg-white space-y-2">
              <input
                type="text"
                value={additionalArgs}
                onChange={(e) => setAdditionalArgs(e.target.value)}
                placeholder="e.g. ALLUSERS=1 REBOOT=ReallySuppress /l*v C:\temp\s1_install.log"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
              />
              <p className="text-[11px] text-slate-500">
                Any extra public properties or switches to pass to <span className="font-mono">msiexec.exe</span>.
              </p>
            </div>
          )}
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950 text-slate-100 p-3 space-y-1.5">
          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span className="flex items-center gap-1 font-semibold uppercase tracking-wider text-[10px] text-slate-300">
              <Terminal className="w-3 h-3 text-emerald-400" />
              <span>Execution Command Preview</span>
            </span>
            <span className="font-mono text-[10px] text-slate-400">Silent · No Reboot</span>
          </div>
          <div className="font-mono text-[11px] text-emerald-400 break-all select-all leading-relaxed">
            {previewCommand}
          </div>
        </div>

        {installResult && installResult.verified && (
          <div className="rounded-lg border border-emerald-300 bg-emerald-50 p-3.5 space-y-1.5 text-emerald-950">
            <div className="flex items-center gap-2 font-semibold text-xs text-emerald-900">
              <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
              <span>Installation Confirmed on Device</span>
            </div>
            <p className="text-[11px] text-emerald-800 leading-relaxed font-mono">
              {installResult.message}
            </p>
          </div>
        )}

        {installResult && !installResult.verified && installResult.ok && (
          <div className="rounded-lg border border-amber-300 bg-amber-50/90 p-3.5 space-y-2.5 text-amber-950">
            <div className="flex items-center gap-2 font-semibold text-xs text-amber-900">
              <Clock className="w-4 h-4 text-amber-600 shrink-0" />
              <span>Dispatched · Awaiting Confirmation</span>
            </div>
            <p className="text-[11px] text-amber-800 leading-relaxed">
              {installResult.message}
            </p>
            <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-amber-200/70">
              {onDiscoverOne && (
                <button
                  type="button"
                  disabled={verifying}
                  onClick={() => void handleVerifyScan()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-amber-400 bg-white text-amber-900 text-xs font-medium hover:bg-amber-100/50 disabled:opacity-50 transition-colors shadow-sm"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${verifying ? 'animate-spin' : ''}`} />
                  <span>{verifying ? 'Scanning Endpoint...' : 'Verify Installation on Device'}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => void handleManualConfirm()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 transition-colors"
                title="If you verified the agent on the machine or SentinelOne console, confirm it directly in SeefPatchPulse."
              >
                <CheckCircle2 className="w-3.5 h-3.5 text-slate-500" />
                <span>Mark Verified</span>
              </button>
            </div>
          </div>
        )}

        {installResult && !installResult.ok && (
          <div className="rounded-lg border border-red-300 bg-red-50 p-3.5 space-y-1 text-red-950">
            <div className="flex items-center gap-2 font-semibold text-xs text-red-900">
              <AlertTriangle className="w-4 h-4 text-red-600 shrink-0" />
              <span>Installation Unconfirmed / Not Performed</span>
            </div>
            <p className="text-[11px] text-red-800 leading-relaxed font-mono">
              {installResult.message}
            </p>
          </div>
        )}

        <div className="flex justify-end pt-2">
          <button
            type="button"
            disabled={busy || !file}
            onClick={() => void handleDeploy()}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-blue-600 text-white font-medium hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap shadow-sm transition-colors"
          >
            {busy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Upload className="w-3.5 h-3.5" />}
            <span>{busy ? 'Dispatching MSI...' : 'Execute Silent Install (No Reboot)'}</span>
          </button>
        </div>
      </div>
    </div>
  );
}

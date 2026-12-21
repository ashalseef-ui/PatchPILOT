import { Eye, EyeOff, KeyRound, X } from 'lucide-react';
import { useState } from 'react';

export interface DomainScanCreds {
  username: string;
  password: string;
}

export function DomainScanLoginBar({
  value,
  onChange,
  compact = false,
}: {
  value: DomainScanCreds;
  onChange: (next: DomainScanCreds) => void;
  compact?: boolean;
}) {
  const [showPassword, setShowPassword] = useState(false);
  const hasAny = Boolean(value.username.trim() || value.password);
  const isPartial = Boolean(value.username.trim()) !== Boolean(value.password);

  return (
    <div
      className={`rounded-lg border border-slate-200 bg-slate-50/80 ${
        compact ? 'p-2.5 space-y-2' : 'px-3.5 py-2.5'
      }`}
    >
      <div
        className={`flex flex-wrap items-center gap-2 ${compact ? 'flex-col items-stretch' : ''}`}
      >
        <div className="flex items-center gap-1.5 text-xs text-slate-700 shrink-0 mr-1">
          <KeyRound className="w-3.5 h-3.5 text-slate-500" />
          <span className="font-medium">Domain Login</span>
          <span className="text-slate-500">
            (optional · memory only, blank uses Windows login)
          </span>
        </div>

        <div className={`flex flex-wrap items-center gap-2 ${compact ? '' : 'flex-1 justify-end'}`}>
          <input
            type="text"
            value={value.username}
            onChange={(e) => onChange({ ...value, username: e.target.value })}
            placeholder="DOMAIN\admin or user@domain.local"
            autoComplete="off"
            spellCheck={false}
            aria-label="Domain scan username"
            className={`${
              compact ? 'flex-1 min-w-[160px]' : 'w-56'
            } px-2.5 py-1.5 text-xs rounded-lg border border-slate-300 bg-white text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500`}
          />

          <div className={`relative ${compact ? 'flex-1 min-w-[140px]' : 'w-48'}`}>
            <input
              type={showPassword ? 'text' : 'password'}
              value={value.password}
              onChange={(e) => onChange({ ...value, password: e.target.value })}
              placeholder="Password"
              autoComplete="new-password"
              aria-label="Domain scan password"
              className="w-full pl-2.5 pr-8 py-1.5 text-xs rounded-lg border border-slate-300 bg-white text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
            <button
              type="button"
              onClick={() => setShowPassword((prev) => !prev)}
              aria-label={showPassword ? 'Hide domain password' : 'Show domain password'}
              className="absolute right-2 top-1.5 text-slate-400 hover:text-slate-700"
            >
              {showPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
            </button>
          </div>

          {hasAny && (
            <button
              type="button"
              onClick={() => {
                setShowPassword(false);
                onChange({ username: '', password: '' });
              }}
              className="inline-flex items-center gap-1 px-2 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-600 hover:bg-slate-100 hover:text-slate-900 whitespace-nowrap"
            >
              <X className="w-3.5 h-3.5" />
              <span>Clear</span>
            </button>
          )}
        </div>
      </div>

      {isPartial && (
        <p className="text-[11px] text-amber-700 mt-1">
          Enter both a domain username and password, or clear both to use the current Windows login.
        </p>
      )}
    </div>
  );
}

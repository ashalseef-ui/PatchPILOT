import { CheckCircle2, Download, Globe, Network, Search, Server } from 'lucide-react';
import type { DomainDiscoveredHost, DomainScanResult } from '../../../shared/types/index.ts';
import { SegmentedToggle } from '../dashboard/DashboardCharts.tsx';
import { StatCard } from '../ui/ModalShell.tsx';

export type HostFilterScope = 'all' | 'new' | 'reachable' | 'existing' | 'skipped';

export function DomainScanResultsTable({
  isDomain,
  isNonWindows,
  canOperate,
  result,
  filteredHosts,
  searchTerm,
  onSearchTermChange,
  filterScope,
  onFilterScopeChange,
  selectedIds,
  onToggleHost,
  onSelectAllNew,
  onSelectAllVisible,
  onClearSelected,
  defaultSite,
  onDefaultSiteChange,
  defaultDepartment,
  onDefaultDepartmentChange,
  importing,
  onImport,
}: {
  isDomain: boolean;
  isNonWindows: boolean;
  canOperate: boolean;
  result: DomainScanResult | null;
  filteredHosts: DomainDiscoveredHost[];
  searchTerm: string;
  onSearchTermChange: (val: string) => void;
  filterScope: HostFilterScope;
  onFilterScopeChange: (val: HostFilterScope) => void;
  selectedIds: Set<string>;
  onToggleHost: (id: string) => void;
  onSelectAllNew: () => void;
  onSelectAllVisible: () => void;
  onClearSelected: () => void;
  defaultSite: string;
  onDefaultSiteChange: (val: string) => void;
  defaultDepartment: string;
  onDefaultDepartmentChange: (val: string) => void;
  importing: boolean;
  onImport: () => void;
}) {
  if (!result) {
    return (
      <section className="rounded-lg border border-dashed border-slate-300 bg-white p-10 text-center space-y-2">
        {isDomain ? (
          <Globe className="w-8 h-8 text-slate-300 mx-auto" />
        ) : (
          <Network className="w-8 h-8 text-slate-300 mx-auto" />
        )}
        <div className="text-sm font-semibold text-slate-800">
          {isDomain
            ? isNonWindows
              ? 'Active Directory scanning is unavailable on this Linux server'
              : 'Ready for Active Directory domain scan'
            : 'Ready for CIDR & subnet scan'}
        </div>
        <p className="text-xs text-slate-500 max-w-md mx-auto">
          {isDomain ? (
            isNonWindows ? (
              'Active Directory discovery queries LDAP using Windows domain credentials and requires hosting SeefPatchPulse on a domain-joined Windows machine.'
            ) : (
              <>
                Click <span className="font-medium text-slate-700">Run Domain Scan</span> to enumerate Active Directory computer objects with optional OU filtering.
              </>
            )
          ) : (
            <>
              Enter one or more IPv4 CIDRs or IP ranges above, then click{' '}
              <span className="font-medium text-slate-700">Run CIDR Scan</span>.
            </>
          )}
        </p>
      </section>
    );
  }

  return (
    <section className="space-y-4">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <StatCard
          label="Discovered Hosts"
          value={result.totalFound.toLocaleString()}
          subtext={
            <>
              {(result.durationMs / 1000).toFixed(1)}s
              {typeof result.totalTargetsChecked === 'number'
                ? ` · ${result.totalTargetsChecked.toLocaleString()} checked${
                    result.durationMs > 0 && result.totalTargetsChecked > 0
                      ? ` (${Math.round(result.totalTargetsChecked / (result.durationMs / 1000))}/s)`
                      : ''
                  }`
                : ''}
              {result.skippedNonWindowsCount && result.skippedNonWindowsCount > 0
                ? ` · ${result.skippedNonWindowsCount} skipped (non-Windows/printer)`
                : ''}
            </>
          }
        />
        <StatCard
          label="Reachable Online"
          value={
            result.portProbingEnabled === false
              ? 'Not Probed'
              : result.reachableCount.toLocaleString()
          }
          valueClassName={
            result.portProbingEnabled === false ? 'text-slate-500' : 'text-emerald-700'
          }
          subtext={
            result.portProbingEnabled === false
              ? 'LDAP-only mode (TCP probe off)'
              : result.totalFound > 0
                ? `${Math.round((result.reachableCount / result.totalFound) * 100)}% responding`
                : '0% responding'
          }
        />
        <StatCard
          label="New to Inventory"
          value={result.newCount.toLocaleString()}
          valueClassName="text-blue-700"
          subtext="Ready to import"
        />
        <StatCard
          label="Already Tracked"
          value={result.existingCount.toLocaleString()}
          valueClassName="text-slate-700"
          subtext="Matched hostname/IP"
        />
      </div>

      <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={searchTerm}
                onChange={(e) => onSearchTermChange(e.target.value)}
                placeholder={
                  isDomain
                    ? 'Filter hostname, IP, OS, OU, AD group…'
                    : 'Filter hostname, IP, OS…'
                }
                className="pl-8 pr-3 py-1.5 rounded-lg border border-slate-300 text-xs w-56"
              />
            </div>
            <SegmentedToggle
              value={filterScope}
              onChange={onFilterScopeChange}
              options={[
                { value: 'all', label: `All (${result.totalFound})` },
                { value: 'new', label: `New (${result.newCount})` },
                { value: 'reachable', label: `Online (${result.reachableCount})` },
                { value: 'existing', label: `Tracked (${result.existingCount})` },
                ...((result.skippedHosts?.length ?? 0) > 0
                  ? [{ value: 'skipped' as const, label: `Skipped (${result.skippedHosts!.length})` }]
                  : []),
              ]}
            />
            {(searchTerm.length > 0 || filterScope !== 'all') && (
              <button
                type="button"
                onClick={() => {
                  onSearchTermChange('');
                  onFilterScopeChange('all');
                }}
                className="px-2.5 py-1.5 rounded-lg border border-blue-300 bg-blue-50 text-xs font-medium text-blue-800 hover:bg-blue-100 whitespace-nowrap"
              >
                Reset Filters
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <input
              value={defaultSite}
              onChange={(e) => onDefaultSiteChange(e.target.value)}
              placeholder="Site for import"
              className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs w-36"
            />
            <input
              value={defaultDepartment}
              onChange={(e) => onDefaultDepartmentChange(e.target.value)}
              placeholder="Department"
              className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs w-32"
            />
            <button
              type="button"
              onClick={onSelectAllNew}
              className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
            >
              Select New
            </button>
            <button
              type="button"
              onClick={onSelectAllVisible}
              className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
            >
              Select Visible
            </button>
            <button
              type="button"
              disabled={!canOperate || importing || selectedIds.size === 0}
              onClick={onImport}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-700 text-white font-semibold hover:bg-emerald-800 disabled:opacity-50 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>
                {importing
                  ? 'Importing…'
                  : `Import Selected (${selectedIds.size.toLocaleString()})`}
              </span>
            </button>
          </div>
        </div>

        {filteredHosts.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <div className="text-xs font-semibold text-slate-700">
              {result.totalFound === 0 && filterScope !== 'skipped'
                ? 'No Windows hosts found'
                : filterScope === 'skipped'
                  ? 'No skipped devices match the search'
                  : 'No discovered hosts match the active filter'}
            </div>
            <p className="text-[11px] text-slate-500 max-w-md mx-auto">
              {result.totalFound === 0 && filterScope !== 'skipped'
                ? isDomain
                  ? 'No Active Directory computer objects were returned. Verify LDAP access to a domain controller, credentials, and OU filter.'
                  : 'None of the checked addresses answered on the selected TCP ports from this server. Verify routing to the target subnet or use an on-prem connector.'
                : 'Clear the search box or switch the scope filter above to view all discovered hosts.'}
            </p>
            {(searchTerm.length > 0 || filterScope !== 'all') && (
              <div>
                <button
                  type="button"
                  onClick={() => {
                    onSearchTermChange('');
                    onFilterScopeChange('all');
                  }}
                  className="px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  Reset Filters
                </button>
              </div>
            )}
            {result.totalFound === 0 && result.warnings.length > 0 && (
              <div className="mt-2 max-w-xl mx-auto rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-left text-[11px] text-amber-900 space-y-1">
                {result.warnings.map((w, idx) => (
                  <div key={`${w}-${idx}`}>{w}</div>
                ))}
              </div>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 text-slate-500 uppercase tracking-wide text-[10px] sticky top-0 z-10">
                <tr>
                  <th scope="col" className="w-10 px-4 py-2.5">
                    <input
                      type="checkbox"
                      aria-label="Toggle all visible hosts"
                      checked={
                        filteredHosts.length > 0 &&
                        filteredHosts.every((h) => selectedIds.has(h.id))
                      }
                      onChange={(e) => {
                        if (e.target.checked) onSelectAllVisible();
                        else onClearSelected();
                      }}
                    />
                  </th>
                  <th scope="col" className="px-3 py-2.5 font-semibold">Hostname</th>
                  <th scope="col" className="px-3 py-2.5 font-semibold">IPv4</th>
                  <th scope="col" className="px-3 py-2.5 font-semibold">OS / Role Hint</th>
                  {isDomain && (
                    <>
                      <th scope="col" className="px-3 py-2.5 font-semibold">Group / Sub-Group</th>
                      <th scope="col" className="px-3 py-2.5 font-semibold">AD Details</th>
                    </>
                  )}
                  <th scope="col" className="px-3 py-2.5 font-semibold">Open Ports</th>
                  <th scope="col" className="px-3 py-2.5 font-semibold">Source</th>
                  <th scope="col" className="px-3 py-2.5 font-semibold">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredHosts.map((h) => {
                  const checked = selectedIds.has(h.id);
                  return (
                    <tr
                      key={h.id}
                      tabIndex={0}
                      onClick={() => onToggleHost(h.id)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          onToggleHost(h.id);
                        }
                      }}
                      className={`cursor-pointer transition-colors focus-visible:bg-blue-50/60 ${
                        checked ? 'bg-blue-50/40' : 'hover:bg-slate-50'
                      }`}
                    >
                      <td className="px-4 py-2.5" onClick={(e) => e.stopPropagation()}>
                        <input
                          type="checkbox"
                          aria-label={`Select ${h.hostname}`}
                          checked={checked}
                          onChange={() => onToggleHost(h.id)}
                        />
                      </td>
                      <td className="px-3 py-2.5 font-medium text-slate-900">
                        <div className="flex items-center gap-1.5">
                          {h.suggestedAssetType.includes('Server') ? (
                            <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          ) : (
                            <Globe className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          )}
                          <span>{h.hostname}</span>
                        </div>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-slate-700 tabular-nums">
                        {h.ip || '—'}
                      </td>
                      <td className="px-3 py-2.5 text-slate-700">
                        <div>{h.osHint}</div>
                        {filterScope === 'skipped' && h.skipReason ? (
                          <div className="text-[10px] text-amber-800 font-medium mt-0.5">
                            {h.skipReason}
                          </div>
                        ) : h.verificationNote ? (
                          <div
                            className={`text-[10px] mt-0.5 ${
                              h.windowsConfidence === 'verified'
                                ? 'text-emerald-700'
                                : h.windowsConfidence === 'likely'
                                  ? 'text-blue-700'
                                  : 'text-amber-700'
                            }`}
                          >
                            {h.verificationNote}
                          </div>
                        ) : h.osVersion ? (
                          <div className="font-mono text-[10px] text-slate-400">{h.osVersion}</div>
                        ) : null}
                      </td>
                      {isDomain && (
                        <>
                          <td className="px-3 py-2.5 text-slate-700">
                            <div className="font-medium text-slate-900">
                              {h.ouGroup}
                              {h.subGroup && (
                                <span className="font-normal text-slate-500"> › {h.subGroup}</span>
                              )}
                            </div>
                          </td>
                          <td className="px-3 py-2.5 text-slate-600">
                            {h.adSite || h.adDepartment || h.adManagedBy ? (
                              <div className="text-[11px] text-slate-700">
                                {[h.adSite, h.adDepartment, h.adManagedBy]
                                  .filter(Boolean)
                                  .join(' · ')}
                              </div>
                            ) : (
                              <span className="text-slate-400">—</span>
                            )}
                          </td>
                        </>
                      )}
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600 tabular-nums">
                        {h.openPorts.length > 0 ? h.openPorts.join(', ') : '—'}
                      </td>
                      <td className="px-3 py-2.5 text-slate-500">{h.source}</td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        {h.alreadyInInventory ? (
                          <span className="inline-flex items-center gap-1 text-emerald-700 font-medium">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            <span>Tracked</span>
                          </span>
                        ) : h.reachable ? (
                          <span className="text-blue-700 font-medium">New · Online</span>
                        ) : h.portProbed === false || result.portProbingEnabled === false ? (
                          <span
                            className="text-slate-500"
                            title="LDAP-only scan: TCP port probing was disabled"
                          >
                            New · Not Probed
                          </span>
                        ) : (
                          <span
                            className="text-slate-500"
                            title="No configured TCP ports responded from this server"
                          >
                            New · Offline
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}

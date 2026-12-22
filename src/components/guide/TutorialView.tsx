import {
  ArrowLeft,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  Download,
  ExternalLink,
  GitFork,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import type { WorkspacePayload } from '../../api.ts';
import { downloadWorkflowFlowchartPdf } from '../../utils/flowchartPdf.ts';
import type { NavView } from '../dashboard/DashboardView.tsx';
import { StatusBadge } from '../ui/StatusBadge.tsx';
import { buildTutorialSteps, GLOSSARY_ENTRIES } from './tutorialData.ts';
import { SectionTabs } from '../ui/SectionTabs.tsx';
import { WorkflowFlowchartDiagram } from './WorkflowFlowchartDiagram.tsx';

export function TutorialView({
  workspace,
  onNavigate,
  onClose,
}: {
  workspace: WorkspacePayload;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onClose?: () => void;
}) {
  const [subTab, setSubTab] = useState<'workflow' | 'flowchart' | 'glossary'>('workflow');
  const [glossarySearch, setGlossarySearch] = useState('');
  const [glossaryCategory, setGlossaryCategory] = useState<string>('ALL');

  const scannedAssetsCount = useMemo(() => workspace.assets.filter((a) => Boolean(a.lastScanAt)).length, [workspace.assets]);
  const boundAssetsCount = useMemo(() => workspace.assets.filter((a) => Boolean(a.credentialRefId)).length, [workspace.assets]);
  const pendingPairsCount = useMemo(
    () =>
      workspace.assetUpdates.filter(
        (au) => au.status === 'Pending' || au.status === 'Approved' || au.status === 'Scheduled' || au.status === 'Reboot required' || au.status === 'Failed'
      ).length,
    [workspace.assetUpdates]
  );
  const applicablePairsCount = useMemo(
    () => workspace.assetUpdates.filter((au) => au.status !== 'Not applicable' && au.status !== 'Excluded').length,
    [workspace.assetUpdates]
  );

  const steps = useMemo(
    () =>
      buildTutorialSteps(workspace, {
        boundAssetsCount,
        scannedAssetsCount,
        pendingPairsCount,
        applicablePairsCount,
      }),
    [workspace, boundAssetsCount, scannedAssetsCount, pendingPairsCount, applicablePairsCount]
  );

  const [selectedStepIdx, setSelectedStepIdx] = useState<number>(() => {
    const firstIncomplete = steps.findIndex((s) => !s.completed);
    return firstIncomplete === -1 ? 4 : firstIncomplete;
  });

  const activeStep = steps[selectedStepIdx] ?? steps[0];
  const completedCount = steps.filter((s) => s.completed).length;

  const filteredGlossary = useMemo(() => {
    const q = glossarySearch.trim().toLowerCase();
    return GLOSSARY_ENTRIES.filter((entry) => {
      if (glossaryCategory !== 'ALL' && entry.category !== glossaryCategory) return false;
      if (!q) return true;
      return (
        entry.term.toLowerCase().includes(q) ||
        entry.summary.toLowerCase().includes(q) ||
        entry.details.toLowerCase().includes(q)
      );
    });
  }, [glossarySearch, glossaryCategory]);

  const exportFlowchart = () =>
    downloadWorkflowFlowchartPdf({
      orgName: workspace.settings.orgName || workspace.tenant.name,
      readOnlyMode: workspace.settings.readOnlyMode,
    });

  return (
    <div className="space-y-3">
      <section className="rounded-lg border border-slate-200 bg-white p-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1 max-w-3xl">
          <div className="flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-blue-700" />
            <h2 className="text-base font-semibold text-slate-900">PatchPilot Step-by-Step Guide &amp; Definitions</h2>
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Follow the 6-stage workflow from credential setup and device discovery to checking missing patches per device, syncing threat intelligence, and governing rollouts.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs">
            <span className="text-slate-500">Workspace Progress: </span>
            <span className="font-semibold text-slate-900 tabular-nums">
              {completedCount} / {steps.length} stages active
            </span>
          </div>
          <button
            type="button"
            onClick={exportFlowchart}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 text-white hover:bg-slate-800 text-xs font-medium whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download Flowchart PDF</span>
          </button>
          <button
            type="button"
            onClick={() => setSelectedStepIdx(4)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 text-xs font-medium whitespace-nowrap"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Jump to: Check Needed Patches</span>
          </button>
          {onClose && (
            <button type="button" onClick={onClose} aria-label="Close guide" className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100">
              <X className="w-5 h-5" />
            </button>
          )}
        </div>
      </section>

      <SectionTabs
        ariaLabel="Tutorial sections"
        active={subTab}
        onChange={setSubTab}
        tabs={[
          { id: 'workflow', label: 'Step-by-Step Workflow', count: steps.length },
          { id: 'flowchart', label: 'Setup Flowchart' },
          { id: 'glossary', label: 'Key Terms & Definitions', count: GLOSSARY_ENTRIES.length },
        ]}
      />

      {subTab === 'flowchart' ? (
        <section className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-4 py-3 text-xs">
            <div className="flex items-center gap-2 text-slate-700">
              <GitFork className="w-4 h-4 text-blue-700 shrink-0" />
              <span>Visual map of the Startup Setup Wizard, 5-view console, on-demand credential popup, and disk persistence.</span>
            </div>
            <button type="button" onClick={exportFlowchart} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-700 text-white hover:bg-blue-800 font-medium whitespace-nowrap">
              <Download className="w-3.5 h-3.5" />
              <span>Download PDF (A4 Landscape)</span>
            </button>
          </div>
          <WorkflowFlowchartDiagram />
        </section>
      ) : subTab === 'workflow' ? (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
            {steps.map((step, idx) => {
              const isSelected = idx === selectedStepIdx;
              return (
                <button
                  key={step.id}
                  type="button"
                  onClick={() => setSelectedStepIdx(idx)}
                  className={`rounded-lg border p-3 text-left transition-colors ${
                    isSelected ? 'border-blue-600 bg-blue-50/70 ring-1 ring-blue-600/20' : 'border-slate-200 bg-white hover:bg-slate-50'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`inline-flex items-center justify-center w-5 h-5 rounded-full text-[11px] font-semibold tabular-nums ${
                        step.completed ? 'bg-emerald-100 text-emerald-800' : isSelected ? 'bg-blue-700 text-white' : 'bg-slate-100 text-slate-700'
                      }`}
                    >
                      {step.completed ? '✓' : step.number}
                    </span>
                    <step.Icon className={`w-3.5 h-3.5 ${isSelected ? 'text-blue-700' : 'text-slate-400'}`} />
                  </div>
                  <div className="mt-2 text-xs font-semibold text-slate-900 truncate">{step.shortTitle}</div>
                  <div className="text-[11px] text-slate-500 truncate mt-0.5 tabular-nums">{step.completed ? 'Active' : 'Pending setup'}</div>
                </button>
              );
            })}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
            <aside className="lg:col-span-4 rounded-lg border border-slate-200 bg-white divide-y divide-slate-200 overflow-hidden">
              {steps.map((step, idx) => {
                const isSelected = idx === selectedStepIdx;
                return (
                  <button
                    key={step.id}
                    type="button"
                    onClick={() => setSelectedStepIdx(idx)}
                    className={`w-full px-4 py-3 text-left flex items-start gap-3 transition-colors ${isSelected ? 'bg-blue-50/70' : 'hover:bg-slate-50'}`}
                  >
                    <div
                      className={`mt-0.5 w-6 h-6 rounded-full flex items-center justify-center text-xs font-semibold shrink-0 tabular-nums ${
                        step.completed ? 'bg-emerald-100 text-emerald-800' : isSelected ? 'bg-blue-700 text-white' : 'bg-slate-100 text-slate-700'
                      }`}
                    >
                      {step.completed ? <CheckCircle2 className="w-3.5 h-3.5" /> : step.number}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-semibold text-slate-900">
                        Step {step.number}: {step.title}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5 truncate tabular-nums">{step.statusSummary}</div>
                    </div>
                  </button>
                );
              })}
            </aside>

            <section className="lg:col-span-8 rounded-lg border border-slate-200 bg-white p-3.5 space-y-3">
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-slate-200">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-mono text-[11px] font-semibold uppercase tracking-wide text-blue-700">
                      Step {activeStep.number} of {steps.length}
                    </span>
                    <StatusBadge label={activeStep.completed ? 'Completed / Active' : 'Next Action'} toneOverride={activeStep.completed ? 'success' : 'neutral'} compact />
                  </div>
                  <h3 className="text-lg font-semibold text-slate-900">{activeStep.title}</h3>
                  <div className="text-xs text-slate-500 tabular-nums">Current state: {activeStep.statusSummary}</div>
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 space-y-2">
                <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Definition — What This Stage Is</div>
                <p className="text-xs text-slate-800 leading-relaxed">{activeStep.definition}</p>
                <p className="text-xs text-slate-600 leading-relaxed">
                  <strong className="text-slate-800">Why it matters: </strong>
                  {activeStep.whyItMatters}
                </p>
              </div>

              <div className="space-y-2.5">
                <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Step-by-Step Instructions</div>
                <ol className="space-y-2.5">
                  {activeStep.steps.map((sub, i) => (
                    <li key={sub.action} className="rounded-lg border border-slate-200 p-3.5 flex items-start gap-3">
                      <span className="w-5 h-5 rounded bg-blue-50 border border-blue-200 text-blue-800 font-mono text-[11px] font-semibold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                        {i + 1}
                      </span>
                      <div className="space-y-1">
                        <div className="text-xs font-semibold text-slate-900">{sub.action}</div>
                        <p className="text-xs text-slate-600 leading-relaxed">{sub.detail}</p>
                      </div>
                    </li>
                  ))}
                </ol>
              </div>

              <div className="rounded-lg border border-emerald-200 bg-emerald-50/60 p-3.5 space-y-1.5">
                <div className="text-[11px] font-semibold uppercase tracking-wide text-emerald-900">What You Get After This Step</div>
                <ul className="space-y-1 text-xs text-emerald-950">
                  {activeStep.keyOutputs.map((out) => (
                    <li key={out} className="flex items-start gap-2">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-700 shrink-0 mt-0.5" />
                      <span>{out}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="pt-3 border-t border-slate-200 flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  {activeStep.actions.map((act) => (
                    <button
                      key={act.label}
                      type="button"
                      onClick={() => onNavigate(act.view, act.filterHint)}
                      className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold whitespace-nowrap ${
                        act.primary ? 'bg-blue-700 text-white hover:bg-blue-800' : 'border border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                      }`}
                    >
                      <span>{act.label}</span>
                      <ExternalLink className="w-3.5 h-3.5" />
                    </button>
                  ))}
                </div>

                <div className="flex items-center gap-2 ml-auto">
                  <button
                    type="button"
                    disabled={selectedStepIdx === 0}
                    onClick={() => setSelectedStepIdx((prev) => Math.max(0, prev - 1))}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    <span>Previous</span>
                  </button>
                  <button
                    type="button"
                    disabled={selectedStepIdx === steps.length - 1}
                    onClick={() => setSelectedStepIdx((prev) => Math.min(steps.length - 1, prev + 1))}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40"
                  >
                    <span>Next</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </section>
          </div>
        </div>
      ) : (
        <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={glossarySearch}
                onChange={(e) => setGlossarySearch(e.target.value)}
                placeholder="Search terms, statuses, feeds, protocols…"
                className="pl-8 pr-3 py-1.5 rounded-lg border border-slate-300 text-xs w-full sm:w-72"
              />
            </div>

            <select aria-label="Filter glossary category" value={glossaryCategory} onChange={(e) => setGlossaryCategory(e.target.value)} className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs">
              <option value="ALL">All Categories</option>
              <option value="Inventory & Discovery">Inventory &amp; Discovery</option>
              <option value="Updates & Threat Intel">Updates &amp; Threat Intel</option>
              <option value="Compliance & Statuses">Compliance &amp; Statuses</option>
              <option value="Deployment & Governance">Deployment &amp; Governance</option>
            </select>
          </div>

          {filteredGlossary.length === 0 ? (
            <div className="py-4 text-center text-xs text-slate-500">No matching definitions found. Clear the search or category filter.</div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {filteredGlossary.map((entry) => (
                <div key={entry.term} className="rounded-lg border border-slate-200 p-4 space-y-1.5 bg-slate-50/40">
                  <div className="flex items-start justify-between gap-2">
                    <h4 className="text-sm font-semibold text-slate-900">{entry.term}</h4>
                    <span className="rounded border border-slate-200 bg-white px-2 py-0.5 text-[10px] font-medium text-slate-600 whitespace-nowrap shrink-0">{entry.category}</span>
                  </div>
                  <p className="text-xs font-medium text-slate-700">{entry.summary}</p>
                  <p className="text-xs text-slate-600 leading-relaxed">{entry.details}</p>
                </div>
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
}

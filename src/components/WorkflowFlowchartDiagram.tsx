export function WorkflowFlowchartDiagram() {
  return (
    <div className="w-full overflow-x-auto rounded-lg border border-slate-200 bg-white p-4">
      <svg
        viewBox="0 0 1120 690"
        className="w-full min-w-[820px] h-auto block select-none"
        role="img"
        aria-label="PatchPilot end-to-end setup and execution workflow flowchart"
      >
        <defs>
          <marker
            id="pp-arrow-slate"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="6.5"
            markerHeight="6.5"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
          </marker>
          <marker
            id="pp-arrow-blue"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="6.5"
            markerHeight="6.5"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#1d4ed8" />
          </marker>
          <marker
            id="pp-arrow-amber"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="6.5"
            markerHeight="6.5"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#b45309" />
          </marker>
          <marker
            id="pp-arrow-green"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="6.5"
            markerHeight="6.5"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#047857" />
          </marker>
        </defs>

        {/* Background subtle tint */}
        <rect x="0" y="0" width="1120" height="690" rx="10" fill="#f8fafc" />

        {/* Header */}
        <text x="32" y="34" fontSize="18" fontWeight="700" fill="#0f172a" fontFamily="Inter, system-ui, sans-serif">
          PatchPilot — Current Setup &amp; Execution Flowchart
        </text>
        <text x="32" y="52" fontSize="11.5" fill="#64748b" fontFamily="Inter, system-ui, sans-serif">
          Onboarding wizard, 5-view console, read-only scanning, on-demand credential popup, and verified disk persistence
        </text>

        {/* === ROW 1: START -> CHECK === */}
        <rect x="32" y="78" width="160" height="52" rx="8" fill="#0f172a" />
        <text x="112" y="102" textAnchor="middle" fontSize="12.5" fontWeight="600" fill="#ffffff">
          Open PatchPilot
        </text>
        <text x="112" y="118" textAnchor="middle" fontSize="10" fill="#cbd5e1">
          Web Console
        </text>

        <line x1="192" y1="104" x2="236" y2="104" stroke="#64748b" strokeWidth="1.8" markerEnd="url(#pp-arrow-slate)" />

        <polygon points="316,74 396,104 316,134 236,104" fill="#eff6ff" stroke="#1d4ed8" strokeWidth="1.6" />
        <text x="316" y="101" textAnchor="middle" fontSize="11" fontWeight="600" fill="#1e3a8a">
          Empty
        </text>
        <text x="316" y="115" textAnchor="middle" fontSize="10.5" fontWeight="600" fill="#1e3a8a">
          Workspace?
        </text>

        {/* Arrow Yes -> Wizard */}
        <line x1="396" y1="104" x2="438" y2="104" stroke="#1d4ed8" strokeWidth="1.8" markerEnd="url(#pp-arrow-blue)" />
        <text x="417" y="96" textAnchor="middle" fontSize="10" fontWeight="600" fill="#1d4ed8">
          Yes
        </text>

        {/* Header reopen shortcut */}
        <rect x="440" y="80" width="215" height="48" rx="8" fill="#ffffff" stroke="#bfdbfe" strokeWidth="1.4" />
        <text x="547" y="100" textAnchor="middle" fontSize="11" fontWeight="600" fill="#1e40af">
          Auto-Opens Startup Wizard
        </text>
        <text x="547" y="116" textAnchor="middle" fontSize="10" fill="#64748b">
          Progress tracked per tenant
        </text>

        {/* Arrow No -> Console directly along top-right bypass */}
        <path
          d="M 316 134 L 316 144 L 1094 144 L 1094 268 L 560 268 L 560 278"
          fill="none"
          stroke="#64748b"
          strokeWidth="1.5"
          strokeDasharray="4 3"
          markerEnd="url(#pp-arrow-slate)"
        />
        <rect x="742" y="133" width="176" height="19" rx="4" fill="#f8fafc" />
        <text x="830" y="146" textAnchor="middle" fontSize="9.6" fontWeight="600" fill="#475569">
          No (Reopen via Header → Setup)
        </text>

        {/* === BAND 1: STARTUP SETUP WIZARD === */}
        <rect x="32" y="150" width="1056" height="104" rx="10" fill="#ffffff" stroke="#93c5fd" strokeWidth="1.4" strokeDasharray="5 3" />
        <text x="48" y="170" fontSize="11" fontWeight="700" fill="#1d4ed8" letterSpacing="0.4">
          STARTUP SETUP WIZARD (5 GUIDED STEPS)
        </text>

        {/* Wizard arrow from top box into Step 1? Let's connect cleanly down into band */}
        <path
          d="M 655 104 L 680 104 L 680 140 L 136 140 L 136 178"
          fill="none"
          stroke="#1d4ed8"
          strokeWidth="1.6"
          markerEnd="url(#pp-arrow-blue)"
        />

        {/* Step 1 */}
        <rect x="48" y="182" width="186" height="58" rx="7" fill="#eff6ff" stroke="#93c5fd" strokeWidth="1.3" />
        <text x="60" y="201" fontSize="11" fontWeight="700" fill="#1e3a8a">1. Safety Mode</text>
        <text x="60" y="217" fontSize="9.8" fill="#334155">Org name · Read-Only (default)</text>
        <text x="60" y="230" fontSize="9.8" fill="#334155">or Managed Mode · Manual scan</text>

        <line x1="234" y1="211" x2="256" y2="211" stroke="#1d4ed8" strokeWidth="1.6" markerEnd="url(#pp-arrow-blue)" />

        {/* Step 2 */}
        <rect x="258" y="182" width="194" height="58" rx="7" fill="#eff6ff" stroke="#93c5fd" strokeWidth="1.3" />
        <text x="270" y="201" fontSize="11" fontWeight="700" fill="#1e3a8a">2. Vault Credentials</text>
        <text x="270" y="217" fontSize="9.8" fill="#334155">Save AES-256 encrypted login</text>
        <text x="270" y="230" fontSize="9.8" fill="#334155">Test IP/PC + port · Auto-bind</text>

        <line x1="452" y1="211" x2="474" y2="211" stroke="#1d4ed8" strokeWidth="1.6" markerEnd="url(#pp-arrow-blue)" />

        {/* Step 3 */}
        <rect x="476" y="182" width="194" height="58" rx="7" fill="#eff6ff" stroke="#93c5fd" strokeWidth="1.3" />
        <text x="488" y="201" fontSize="11" fontWeight="700" fill="#1e3a8a">3. Discover &amp; Group</text>
        <text x="488" y="217" fontSize="9.8" fill="#334155">Local Host · CIDR · AD Scanner</text>
        <text x="488" y="230" fontSize="9.8" fill="#334155">Quick auto-group (OS / Tier / Dept)</text>

        <line x1="670" y1="211" x2="692" y2="211" stroke="#1d4ed8" strokeWidth="1.6" markerEnd="url(#pp-arrow-blue)" />

        {/* Step 4 */}
        <rect x="694" y="182" width="186" height="58" rx="7" fill="#eff6ff" stroke="#93c5fd" strokeWidth="1.3" />
        <text x="706" y="201" fontSize="11" fontWeight="700" fill="#1e3a8a">4. Threat Feeds</text>
        <text x="706" y="217" fontSize="9.8" fill="#334155">Sync CISA KEV, MSRC &amp; EPSS</text>
        <text x="706" y="230" fontSize="9.8" fill="#334155">Match advisories to inventory</text>

        <line x1="880" y1="211" x2="902" y2="211" stroke="#1d4ed8" strokeWidth="1.6" markerEnd="url(#pp-arrow-blue)" />

        {/* Step 5 */}
        <rect x="904" y="182" width="168" height="58" rx="7" fill="#dbeafe" stroke="#3b82f6" strokeWidth="1.3" />
        <text x="916" y="201" fontSize="11" fontWeight="700" fill="#1e3a8a">5. Launch Summary</text>
        <text x="916" y="217" fontSize="9.8" fill="#334155">Readiness KPIs &amp; shortcuts</text>
        <text x="916" y="230" fontSize="9.8" fill="#334155">to Patches or Deployments</text>

        {/* Connector from Wizard Step 5 to Main Console */}
        <path
          d="M 988 240 L 988 265 L 560 265 L 560 278"
          fill="none"
          stroke="#64748b"
          strokeWidth="1.8"
          markerEnd="url(#pp-arrow-slate)"
        />

        {/* === BAND 2: 5-VIEW MAIN CONSOLE === */}
        <rect x="32" y="280" width="1056" height="106" rx="10" fill="#ffffff" stroke="#cbd5e1" strokeWidth="1.4" />
        <text x="48" y="300" fontSize="11" fontWeight="700" fill="#334155" letterSpacing="0.4">
          MAIN 5-VIEW CONSOLE
        </text>

        {[
          { x: 48, title: 'Overview', line1: 'Executive KPIs & risk summary', line2: 'Live Setup Checklist bar' },
          { x: 256, title: 'Endpoints', line1: 'Inventory · Software · AD · CIDR', line2: 'Device drawer shows bound cred' },
          { x: 464, title: 'Patches', line1: 'Risk · Sequence · Compliance', line2: 'Patch Storage & Update Sources' },
          { x: 672, title: 'Deployments', line1: 'Test → Pilot → Broad → All', line2: '1-click ring rollout & rollback' },
          { x: 880, title: 'Settings', line1: 'General · Alerts · Connectors', line2: 'Credentials · Audit & Reports' },
        ].map((v) => (
          <g key={v.title}>
            <rect x={v.x} y="312" width="192" height="58" rx="7" fill="#f8fafc" stroke="#cbd5e1" strokeWidth="1.2" />
            <text x={v.x + 12} y="331" fontSize="11.5" fontWeight="700" fill="#0f172a">
              {v.title}
            </text>
            <text x={v.x + 12} y="347" fontSize="9.8" fill="#475569">
              {v.line1}
            </text>
            <text x={v.x + 12} y="360" fontSize="9.8" fill="#64748b">
              {v.line2}
            </text>
          </g>
        ))}

        {/* === SPLIT: READ-ONLY vs CHANGE ACTIONS === */}
        {/* Left branch: Read-Only */}
        <path
          d="M 290 386 L 290 418"
          fill="none"
          stroke="#047857"
          strokeWidth="1.8"
          markerEnd="url(#pp-arrow-green)"
        />
        <rect x="32" y="420" width="330" height="86" rx="9" fill="#ecfdf5" stroke="#6ee7b7" strokeWidth="1.4" />
        <text x="48" y="440" fontSize="11" fontWeight="700" fill="#065f46">
          READ-ONLY ACTIONS (No Login Popup)
        </text>
        <text x="48" y="458" fontSize="10.2" fill="#064e3b">
          • Browse devices, software &amp; missing updates
        </text>
        <text x="48" y="474" fontSize="10.2" fill="#064e3b">
          • Manual Read-Only Scan · CIDR Sweep · AD Discovery
        </text>
        <text x="48" y="492" fontSize="9.8" fill="#047857" fontWeight="600">
          Uses bound vault credential (or host login) automatically
        </text>

        {/* Right branch: Mutating Changes */}
        <path
          d="M 560 386 L 560 404 L 740 404 L 740 418"
          fill="none"
          stroke="#b45309"
          strokeWidth="1.8"
          markerEnd="url(#pp-arrow-amber)"
        />
        <path
          d="M 768 386 L 768 418"
          fill="none"
          stroke="#b45309"
          strokeWidth="1.8"
          markerEnd="url(#pp-arrow-amber)"
        />
        <path
          d="M 384 386 L 384 404 L 560 404"
          fill="none"
          stroke="#b45309"
          strokeWidth="1.8"
        />

        <rect x="404" y="420" width="684" height="86" rx="9" fill="#fffbeb" stroke="#fcd34d" strokeWidth="1.4" />
        <text x="420" y="440" fontSize="11" fontWeight="700" fill="#92400e">
          CHANGE-EXECUTING ACTIONS (Triggers Credential Popup)
        </text>

        {[
          { x: 420, label: 'Install Software', sub: 'Silent MSI + Site Token' },
          { x: 586, label: 'Uninstall Software', sub: 'Single or bulk removal' },
          { x: 752, label: 'Uninstall Patch', sub: 'KB / MSP / package' },
          { x: 918, label: 'Updates & Rollback', sub: 'Ring execute / revert' },
        ].map((c) => (
          <g key={c.label}>
            <rect x={c.x} y="450" width="154" height="44" rx="6" fill="#ffffff" stroke="#fbbf24" strokeWidth="1.2" />
            <text x={c.x + 10} y="469" fontSize="10.5" fontWeight="600" fill="#78350f">
              {c.label}
            </text>
            <text x={c.x + 10} y="484" fontSize="9.3" fill="#92400e">
              {c.sub}
            </text>
          </g>
        ))}

        {/* Arrow from Change Actions -> Credential Popup */}
        <path
          d="M 746 506 L 746 520 L 348 520 L 348 530"
          fill="none"
          stroke="#b45309"
          strokeWidth="1.8"
          markerEnd="url(#pp-arrow-amber)"
        />

        {/* === BAND 3: ON-DEMAND CREDENTIAL POPUP === */}
        <rect x="32" y="532" width="632" height="100" rx="9" fill="#eff6ff" stroke="#60a5fa" strokeWidth="1.5" />
        <text x="48" y="552" fontSize="11" fontWeight="700" fill="#1e3a8a">
          ON-DEMAND CREDENTIAL POPUP (ActionCredentialModal)
        </text>

        <rect x="48" y="562" width="190" height="58" rx="6" fill="#ffffff" stroke="#93c5fd" strokeWidth="1.2" />
        <text x="58" y="580" fontSize="10.2" fontWeight="700" fill="#1e3a8a">1. Vaulted Credential</text>
        <text x="58" y="595" fontSize="9.3" fill="#475569">Pre-selects bound profile;</text>
        <text x="58" y="608" fontSize="9.3" fill="#475569">supports per-run override</text>

        <rect x="252" y="562" width="198" height="58" rx="6" fill="#ffffff" stroke="#93c5fd" strokeWidth="1.2" />
        <text x="262" y="580" fontSize="10.2" fontWeight="700" fill="#1e3a8a">2. One-Time Login</text>
        <text x="262" y="595" fontSize="9.3" fill="#475569">Memory only; Admins may</text>
        <text x="262" y="608" fontSize="9.3" fill="#475569">check &quot;Save to Vault &amp; bind&quot;</text>

        <rect x="464" y="562" width="184" height="58" rx="6" fill="#ffffff" stroke="#93c5fd" strokeWidth="1.2" />
        <text x="474" y="580" fontSize="10.2" fontWeight="700" fill="#1e3a8a">3. Current Session</text>
        <text x="474" y="595" fontSize="9.3" fill="#475569">Host Windows login or</text>
        <text x="474" y="608" fontSize="9.3" fill="#475569">paired On-Prem Connector</text>

        {/* Connect Popup -> Execute -> Persist */}
        <line x1="664" y1="582" x2="700" y2="582" stroke="#1d4ed8" strokeWidth="1.8" markerEnd="url(#pp-arrow-blue)" />

        <rect x="702" y="544" width="174" height="76" rx="8" fill="#0f172a" />
        <text x="789" y="568" textAnchor="middle" fontSize="11" fontWeight="700" fill="#ffffff">
          Execute &amp; Verify
        </text>
        <text x="789" y="585" textAnchor="middle" fontSize="9.6" fill="#cbd5e1">
          Local · WinRM · SSH
        </text>
        <text x="789" y="600" textAnchor="middle" fontSize="9.6" fill="#cbd5e1">
          or Online Connector
        </text>

        <line x1="876" y1="582" x2="912" y2="582" stroke="#047857" strokeWidth="1.8" markerEnd="url(#pp-arrow-green)" />

        <rect x="914" y="538" width="174" height="88" rx="8" fill="#ecfdf5" stroke="#10b981" strokeWidth="1.5" />
        <text x="1001" y="560" textAnchor="middle" fontSize="11" fontWeight="700" fill="#065f46">
          Saved to Disk
        </text>
        <text x="1001" y="577" textAnchor="middle" fontSize="9.5" fill="#064e3b">
          • Update inventory state
        </text>
        <text x="1001" y="592" textAnchor="middle" fontSize="9.5" fill="#064e3b">
          • Append Audit Log entry
        </text>
        <text x="1001" y="607" textAnchor="middle" fontSize="9.5" fill="#064e3b" fontWeight="600">
          • persistDatabase()
        </text>

        {/* Footer note / legend */}
        <circle cx="42" cy="662" r="5" fill="#1d4ed8" />
        <text x="53" y="666" fontSize="10" fill="#475569">Setup &amp; Credentials</text>

        <circle cx="185" cy="662" r="5" fill="#047857" />
        <text x="196" y="666" fontSize="10" fill="#475569">Read-Only &amp; Verified Persistence</text>

        <circle cx="388" cy="662" r="5" fill="#b45309" />
        <text x="399" y="666" fontSize="10" fill="#475569">Mutating Action (Requires Popup)</text>

        <text x="1088" y="666" textAnchor="end" fontSize="10" fill="#94a3b8">
          PatchPilot Workflow Reference · Cancel keeps selections intact
        </text>
      </svg>
    </div>
  );
}

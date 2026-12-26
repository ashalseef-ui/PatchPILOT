interface FriendlyErrorHint {
  summary: string;
  suggestion: string;
  matched: boolean;
}

/**
 * Translates raw network, PowerShell, WinRM, SSH, LDAP, or permission errors
 * into plain-language guidance for non-specialists while preserving the original
 * detail for technical troubleshooting.
 */
export function translateErrorMessage(raw: string | null | undefined): FriendlyErrorHint {
  const text = (raw || '').trim();
  if (!text) {
    return {
      summary: 'Something went wrong while running that action.',
      suggestion: 'Try again, or check the device connection and permissions.',
      matched: false,
    };
  }

  // Preserve structured server-formatted friendly errors (e.g. from formatFriendlyWindowsScanError) verbatim
  if (
    /^(Login credentials are (required|missing)|Access was denied\b|Could not connect to (remote management|WinRM HTTPS)|Windows rejected direct IP|TLS certificate validation failed|Timed out waiting|Unable to (scan|check live updates on|deploy updates to|verify updates on|uninstall patches on))/i.test(
      text
    )
  ) {
    return {
      summary: text,
      suggestion: '',
      matched: false,
    };
  }

  const lower = text.toLowerCase();

  // Authentication / credential rejection
  if (
    lower.includes('logon failure') ||
    lower.includes('wrong password') ||
    lower.includes('invalid credential') ||
    lower.includes('bad credentials') ||
    lower.includes('authentication failed') ||
    lower.includes('auth failed') ||
    lower.includes('access is denied') ||
    lower.includes('access denied') ||
    lower.includes('unauthorized') ||
    lower.includes('permission denied') ||
    /\b401\b/.test(lower) ||
    /\b403\b/.test(lower) ||
    lower.includes('locked out') ||
    lower.includes('account is locked') ||
    lower.includes('invalid username')
  ) {
    return {
      summary: 'Login was rejected by the device.',
      suggestion: 'Check the username and password, confirm the account is not locked, or assign a working admin credential.',
      matched: true,
    };
  }

  // DNS / unknown host
  if (
    lower.includes('enotfound') ||
    lower.includes('getaddrinfo') ||
    lower.includes('name not resolved') ||
    lower.includes('unknown host') ||
    lower.includes('no such host')
  ) {
    return {
      summary: 'Could not find that computer name on the network.',
      suggestion: 'Check the hostname spelling, confirm DNS works, or try the IP address instead.',
      matched: true,
    };
  }

  // TLS / certificate issues (must run before generic WSMan/WinRM checks)
  if (
    lower.includes('certificate') ||
    lower.includes('self-signed') ||
    lower.includes('self signed') ||
    lower.includes('unable_to_verify') ||
    lower.includes('cert_has_expired') ||
    /\b0x80090325\b|\b0x800b0109\b|\b0x800b010f\b/.test(lower) ||
    /\bssl\b/.test(lower)
  ) {
    return {
      summary: 'Secure certificate check failed.',
      suggestion: 'Confirm the device certificate is valid and trusted, or switch to the matching TLS port setting in Credentials.',
      matched: true,
    };
  }

  // Connection refused / WinRM or RPC service unreachable
  if (
    lower.includes('econnrefused') ||
    lower.includes('connection refused') ||
    lower.includes('actively refused') ||
    lower.includes('cannot connect to the destination') ||
    lower.includes('rpc server is unavailable') ||
    /\b0x800706ba\b/.test(lower)
  ) {
    const portMatch = text.match(/port\s+(\d{1,5})|:(\d{2,5})\b/i);
    const port = portMatch?.[1] || portMatch?.[2];
    const portTip =
      port === '5986'
        ? 'WinRM HTTPS port 5986 appears closed — run "winrm quickconfig -transport:https" on the target PC or switch the credential to port 5985 (HTTP).'
        : port === '5985' || lower.includes('cannot connect to the destination')
          ? 'WinRM service appears stopped or port 5985/5986 is blocked — run "winrm quickconfig" on the target PC and allow WinRM in its firewall.'
          : port === '22'
            ? 'SSH port 22 appears closed — verify the SSH service is running on the device.'
            : port === '445'
              ? 'Windows file-sharing port 445 is blocked — check firewall rules on that PC or network.'
              : port === '389' || port === '636'
                ? `Directory port ${port} is unreachable — check your Domain Controller address and firewall.`
                : lower.includes('rpc server is unavailable') || /\b0x800706ba\b/.test(lower)
                  ? 'Remote WMI/RPC (port 135) is blocked by a firewall on the target PC, and WinRM could not connect.'
                  : port
                    ? `Port ${port} refused the connection — check that the service is running and not blocked by a firewall.`
                    : 'The target service refused the connection — verify remote management is enabled and firewall rules allow it.';
    return {
      summary: port ? `Port ${port} is closed or blocked on the target.` : 'The target device could not be reached over remote management.',
      suggestion: portTip,
      matched: true,
    };
  }

  // Browser / HTTP network drop or server unreachable
  if (
    lower.includes('failed to fetch') ||
    lower.includes('networkerror') ||
    lower.includes('network request failed') ||
    lower.includes('load failed') ||
    lower.includes('lost connection') ||
    lower.includes('err_network') ||
    lower.includes('err_connection')
  ) {
    return {
      summary: 'Lost connection to the SeefPatchPulse server before the response arrived.',
      suggestion:
        'Check Recent Processes or the device Software/Patches list to see if the uninstall is still running or completed, verify the SeefPatchPulse server is running, and retry if needed.',
      matched: true,
    };
  }

  // Timeout / unreachable host
  if (
    lower.includes('etimedout') ||
    lower.includes('ehostunreach') ||
    lower.includes('enetunreach') ||
    lower.includes('timed out') ||
    lower.includes('timeout') ||
    lower.includes('unreachable') ||
    lower.includes('no route to host')
  ) {
    return {
      summary: 'The device did not respond in time.',
      suggestion: 'Make sure the PC is powered on and connected, check firewall rules, or route it through an online connector.',
      matched: true,
    };
  }

  // Missing Online Connector or non-Windows server host trying direct Windows execution
  if (
    lower.includes('online on-premises connector') ||
    lower.includes('requires an active on-premises connector') ||
    lower.includes('requires running seefpatchpulse on a') ||
    lower.includes('requires running patchpilot on a')
  ) {
    return {
      summary: 'No Windows host connection or online connector was available to push this change.',
      suggestion:
        'Run SeefPatchPulse on a domain-joined Windows PC with WinRM enabled, or pair an Online On-Premises Connector inside the target network.',
      matched: true,
    };
  }

  // WinRM / TrustedHosts / PowerShell remoting policy blocks
  if (
    lower.includes('trustedhosts') ||
    lower.includes('kerberos authentication cannot be used') ||
    lower.includes('the winrm client cannot process the request') ||
    lower.includes('winrm service') ||
    lower.includes('winrm quickconfig') ||
    lower.includes('winrm cannot') ||
    lower.includes('allow implicit credentials') ||
    lower.includes('executionpolicy') ||
    lower.includes('execution policy') ||
    /\bwinrm\b.*\b(blocked|denied|refused|disabled|rejected|unavailable)\b/i.test(text)
  ) {
    return {
      summary: 'Windows remote management blocked this request.',
      suggestion: 'Check that WinRM is running on the target PC, TrustedHosts is configured (or use HTTPS port 5986), and firewall rules permit remoting.',
      matched: true,
    };
  }

  // Disk space
  if (lower.includes('enospc') || lower.includes('no space left') || lower.includes('disk full')) {
    return {
      summary: 'Not enough free disk space to complete this step.',
      suggestion: 'Free up space on the target drive or repository disk and try again.',
      matched: true,
    };
  }

  // Authenticode / digital signature failure
  if (
    lower.includes('authenticode') ||
    lower.includes('hashmismatch') ||
    lower.includes('signature check failed') ||
    lower.includes('nottrusted') ||
    lower.includes('not digitally signed') ||
    lower.includes('sha-256 verification failed') ||
    lower.includes('sha-256 mismatch')
  ) {
    return {
      summary: 'Installer integrity or digital signature verification failed.',
      suggestion: 'Re-download the package from an official vendor source and verify its SHA-256 checksum and publisher signature.',
      matched: true,
    };
  }

  // Windows Installer / DISM / WUA well-known codes
  if (/\b0x800f081e\b|\b0x80240017\b|2359302|not applicable/i.test(text)) {
    return {
      summary: 'This update is not applicable or is already superseded on this device.',
      suggestion: 'Run a fresh pending-updates scan to refresh compliance status and skip obsolete packages.',
      matched: true,
    };
  }
  if (/\b0x800f081f\b|\b0x800f0906\b|\b0x800f0907\b/i.test(text)) {
    return {
      summary: 'Windows servicing source files are missing or damaged on the device.',
      suggestion: 'Run DISM /Online /Cleanup-Image /RestoreHealth on the endpoint or stage the full cumulative package.',
      matched: true,
    };
  }
  if (/\b0x80070422\b|wuauserv/i.test(text)) {
    return {
      summary: 'The Windows Update service (wuauserv) is disabled on this device.',
      suggestion: 'Enable or start the Windows Update service, or stage the offline .msu package directly in Patches -> Storage & Sources.',
      matched: true,
    };
  }
  if (/\b0x8024402f\b|\b0x8024401c\b|\b0x8024402c\b/i.test(text)) {
    return {
      summary: 'The device could not reach Windows Update or its WSUS server.',
      suggestion: 'Stage the .msu/.cab package locally in SeefPatchPulse so devices install without needing direct Microsoft Update access.',
      matched: true,
    };
  }
  if (/\b1618\b|0x80070652|another installation is already in progress/i.test(text)) {
    return {
      summary: 'Another Windows installation is currently running on the device.',
      suggestion: 'Wait a few minutes for the active installer to finish, then retry.',
      matched: true,
    };
  }
  if (/\b1603\b|fatal error during installation/i.test(text)) {
    return {
      summary: 'Windows Installer hit a fatal error (exit code 1603).',
      suggestion: 'Check for a pending reboot, close apps using the software, or ensure sufficient drive space before retrying.',
      matched: true,
    };
  }
  if (/\b1619\b|\b1620\b/i.test(text)) {
    return {
      summary: 'The MSI installer package could not be opened or is corrupted (exit code 1619/1620).',
      suggestion: 'Re-upload or re-download a valid Windows Installer (.msi) package.',
      matched: true,
    };
  }

  // Command-line length overflow
  if (lower.includes('enametoolong') || lower.includes('command line is too long') || lower.includes('argument list too long')) {
    return {
      summary: 'The command passed to the operating system exceeded the system length limit.',
      suggestion: 'Update or restart the SeefPatchPulse server/connector so large scripts run from a temporary script file instead of inline command arguments.',
      matched: true,
    };
  }

  return {
    summary: text,
    suggestion: 'Review the device status, network path, and bound credential, then try again.',
    matched: false,
  };
}

/**
 * Formats an error string for compact toast notifications: shows the plain-English
 * summary + next step when recognized, otherwise returns the original message.
 */
export function formatFriendlyError(raw: string | null | undefined, fallback = 'Action failed'): string {
  const text = (raw || '').trim();
  if (!text) return fallback;
  const hint = translateErrorMessage(text);
  if (!hint.matched) return text;
  return `${hint.summary} ${hint.suggestion}`;
}

export interface RolloutFailureAnalysis {
  category: 'Credentials' | 'Connectivity' | 'Installer Lock' | 'Integrity' | 'Disk Space' | 'OS Applicability' | 'Package Error';
  count: number;
  summary: string;
  suggestedAction: string;
}

/**
 * Aggregates target errors across a rollout to surface the dominant root cause
 * and concrete next step for operators.
 */
export function analyzeRolloutFailures(
  targets: Array<{ hostname?: string; status: string; error?: string | null; lastError?: string | null }>
): RolloutFailureAnalysis | null {
  const failed = targets.filter((t) => t.status === 'Failed' && (t.error || t.lastError));
  if (failed.length === 0) return null;

  const buckets = new Map<
    RolloutFailureAnalysis['category'],
    { count: number; sampleHint: FriendlyErrorHint; hosts: string[] }
  >();

  for (const item of failed) {
    const raw = (item.error || item.lastError || '').trim();
    const low = raw.toLowerCase();
    const hint = translateErrorMessage(raw);
    let category: RolloutFailureAnalysis['category'] = 'Package Error';

    if (/logon|password|credential|access is denied|access denied|unauthorized|\b401\b|\b403\b|0x80070005/.test(low)) {
      category = 'Credentials';
    } else if (/authenticode|hashmismatch|sha-256|nottrusted|not digitally signed/.test(low)) {
      category = 'Integrity';
    } else if (/enospc|disk space|headroom|no space left/.test(low)) {
      category = 'Disk Space';
    } else if (/1618|0x80070652|lock|busy/.test(low)) {
      category = 'Installer Lock';
    } else if (/not applicable|superseded|2359302|0x800f081e|0x80240017/.test(low)) {
      category = 'OS Applicability';
    } else if (/timeout|timed out|refused|unreachable|winrm|wsman|enotfound|connector|0x802440/.test(low)) {
      category = 'Connectivity';
    }

    const entry = buckets.get(category) ?? { count: 0, sampleHint: hint, hosts: [] };
    entry.count++;
    if (item.hostname && entry.hosts.length < 3) entry.hosts.push(item.hostname);
    buckets.set(category, entry);
  }

  let topCategory: RolloutFailureAnalysis['category'] = 'Package Error';
  let topEntry: { count: number; sampleHint: FriendlyErrorHint; hosts: string[] } | null = null;
  for (const [cat, entry] of buckets.entries()) {
    if (!topEntry || entry.count > topEntry.count) {
      topCategory = cat;
      topEntry = entry;
    }
  }
  if (!topEntry) return null;

  const hostPreview = topEntry.hosts.length > 0 ? ` (${topEntry.hosts.join(', ')})` : '';
  return {
    category: topCategory,
    count: topEntry.count,
    summary: `${topEntry.count}/${failed.length} failed target(s) hit ${topCategory.toLowerCase()} errors${hostPreview}: ${topEntry.sampleHint.summary}`,
    suggestedAction: topEntry.sampleHint.suggestion,
  };
}

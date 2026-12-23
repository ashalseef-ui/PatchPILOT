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

  // Connection refused / blocked port
  if (lower.includes('econnrefused') || lower.includes('connection refused') || lower.includes('actively refused')) {
    const portMatch = text.match(/port\s+(\d{1,5})|:(\d{2,5})\b/i);
    const port = portMatch?.[1] || portMatch?.[2];
    const portTip =
      port === '5985' || port === '5986'
        ? `WinRM port ${port} appears closed — turn on Windows Remote Management or allow it in the firewall.`
        : port === '22'
          ? 'SSH port 22 appears closed — verify the SSH service is running on the device.'
          : port === '445'
            ? 'Windows file-sharing port 445 is blocked — check firewall rules on that PC or network.'
            : port === '389' || port === '636'
              ? `Directory port ${port} is unreachable — check your Domain Controller address and firewall.`
              : port
                ? `Port ${port} refused the connection — check that the service is running and not blocked by a firewall.`
                : 'The target service refused the connection — verify remote management is enabled and firewall rules allow it.';
    return {
      summary: port ? `Port ${port} is closed or blocked on the target.` : 'The target device refused the connection.',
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
      summary: 'Lost connection to the PatchPilot server before the response arrived.',
      suggestion:
        'Check Recent Processes or the device Software/Patches list to see if the uninstall is still running or completed, verify the PatchPilot server is running, and retry if needed.',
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
    lower.includes('requires running patchpilot on a')
  ) {
    return {
      summary: 'No Windows host connection or online connector was available to push this change.',
      suggestion:
        'Run PatchPilot on a domain-joined Windows PC with WinRM enabled, or pair an Online On-Premises Connector inside the target network.',
      matched: true,
    };
  }

  // WinRM / TrustedHosts / PowerShell remoting
  if (
    lower.includes('trustedhosts') ||
    lower.includes('wsman') ||
    lower.includes('ws-management') ||
    lower.includes('winrm service') ||
    lower.includes('winrm quickconfig') ||
    lower.includes('winrm client') ||
    lower.includes('winrm cannot') ||
    lower.includes('winrm/') ||
    lower.includes('allow implicit credentials') ||
    lower.includes('executionpolicy') ||
    lower.includes('execution policy') ||
    /\bwinrm\b.*\b(blocked|denied|failed|error|refused|disabled|cannot|rejected|unavailable)\b/i.test(text)
  ) {
    return {
      summary: 'Windows remote management blocked this request.',
      suggestion: 'Check that WinRM is running on the target PC, TrustedHosts is configured (or use HTTPS port 5986), and firewall rules permit remoting.',
      matched: true,
    };
  }

  // TLS / certificate issues
  if (
    lower.includes('certificate') ||
    lower.includes('self-signed') ||
    lower.includes('self signed') ||
    lower.includes('unable_to_verify') ||
    lower.includes('cert_has_expired') ||
    lower.includes('ssl')
  ) {
    return {
      summary: 'Secure certificate check failed.',
      suggestion: 'Confirm the device certificate is valid and trusted, or switch to the matching TLS port setting in Credentials.',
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

  // Command-line length overflow
  if (lower.includes('enametoolong') || lower.includes('command line is too long') || lower.includes('argument list too long')) {
    return {
      summary: 'The command passed to the operating system exceeded the system length limit.',
      suggestion: 'Update or restart the PatchPilot server/connector so large scripts run from a temporary script file instead of inline command arguments.',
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

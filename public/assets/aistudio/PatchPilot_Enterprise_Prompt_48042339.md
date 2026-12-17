# PatchPilot — Enterprise Patch and Firmware Management Platform

Build an enterprise patch and firmware management platform called **PatchPilot**.

PatchPilot centrally discovers, assesses, approves, schedules, deploys, and verifies updates across an organization’s entire IT infrastructure.

## Supported Environment

- Windows Server physical and virtual machines
- Windows 10/11 desktops and laptops
- Microsoft and third-party installed applications
- Network switches, routers, firewalls, and wireless access points
- SAN/NAS storage arrays and storage appliances
- Optional adapters for hypervisors, printers, UPS devices, and backup appliances

PatchPilot must handle **operating-system patches, application updates, drivers, firmware, and device configuration backups** as different update types with different validation and deployment requirements.

## Core Features

### 1. Discovery and Asset Inventory

Provide an on-premises connector that discovers and inventories devices using appropriate read-only methods:

- Active Directory and Windows management interfaces for Windows devices
- Installed software inventory through supported Windows management tools
- SNMPv3, SSH, or vendor APIs for supported network and storage devices
- Manual entry and CSV import for unsupported devices

Each asset should include:

- Hostname, IP addresses, MAC address, and serial number
- Asset type, manufacturer, model, OS or firmware version
- Site, department, owner, environment, and criticality
- Installed applications and versions where supported
- Deployment ring and maintenance group
- Last discovery, check-in, scan, and successful update
- Connection method and connector health
- Support and end-of-life status

Show discovery errors honestly. Never present an unreachable or unscanned device as compliant.

### 2. Unified Update Catalog

Maintain a catalog containing:

- Windows updates and cumulative updates
- Microsoft and third-party application updates
- Network and storage firmware releases
- Vendor bulletin and CVE identifiers
- Severity, CVSS score, and known-exploited status
- Affected products and versions
- Release date, download size, and source
- Superseded updates and prerequisites
- Reboot or service-disruption requirements
- Firmware compatibility and upgrade-path requirements
- Vendor support and end-of-life information

Support importing update metadata from files or approved vendor feeds. Clearly identify sample or manually entered catalog data.

### 3. Assessment and Compliance Matrix

For every asset/update pair, track:

`Not assessed`, `Not applicable`, `Pending`, `Approved`, `Scheduled`, `Downloading`, `Installing`, `Verification pending`, `Compliant`, `Failed`, `Reboot required`, `Rolled back`, or `Excluded`.

Each exclusion requires a reason, owner, approval, and expiration date.

Provide a filterable matrix showing which assets need each update and which updates apply to each asset. Record the evidence and timestamp behind every status.

### 4. Deployment Rings and Dependency Planning

Support separate rings such as:

**Test → Pilot → Broad → All**

Administrators can assign assets by site, department, device type, criticality, or manual selection.

Before promotion, display:

- Pending prerequisites
- Unsupported firmware upgrade paths
- Failed or unreachable assets
- Required reboots or downtime
- Devices lacking a recent configuration backup
- Failed health checks from the previous ring

Allow dependencies between updates, such as installing intermediate firmware before the target release.

### 5. Scheduling and Maintenance Windows

Support one-time and recurring maintenance windows by asset group.

Include:

- Start/end time and timezone
- Blackout dates
- Maximum concurrent jobs
- Pre-update and post-update health checks
- Automatic pause when a failure threshold is reached
- Optional reboot coordination
- Cluster, redundant-switch, and storage-controller sequencing

An outside-window override must require elevated permission, a reason, and an audit entry.

### 6. Approval Workflows

Require configurable approval based on severity, asset criticality, and update type.

Critical updates and production network/storage firmware changes should require a second approver. The requester cannot approve their own high-risk deployment.

Show the proposed targets, risks, maintenance window, rollback plan, and validation results to the approver.

### 7. Deployment Execution

Create a job-based execution engine with:

- Queued, running, paused, completed, partially completed, failed, and cancelled states
- Per-device progress and timestamped logs
- Retries with limits and backoff
- Timeout handling
- Idempotent job processing
- Ring-by-ring promotion
- Cancellation of pending jobs without falsely marking them successful
- Post-installation verification using a fresh scan or device report

For network and storage devices, support pre-change configuration backup, firmware validation, vendor-specific health checks, and rollback instructions where the device supports them.

Do not silently simulate a successful deployment. Demonstration adapters must be clearly labelled **Simulated**.

### 8. Dashboard and Alerting

The dashboard should show:

- Overall compliance and excluded assets
- Compliance by severity, site, department, OS, and asset type
- Missing Critical and known-exploited updates
- Failed deployments at the top of the page
- Oldest unpatched Critical vulnerabilities
- Unreachable and stale assets
- Pending approvals
- Upcoming maintenance windows
- Active deployments and recent failures
- A 30-day compliance trend
- Unsupported and end-of-life systems

Include drill-down from every summary figure to the underlying assets and updates.

### 9. Reports and Exports

Provide filters for date range, site, department, asset type, severity, update type, ring, and status.

Generate:

- Compliance summary
- Missing-update report
- Deployment results
- Failed and unreachable assets
- Approval history
- Exclusion report
- End-of-life inventory
- Executive summary

Export reports as CSV, with a printable PDF layout for executive summaries.

### 10. Audit Log and Roles

Record every discovery, approval, rejection, deployment, cancellation, exclusion, rollback, configuration change, and report export.

Include actor, timestamp, target, previous value, new value, reason, and correlation ID.

Roles:

- **Administrator:** full configuration and credential management
- **Operator:** scans, deployments, schedules, and ring promotion
- **Approver:** review and approve eligible deployments
- **Auditor:** read-only access and exports
- **Read-only user:** dashboards and assigned reports

## Architecture and Security

Use **TanStack Start, React, TypeScript, Tailwind, shadcn/ui, and Lovable Cloud** for the application, database, authentication, and row-level security.

Because private devices are not directly reachable from a cloud application, create a separately runnable **on-premises connector service** with a documented interface. It should establish an outbound encrypted connection, authenticate to the platform, receive authorized jobs, and return signed results.

Use adapter interfaces for Windows, network, storage, and simulated devices. Start with simulated adapters and realistic sample data, then add real protocol integrations without changing the core job model.

Never store device credentials in frontend code, logs, or ordinary asset fields. Use encrypted server-side secret storage, restricted credential references, TLS, short-lived connector tokens, and comprehensive authorization checks.

### Suggested Data Model

`assets`, `installed_software`, `updates`, `asset_updates`, `rings`, `ring_members`, `maintenance_windows`, `deployments`, `deployment_targets`, `approvals`, `exclusions`, `connectors`, `jobs`, `job_events`, `configuration_backups`, `users`, and `audit_log`.

## User Interface

Use a dense, professional light-theme interface with left navigation:

**Dashboard, Assets, Updates, Compliance, Deployments, Approvals, Maintenance, Reports, Audit Log, Connectors, Settings**

Include searchable, sortable, paginated tables, colored status badges, asset and update detail drawers, bulk selection, saved filters, and clear empty/error states.

The interface must work on a 1280px desktop and a phone, with tables becoming usable card or horizontal-scroll layouts on small screens.

Seed approximately 60 realistic assets across Windows servers, Windows desktops, installed applications, switches, firewalls, access points, and storage arrays.

## Non-Negotiable Rules

- An update is compliant only when every applicable, non-excluded target has verified success.
- Unscanned, unreachable, or stale assets cannot be counted as compliant.
- Exclusions must be visible and excluded from compliance calculations transparently.
- Network and storage firmware cannot deploy when prerequisites or required backups are missing.
- High-risk production changes require independent approval.
- Failed deployments and unreachable devices must be prominently visible.
- Every state change must create an audit event.
- A reboot message alone is not proof of successful installation.
- Simulated discovery and deployment results must always be labelled as simulated.
- Real credentials and private device information must never appear in the browser, sample data, logs, or exports.

## Delivery Order

1. Dashboard, asset inventory, and sample data
2. Update catalog, installed software inventory, and compliance matrix
3. Rings, maintenance windows, approvals, and deployment jobs
4. Windows and device adapter interfaces with simulated execution
5. Reports, exports, notifications, and audit log
6. On-premises connector and real Windows/network/storage adapters
7. Authentication, persistent data, and role-based authorization

## Acceptance Test

Using simulated adapters, discover a Windows server, Windows desktop, managed switch, and storage array. Detect a missing Windows security update, an outdated third-party browser, and available switch firmware.

Promote the Windows update from Pilot to Broad within an approved maintenance window. Confirm that only freshly verified assets become Compliant and that one unreachable asset remains unresolved.

Schedule the switch firmware update, require a configuration backup and independent approval, simulate one target failure, and confirm that automatic rollout pauses.

Finally, sign in as an Auditor and verify the approvals, deployments, failure, exclusion calculations, audit events, and CSV export.

# AD DS Health Toolkit

**Run five Active Directory health and security checks and see what needs a second look.** A read-only PowerShell collector writes a local JSON snapshot. The browser dashboard opens it offline; it never uploads your report.

![Sample dashboard showing legacy authentication evidence and review coverage](dashboard.png)

## Try it without Active Directory

1. Download the [full toolkit ZIP](ad-ds-health-toolkit.zip) and extract it.
2. Open [`docs/index.html`](index.html) in your browser. It opens with fictional data, so no domain access is needed.
3. Select a check, including **Legacy authentication** or **GPO scope**, to see findings, evidence, and next steps.

<details>
<summary>Watch the sample walkthrough</summary>

![Walkthrough of the fictional AD DS health report](walkthrough.gif)

</details>

## Collect a report

Use a domain-connected Windows workstation with **Windows PowerShell 5.1 or PowerShell 7**, the **ActiveDirectory** module from RSAT, **DnsClient**, network access to the target domain and its DNS resolver, and an approved account that can read the relevant directory and replication information. The script uses your current Windows identity; it does not request credentials or assume Domain Admin. Confirm access in a lab before using it in production.

From the extracted folder:

```powershell
# Replace both values with those of an authorized domain and a new local file.
.\Get-ADDSHealthReport.ps1 -Domain 'lab.example.test' -OutputPath "$env:TEMP\ad-health.json"
```

Open [`docs/index.html`](index.html), then choose the report file with the local import control. For a large directory, narrow computer review to an OU with `-SearchBase`, set `-MaxComputers` to bound results, or use `-InactiveDays` to change the 90-day default. Use `-DnsServer` to test a specific resolver; otherwise the workstation resolver is used. The output path must be new and its parent directory must already exist.

The GPO check uses the GroupPolicy module (GPMC/RSAT) and approved read access to GPOs and OUs. If it is unavailable, the scope assessment is incomplete. The default bounds are 250 linked OUs and 150 linked GPO reports; adjust with `-MaxGpoOus` and `-MaxGpoReports` after reviewing the scope. No GPOs are changed.

Legacy event collection is opt-in. By default it queries up to 30 discovered DCs; list approved destination hosts explicitly with `-LegacyEventHosts`. Use discovered DC FQDNs for DC-specific checks, not short aliases. Event log permissions and remote log access are separate from directory-read access.

```powershell
.\Get-ADDSHealthReport.ps1 -Domain 'lab.example.test' -OutputPath "$env:TEMP\ad-legacy.json" `
  -IncludeLegacyAuth -LegacyEventHosts 'dc01.lab.example.test','files01.lab.example.test' -LegacyLookbackDays 7
```

The collector limits each host/query to `-MaxLegacyEventsPerQuery` matching records (default 25), and flags truncation. A denied, quiet, or disabled log does not indicate that a protocol is absent. See the [legacy authentication and GPO runbook](legacy-auth-runbook.md).

## Read the findings

If the report flags a controller, use [DCDiag](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/dcdiag) to narrow down the cause. Compare the **Replications** test with the replication findings and the **DNS** test with the locator results. Record access errors separately from failed tests.

| Check | What it tells you | What it doesn't tell you |
| --- | --- | --- |
| **Replication** | Current failures returned per discovered controller; query errors are reported separately. | No current failures returned is not proof that every partition is current. |
| **DNS locator** | Whether one resolver returns domain-wide LDAP SRV targets that match discovered controllers. | It does not check site-specific records, all resolvers, port reachability, or LDAP health. |
| **Stale computers** | Enabled computer accounts past the threshold based on replicated `lastLogonTimestamp`, or older accounts with no timestamp. | Timestamp replication is approximate. Neither age nor a missing timestamp is permission to disable or delete an account. Confirm ownership, activity, and exceptions first. |
| **Legacy authentication** | Possible NTLMv1, Windows Digest, Kerberos RC4/DES, unsigned or cleartext LDAP, LDAP channel-binding failure, and SMBv1 attempts in scoped Windows logs. | Not a full inventory. Some signals are attempts or ambiguous and may not identify an AD object. |
| **GPO scope** | Default Domain Policy root link and account settings found in other root or OU-linked GPOs. | Not effective policy or approval to move OU policies. Fine-grained policies require separate review. |

**Pass** means this check found no issue within its scope. **Review** means validate a finding. **Partial** or **Unknown** means the tool could not complete the check as defined. This is a single-domain snapshot, not a forest audit, change plan, or compliance score.

## Data handling and validation

The collector makes no changes to directory objects, DNS, GPOs, audit settings, registries, or protocols. The viewer performs no network calls. Reports may contain internal hostnames, domains, addresses, account names, event identifiers, and error details; store them in an approved location outside the repository. Publish only fictional fixtures. Use Windows or organizational controls to secure your local report.

From the extracted toolkit ZIP, run the mocked tests with:

```powershell
.\tests\Test-Collector.ps1
.\tests\Test-LegacyAuth.ps1
.\tests\Test-GpoScope.ps1
```

The automated suite exercises report generation, failures, partial results, and overwrite protection without contacting a domain. The viewer was tested in Chromium with fictional v1 and v2 reports. No live AD domain validation has been performed.

**Microsoft references:** [Replication failures](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adreplicationfailure) · [DNS resolution](https://learn.microsoft.com/en-us/powershell/module/dnsclient/resolve-dnsname) · [Last-Logon-Timestamp](https://learn.microsoft.com/en-us/windows/win32/adschema/a-lastlogontimestamp)

**Related:** [Cloud Architecture Portfolio](https://github.com/dilawarhassanshaikh/cloud-architecture-portfolio) · [Entra Conditional Access Simulator](https://github.com/dilawarhassanshaikh/entra-conditional-access-simulator) · [Defender XDR Deployment Toolkit](https://github.com/dilawarhassanshaikh/microsoft-defender-xdr)

Independent project, not affiliated with Microsoft. [MIT license](LICENSE).

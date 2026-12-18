# AD DS Health Toolkit

**Run three common Active Directory health checks and see what needs a second look.** A read-only PowerShell collector writes a local JSON snapshot. The browser dashboard opens it offline; it never uploads your report.

![Sample dashboard showing replication, DNS locator, and stale computer checks](dashboard.png)

## Try it without Active Directory

1. Download the [full toolkit ZIP](https://github.com/dilawarhassanshaikh/AD-Health/raw/refs/heads/main/ad-ds-health-toolkit.zip) and extract it.
2. Open `docs/index.html` in your browser. It opens with fictional data, so no domain access is needed.
3. Select **Replication**, **DNS locator**, or **Stale computers** to see the finding and the next manual check.

<details>
<summary>Watch the sample walkthrough</summary>

![Walkthrough of the fictional AD DS health report](walkthrough.gif)

</details>

[View the standalone dashboard source](index.html) · [Sample JSON](sample-report.json)

## Collect a report

Use a domain-connected Windows workstation with **Windows PowerShell 5.1 or PowerShell 7**, the **ActiveDirectory** module from RSAT, **DnsClient**, network access to the target domain and its DNS resolver, and an approved account that can read the relevant directory and replication information. The script uses your current Windows identity; it does not request credentials or assume Domain Admin. Confirm access in a lab before using it in production.

From the extracted folder:

```powershell
# Replace both values with those of an authorized domain and a new local file.
.\Get-ADDSHealthReport.ps1 -Domain 'lab.example.test' -OutputPath "$env:TEMP\ad-health.json"
```

Open `docs/index.html` from the extracted toolkit, then choose the report file with the local import control. For a large directory, narrow computer review to an OU with `-SearchBase`, set `-MaxComputers` to bound results, or use `-InactiveDays` to change the 90-day default. Use `-DnsServer` to test a specific resolver; otherwise the workstation resolver is used. The output path must be new and its parent directory must already exist.

## Read the findings

| Check | What it tells you | What it doesn't tell you |
| --- | --- | --- |
| **Replication** | Current failures returned per discovered controller; query errors are reported separately. | No current failures returned is not proof that every partition is current. |
| **DNS locator** | Whether one resolver returns domain-wide LDAP SRV targets that match discovered controllers. | It does not check site-specific records, all resolvers, port reachability, or LDAP health. |
| **Stale computers** | Enabled computer accounts past the threshold based on replicated `lastLogonTimestamp`, or older accounts with no timestamp. | Timestamp replication is approximate. Neither age nor a missing timestamp is permission to disable or delete an account. Confirm ownership, activity, and exceptions first. |

**Pass** means this check found no issue within its scope. **Review** means validate a finding. **Partial** or **Unknown** means the tool could not complete the check as defined. This is a single-domain snapshot, not a forest audit, change plan, or compliance score.

## Data handling and validation

The collector makes no changes to directory objects or DNS. The viewer performs no network calls. Reports may contain internal hostnames, domains, account names, and error details; store them in an approved location outside the repository. Publish only fictional fixtures. Use Windows or organizational controls to secure your local report.

From the extracted toolkit ZIP, run the mocked collector tests with:

```powershell
.\tests\Test-Collector.ps1
```

The automated suite exercises report generation, failures, partial results, and overwrite protection without contacting a domain. No live AD domain validation has been performed.

**Microsoft references:** [Replication failures](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adreplicationfailure) · [DNS resolution](https://learn.microsoft.com/en-us/powershell/module/dnsclient/resolve-dnsname) · [Last-Logon-Timestamp](https://learn.microsoft.com/en-us/windows/win32/adschema/a-lastlogontimestamp)

**Related:** [Cloud Architecture Portfolio](https://github.com/dilawarhassanshaikh/cloud-architecture-portfolio) · [Entra Conditional Access Simulator](https://github.com/dilawarhassanshaikh/entra-conditional-access-simulator) · [Defender XDR Deployment Toolkit](https://github.com/dilawarhassanshaikh/microsoft-defender-xdr)

Independent project, not affiliated with Microsoft. [MIT license](LICENSE).

# Read-only account-policy link review. Dot-source from Get-ADDSHealthReport.ps1.
function Get-ADHAccountGpoScope {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [ValidateRange(1,5000)][int]$MaxOus = 250,
        [ValidateRange(1,1000)][int]$MaxGpos = 150
    )

    $result = [ordered]@{ key = 'gpo-scope'; status = 'unknown'; summary = ''; coverage = ''; rows = @() }
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $issues = New-Object 'System.Collections.Generic.List[string]'
    $defaultId = '31b2f340-016d-11d2-945f-00c04fb984f9'
    $where = ''
    try {
        $domainInfo = Get-ADDomain -Identity $Domain -Server $Domain -ErrorAction Stop
        $dn = [string]$domainInfo.DistinguishedName
        $where = [string]$domainInfo.PDCEmulator
        if (-not $dn -or -not $where) { throw 'The domain DN or PDC emulator could not be determined.' }
        # Pinned to one DC so root, OU and policy reads do not silently mix replicas.
        $root = Get-GPInheritance -Target $dn -Domain $Domain -Server $where -ErrorAction Stop
        if ($null -eq $root -or -not $root.PSObject.Properties['GpoLinks']) { throw 'The domain-root link list was not returned.' }
    } catch {
        $result.summary = 'Domain-root GPO scope could not be assessed.'
        $result.coverage = 'Requires ActiveDirectory and GroupPolicy (RSAT/GPMC), access to the domain PDC, and permission to read links and SYSVOL.'
        $result.rows = @([ordered]@{ subject = $Domain; detail = $_.Exception.Message
            action = 'Verify the read permissions and the GroupPolicy and ActiveDirectory modules; rerun from Windows.' })
        return $result
    }

    $rootLinks = @{}
    foreach ($link in @($root.GpoLinks)) {
        if ($null -ne $link -and $link.Enabled -eq $true -and $link.GpoId) {
            $rootLinks[([guid]$link.GpoId).ToString()] = $link
        }
    }
    $ouLinks = @{}
    $ouCount = 0
    $review = $false
    if (-not $rootLinks.ContainsKey($defaultId)) {
        $review = $true
        $rows.Add([ordered]@{ subject = 'Default Domain Policy'
            detail = 'Its well-known GUID has no enabled direct link at the domain root.'
            action = 'Validate the intended domain account-policy design and any alternate root-linked GPO in GPMC; do not relink blindly.'
            evidence = "Get-GPInheritance: $dn; GUID $defaultId" })
    }

    try {
        $ous = @(Get-ADOrganizationalUnit -LDAPFilter '(gPLink=*)' -SearchBase $dn -SearchScope Subtree -Server $where -Properties gPLink -ResultSetSize ($MaxOus + 1) -ErrorAction Stop)
        if ($ous.Count -gt $MaxOus) { $issues.Add("OU limit reached ($MaxOus linked OUs).") }
        foreach ($ou in ($ous | Select-Object -First $MaxOus)) {
            $ouCount++
            # [MS-GPOL]: options bit 0 disables a link; bit 1 marks it enforced.
            $raw = [string]$ou.gPLink
            $parsed = [regex]::Matches($raw, '(?i)\[LDAP://CN=\{([0-9a-f-]{36})\},CN=Policies,CN=System,([^\]]+);([0-3])\]')
            # Do not silently treat unrecognized link records as absent.
            if ($parsed.Count -ne ([regex]::Matches($raw, '(?i)\[LDAP://')).Count) {
                if (-not $issues.Contains('One or more OU link records could not be parsed.')) { $issues.Add('One or more OU link records could not be parsed.') }
            }
            foreach ($match in $parsed) {
                if ([int]$match.Groups[3].Value -band 1) { continue }
                if ($match.Groups[2].Value -ine $dn) {
                    if (-not $issues.Contains('Cross-domain OU links were not inspected.')) { $issues.Add('Cross-domain OU links were not inspected.') }
                    continue
                }
                $id = ([guid]$match.Groups[1].Value).ToString()
                if (-not $ouLinks.ContainsKey($id)) { $ouLinks[$id] = New-Object 'System.Collections.Generic.List[string]' }
                if (-not $ouLinks[$id].Contains([string]$ou.DistinguishedName)) { $ouLinks[$id].Add([string]$ou.DistinguishedName) }
            }
        }
    } catch {
        $issues.Add("OU link collection incomplete: $($_.Exception.Message)")
    }

    if ($ouLinks.ContainsKey($defaultId)) {
        $review = $true
        $rows.Add([ordered]@{ subject = 'Default Domain Policy: OU link'
            detail = "An enabled direct OU link was found on $($ouLinks[$defaultId].Count) assessed OU(s)."
            action = 'Review whether the OU link is intentional. Domain defaults depend on domain-root account policy; an OU link is not a substitute.'
            evidence = (($ouLinks[$defaultId] | Select-Object -First 4) -join ' | ') })
    }

    $ids = @()
    if ($rootLinks.ContainsKey($defaultId)) { $ids += $defaultId }
    $ids += @($rootLinks.Keys | Where-Object { $_ -ne $defaultId } | Sort-Object)
    $ids += @($ouLinks.Keys | Where-Object { -not $rootLinks.ContainsKey($_) } | Sort-Object)
    if ($ids.Count -gt $MaxGpos) { $issues.Add("GPO report limit reached ($MaxGpos linked GPOs; domain-root links prioritized).") }

    $knownSettings = @(
        'MinimumPasswordAge','MaximumPasswordAge','MinimumPasswordLength','PasswordComplexity','PasswordHistorySize','ClearTextPassword',
        'LockoutBadCount','ResetLockoutCount','LockoutDuration',
        'MaxTicketAge','MaxRenewAge','MaxServiceAge','MaxClockSkew','TicketValidateClient'
    )
    $reports = 0
    $rootDefinitions = @{}
    foreach ($id in ($ids | Select-Object -First $MaxGpos)) {
        $name = if ($rootLinks.ContainsKey($id)) { [string]$rootLinks[$id].DisplayName } else { $id }
        try {
            $xml = New-Object System.Xml.XmlDocument
            $xml.XmlResolver = $null
            $xml.LoadXml([string](Get-GPOReport -Guid ([guid]$id) -ReportType Xml -Domain $Domain -Server $where -ErrorAction Stop))
            $computer = $xml.SelectSingleNode("/*[local-name()='GPO']/*[local-name()='Computer']")
            if (-not $computer) { throw 'The GPO XML has no Computer section.' }
            $enabledNode = $computer.SelectSingleNode("*[local-name()='Enabled']")
            if (-not $enabledNode -or $enabledNode.InnerText -notin @('true','false')) { throw 'The GPO XML did not report whether Computer Configuration is enabled.' }
            $reports++
            if ($enabledNode.InnerText -eq 'false') {
                if ($id -eq $defaultId -and $rootLinks.ContainsKey($id)) {
                    $review = $true
                    $rows.Add([ordered]@{ subject = 'Default Domain Policy'
                        detail = 'The root link is enabled, but Computer Configuration is disabled.'
                        action = 'Verify which root-linked GPO defines domain account policy before changing settings.'
                        evidence = "Get-GPOReport: $id" })
                }
                continue
            }
            $label = $xml.SelectSingleNode("/*[local-name()='GPO']/*[local-name()='Name']")
            if ($label -and $label.InnerText) { $name = $label.InnerText }
            $settings = @(
                $computer.SelectNodes(".//*[local-name()='Account' and namespace-uri()='http://www.microsoft.com/GroupPolicy/Settings/Security']") | ForEach-Object {
                    $setting = $_.SelectSingleNode("*[local-name()='Name']")
                    if ($setting -and $setting.InnerText -in $knownSettings) { $setting.InnerText }
                } | Sort-Object -Unique
            )
            $settingList = $settings -join ', '
            if ($rootLinks.ContainsKey($id)) {
                if ($settings.Count) {
                    $rootDefinitions[$id] = $settings
                    if ($id -ne $defaultId) { $review = $true }
                    $detail = if ($id -eq $defaultId) {
                        "Enabled root-linked Default Domain Policy defines recognized account settings: $settingList."
                    } else {
                        "A different enabled root-linked GPO defines recognized account settings: $settingList."
                    }
                    $rows.Add([ordered]@{ subject = $name; detail = $detail
                        action = 'Verify precedence, permissions and effective domain policy. An alternate root-linked policy is not automatically a misconfiguration.'
                        evidence = "Get-GPInheritance + Get-GPOReport: $dn; GUID $id; direct root link order $($rootLinks[$id].Order)" })
                }
            } elseif ($settings.Count) {
                $review = $true
                $targets = ($ouLinks[$id] | Select-Object -First 4) -join ' | '
                if ($ouLinks[$id].Count -gt 4) { $targets += " | plus $($ouLinks[$id].Count - 4) OU(s)" }
                $rows.Add([ordered]@{ subject = $name
                    detail = "OU-linked without an enabled domain-root link. Recognized account settings: $settingList."
                    action = 'Confirm if this intentionally governs local computer accounts. For AD domain account defaults, review the domain-root GPO; use fine-grained password policies for selected AD users or global security groups where appropriate.'
                    evidence = "Get-GPOReport: $id; enabled OU links: $targets" })
            }
        } catch {
            $issues.Add("Could not inspect GPO $id ($name): $($_.Exception.Message)")
        }
    }

    if (-not $issues.Count -and -not $rootDefinitions.Count) {
        $review = $true
        $rows.Add([ordered]@{ subject = $Domain
            detail = 'No recognized password, lockout, or Kerberos account settings were found in enabled root-linked GPO computer sections.'
            action = 'Confirm the authoritative domain values and intended GPMC configuration. This finding does not mean the domain has no account policy.'
            evidence = "Direct root links and GPO XML for $dn" })
    }
    if ($issues.Count) {
        foreach ($issue in ($issues | Select-Object -First 12)) {
            $rows.Add([ordered]@{ subject = 'Coverage gap'; detail = $issue; action = 'Verify permissions and rerun with appropriate coverage limits.' })
        }
        if ($issues.Count -gt 12) {
            $rows.Add([ordered]@{ subject = 'Coverage gap'; detail = "$($issues.Count - 12) additional collection issue(s) omitted."; action = 'Review access to GPO reports.' })
        }
    }
    $result.status = if ($issues.Count) { 'partial' } elseif ($review) { 'review' } else { 'pass' }
    $result.summary = if ($issues.Count) { 'Account-policy link review was incomplete; inspect any findings and coverage gaps.' } elseif ($review) { 'Review domain-root and OU placement of the reported account policies.' } else { 'Default Domain Policy has an enabled root link and no scope issues were found in the assessed account policies.' }
    $result.coverage = "Direct root links, $ouCount linked OU(s), $reports GPO report(s) read on $where. This is not resultant policy; security and WMI filtering, effective account values and fine-grained password policies were not evaluated."
    $result.rows = @($rows.ToArray())
    return $result
}

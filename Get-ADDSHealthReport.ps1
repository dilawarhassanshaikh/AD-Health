#Requires -Version 5.1
<#
.SYNOPSIS
  Collects read-only AD DS health, GPO scope, and optional legacy authentication evidence.
.DESCRIPTION
  Run on a domain-connected Windows admin workstation with the ActiveDirectory
  and DnsClient modules. The current Windows identity is used. The only write
  is a new local JSON report, which may contain sensitive infrastructure names.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$')]
    [string]$Domain,
    [Parameter(Mandatory)] [string]$OutputPath,
    [string]$DnsServer,
    [string]$SearchBase,
    [ValidateRange(30, 3650)] [int]$InactiveDays = 90,
    [ValidateRange(1, 10000)] [int]$MaxComputers = 500,
    [switch]$IncludeLegacyAuth,
    [ValidatePattern('^(?=.{1,253}$)[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*$')]
    [ValidateCount(1, 30)] [string[]]$LegacyEventHosts,
    [ValidateRange(1, 30)] [int]$LegacyLookbackDays = 7,
    [ValidateRange(1, 50)] [int]$MaxLegacyEventsPerQuery = 25,
    [ValidateRange(1, 5000)] [int]$MaxGpoOus = 250,
    [ValidateRange(1, 1000)] [int]$MaxGpoReports = 150
)
Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'

function New-Check {
    param([string]$Key, [string]$Status, [string]$Summary, [object[]]$Rows)
    [ordered]@{ key = $Key; status = $Status; summary = $Summary; rows = @($Rows) }
}

function New-Row {
    param([string]$Subject, [string]$Detail, [string]$Action)
    [ordered]@{ subject = $Subject; detail = $Detail; action = $Action }
}

$fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ([IO.Path]::GetExtension($fullPath) -ne '.json') { throw 'OutputPath must end in .json.' }
if ([IO.File]::Exists($fullPath)) { throw 'OutputPath already exists; choose a new report file.' }
if (-not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($fullPath))) {
    throw 'The output directory must already exist.'
}
Import-Module ActiveDirectory -ErrorAction Stop
Import-Module DnsClient -ErrorAction Stop
$domainInfo = Get-ADDomain -Identity $Domain -Server $Domain
$Domain = [string]$domainInfo.DNSRoot
$captured = [datetime]::UtcNow
$controllers = @()
$discoveryError = $null
try {
    $controllers = @(Get-ADDomainController -Filter * -Server $Domain)
    if ($controllers.Count -eq 0) { throw 'No domain controllers were returned.' }
} catch { $discoveryError = $_.Exception.Message }

$rRows = [System.Collections.Generic.List[object]]::new()
$rErrors = 0
$rAffected = 0
if ($null -ne $discoveryError) {
    $rStatus = 'unknown'
    $rSummary = 'Controller discovery failed. Replication was not checked.'
    $rRows.Add((New-Row $Domain $discoveryError 'Verify directory connectivity and read access.'))
} else {
    foreach ($dc in $controllers) {
        $hostName = [string]$dc.HostName
        try {
            $failures = @(Get-ADReplicationFailure -Target $hostName -Scope Server)
            if ($failures.Count -gt 0) {
                $rAffected++
                foreach ($failure in $failures) {
                    $rRows.Add((New-Row $hostName ('Partner: {0}; failure count: {1}; last error: {2}' -f $failure.Partner, $failure.FailureCount, $failure.LastError) 'Verify partner connectivity and inspect replication logs.'))
                }
            } else {
                $rRows.Add((New-Row $hostName 'No current failures returned by this query.' 'No action from this check.'))
            }
        } catch {
            $rErrors++
            $rRows.Add((New-Row $hostName $_.Exception.Message 'Retry from an authorized, connected admin workstation.'))
        }
    }
    $rStatus = if ($rErrors -eq $controllers.Count) { 'unknown' } elseif ($rErrors -gt 0) { 'partial' } elseif ($rAffected -gt 0) { 'review' } else { 'pass' }
    $rSummary = '{0} of {1} queried controllers reported failures; {2} could not be checked.' -f $rAffected, $controllers.Count, $rErrors
}

$dRows = [System.Collections.Generic.List[object]]::new()
$dnsName = "_ldap._tcp.dc._msdcs.$Domain"
$resolver = if ($DnsServer) { $DnsServer } else { 'workstation default' }
try {
    $dnsArgs = @{ Name = $dnsName; Type = 'SRV'; DnsOnly = $true; ErrorAction = 'Stop' }
    if ($DnsServer) { $dnsArgs.Server = $DnsServer }
    $targets = @(Resolve-DnsName @dnsArgs | Where-Object { $_.Type -eq 'SRV' } | ForEach-Object { $_.NameTarget.TrimEnd('.').ToLowerInvariant() } | Sort-Object -Unique)
    if ($targets.Count -eq 0) {
        $dStatus = 'review'
        $dSummary = "No LDAP SRV targets returned by $resolver."
        $dRows.Add((New-Row $dnsName $dSummary 'Confirm the zone and query an intended AD DNS resolver.'))
    } else {
        $expected = @($controllers | ForEach-Object { $_.HostName.TrimEnd('.').ToLowerInvariant() } | Sort-Object -Unique)
        $missing = @($expected | Where-Object { $_ -notin $targets })
        $extra = if ($expected.Count) { @($targets | Where-Object { $_ -notin $expected }) } else { @() }
        $extra = @($extra | Where-Object { $_ })
        foreach ($target in $targets) {
            $dRows.Add((New-Row $target "LDAP locator record returned by $resolver." 'Record presence does not prove LDAP reachability.'))
        }
        foreach ($target in $missing) {
            $dRows.Add((New-Row $target "Discovered controller not listed by $resolver." 'Check intended registration, DNS zone, and resolver.'))
        }
        foreach ($target in $extra) {
            $dRows.Add((New-Row $target 'DNS lists a target not seen in controller discovery.' 'Validate discovery scope and intended registration.'))
        }
        $dStatus = if ($null -ne $discoveryError) { 'partial' } elseif ($missing.Count -or $extra.Count) { 'review' } else { 'pass' }
        $dSummary = if ($null -ne $discoveryError) { "$($targets.Count) LDAP SRV target(s); controller comparison unavailable." } else { "$($targets.Count) LDAP SRV target(s); $($missing.Count) missing and $($extra.Count) unmatched." }
    }
} catch {
    $dStatus = 'unknown'
    $dSummary = "LDAP locator query failed on $resolver."
    $dRows.Add((New-Row $dnsName $_.Exception.Message 'Check access to an intended AD DNS resolver and retry.'))
}

$cRows = [System.Collections.Generic.List[object]]::new()
try {
    $cutoff = $captured.AddDays(-$InactiveDays)
    $fileTime = $cutoff.ToFileTimeUtc()
    $createdThreshold = $cutoff.ToString('yyyyMMddHHmmss.0Z', [Globalization.CultureInfo]::InvariantCulture)
    $ldapFilter = '(&(!(userAccountControl:1.2.840.113556.1.4.803:=2))(whenCreated<={1})(|(lastLogonTimestamp<={0})(!(lastLogonTimestamp=*))))' -f $fileTime, $createdThreshold
    $computerArgs = @{
        LDAPFilter = $ldapFilter; Server = $Domain
        Properties = @('lastLogonTimestamp', 'whenCreated')
        ResultSetSize = ($MaxComputers + 1)
    }
    if ($SearchBase) { $computerArgs.SearchBase = $SearchBase }
    $computers = @(Get-ADComputer @computerArgs)
    foreach ($computer in ($computers | Select-Object -First $MaxComputers | Sort-Object Name)) {
        $stamp = $computer.lastLogonTimestamp
        $detail = if ($null -ne $stamp -and [long]$stamp -gt 0) {
            'Replicated last sign-in: ' + [datetime]::FromFileTimeUtc([long]$stamp).ToString('yyyy-MM-dd')
        } else { 'No replicated last sign-in found; account creation is outside the review window.' }
        $cRows.Add((New-Row $computer.Name $detail 'Confirm ownership and recent activity before proposing any change.'))
    }
    $cStatus = if ($computers.Count -gt $MaxComputers) { 'partial' } elseif ($cRows.Count -gt 0) { 'review' } else { 'pass' }
    $cSummary = if ($cStatus -eq 'partial') { "Showing $MaxComputers candidates; limit reached. Narrow the search base." } else { "$($cRows.Count) enabled computer candidate(s) at the $InactiveDays-day threshold in scope." }
} catch {
    $cStatus = 'unknown'
    $cSummary = 'Computer candidate query did not complete.'
    $cRows.Clear()
    $cRows.Add((New-Row $Domain $_.Exception.Message 'Check directory read access and the optional search base.'))
}

. (Join-Path $PSScriptRoot 'LegacyAuth.ps1')
. (Join-Path $PSScriptRoot 'Get-ADHAccountGpoScope.ps1')
$dcNames = @($controllers | ForEach-Object { ([string]$_.HostName).TrimEnd('.') })
$eventHosts = if ($LegacyEventHosts) { @($LegacyEventHosts) } else { @($dcNames | Sort-Object -Unique | Select-Object -First 30) }
$legacy = Get-AdHealthLegacyAuth -Hosts $eventHosts -DomainControllers $dcNames -Days $LegacyLookbackDays -Limit $MaxLegacyEventsPerQuery -Enabled ([bool]$IncludeLegacyAuth)
if ($IncludeLegacyAuth -and -not $LegacyEventHosts -and $dcNames.Count -gt 30) {
    if ($legacy.status -ne 'unknown') { $legacy.status = 'partial' }
    $legacy.coverage += ' Default discovery exceeded the 30-host limit. Run separately with explicitly approved hosts.'
}
$gpo = Get-ADHAccountGpoScope -Domain $Domain -MaxOus $MaxGpoOus -MaxGpos $MaxGpoReports

$report = [ordered]@{
    schemaVersion = 2
    source = 'collected'
    domain = $Domain
    capturedAt = $captured.ToString('o')
    inactiveDays = $InactiveDays
    scope = if ($SearchBase) { 'specified search base for computer review' } else { 'single domain' }
    checks = @(
        (New-Check 'replication' $rStatus $rSummary ($rRows.ToArray()))
        (New-Check 'dns' $dStatus $dSummary ($dRows.ToArray()))
        (New-Check 'computers' $cStatus $cSummary ($cRows.ToArray()))
        $legacy
        $gpo
    )
}
$json = $report | ConvertTo-Json -Depth 8
$bytes = [Text.UTF8Encoding]::new($false).GetBytes($json)
$file = [IO.File]::Open($fullPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose() }
Write-Output $fullPath

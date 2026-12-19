# Read-only Windows event inspection. No audit, registry, or protocol settings are changed.
function Get-AdHealthAuditEvents {
    param([string]$HostName, [string]$LogName, [string]$XPath, [int]$Limit)
    $args = @{ LogName = $LogName; FilterXPath = $XPath; MaxEvents = $Limit; ErrorAction = 'Stop' }
    if ($HostName -notin @('.', 'localhost', [string]$env:COMPUTERNAME)) { $args.ComputerName = $HostName }
    try { Get-WinEvent @args }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }
    }
}

function Convert-AdHealthLegacyEvent {
    param($Event, [string]$HostName, [string]$Channel)
    [xml]$xml = $Event.ToXml()
    $nodes = @($xml.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']"))
    $data = @{}
    foreach ($node in $nodes) {
        $key = $node.GetAttribute('Name')
        if ($key) { $data[$key] = $node.InnerText }
    }
    $seen = $Event.TimeCreated.ToUniversalTime().ToString('o')
    $source = "$HostName | $Channel | Event $($Event.Id), record $($Event.RecordId) | $seen"
    $identity = if ($data['TargetUserName']) { $data['TargetUserName'] } else { '(identity not recorded)' }
    if ($data['TargetDomainName'] -and $data['TargetDomainName'] -ne '-') { $identity = "$($data['TargetDomainName'])\$identity" }
    $client = if ($data['IpAddress'] -and $data['IpAddress'] -ne '-') { $data['IpAddress'] } else { '(client address not recorded)' }
    switch ([int]$Event.Id) {
        4624 {
            if ($data['AuthenticationPackageName'] -eq 'NTLM' -and $data['LmPackageName'] -eq 'NTLM V1') {
                $unattributed = $data['TargetUserSid'] -in @('S-1-5-7', 'S-1-0-0', '-', '') -or
                    -not $data['TargetUserSid'] -or $data['TargetUserName'] -in @('ANONYMOUS LOGON','-','') -or -not $data['TargetUserName']
                $detail = if ($unattributed) { "NTLM V1 label without an attributable account; not evidence that a named AD object used NTLMv1. Client: $client." }
                    else { "Possible NTLMv1: Windows logged the NTLM V1 label. Client: $client; SID: $($data['TargetUserSid'])." }
                if ($unattributed) { $identity = 'NTLM V1 label (unattributed)' }
                $action = 'Validate with client/server telemetry and session context. The Windows label can reflect missing NTLMv2 key material; exclude anonymous activity from named-object counts.'
            } elseif ($data['AuthenticationPackageName'] -in @('WDigest','Digest')) {
                $detail = "Windows reported the $($data['AuthenticationPackageName']) authentication package for this successful logon. Client: $client."
                $action = 'Confirm the application and owner, then plan migration to modern authentication. Review WDigest credential caching separately.'
            } else { return }
        }
        { $_ -in 4768,4769 } {
            if ($data['Status'] -ne '0x0') { return }
            $weak = @{ '0x1'='DES-CBC-CRC'; '0x3'='DES-CBC-MD5'; '0x17'='RC4-HMAC'; '0x18'='RC4-HMAC-EXP' }
            $matchesFound = @()
            foreach ($field in @('TicketEncryptionType','SessionKeyEncryptionType')) {
                if ($data[$field] -match '^0x0*([0-9a-f]+)$') {
                    $code = '0x' + $Matches[1]
                    if ($weak.ContainsKey($code)) { $matchesFound += "$field=$($weak[$code]) ($code)" }
                }
            }
            if (-not $matchesFound.Count) { return }
            $service = if ($data['ServiceName']) { $data['ServiceName'] } else { '(service not recorded)' }
            $detail = "Weak Kerberos encryption: $($matchesFound -join '; '). Requester: $identity; service: $service; client: $client."
            $action = 'Review requester and service separately; validate key availability, encryption support, and dependencies before staging AES migration.'
        }
        2889 {
            if ($nodes.Count -lt 3) { throw 'LDAP event 2889 fields were not recognized.' }
            $client = $nodes[0].InnerText
            $identity = $nodes[1].InnerText
            if (-not $identity) { $identity = '(bind identity not recorded)' }
            $kind = switch ($nodes[2].InnerText) {
                '0' { 'unsigned SASL LDAP' }
                '1' { 'cleartext LDAP simple bind' }
                default { 'unsigned/cleartext LDAP (unclassified subtype)' }
            }
            $detail = "Client attempted $kind. Client: $client. Acceptance is not inferred."
            $action = 'Confirm the client and application owner; validate LDAP signing or TLS as appropriate before enforcing.'
        }
        2887 {
            $identity = $HostName
            $detail = 'DC reported a daily summary of permitted unsigned or cleartext LDAP binds. This event does not identify an individual object.'
            $action = 'Review per-client 2889 telemetry if authorized, or use your central log source.'
        }
        3039 {
            $identity = $HostName
            $detail = 'LDAP over TLS failed channel-binding validation. This is not proof of a cleartext LDAP bind.'
            $action = 'Inspect the event on the DC for the client and review channel-binding compatibility.'
        }
        3000 {
            $identity = if ($data['ClientAddress']) { $data['ClientAddress'] } elseif ($data['ClientName']) { $data['ClientName'] } elseif ($nodes.Count -eq 1 -and -not $nodes[0].GetAttribute('Name') -and $nodes[0].InnerText) { $nodes[0].InnerText } else { $HostName }
            $detail = 'SMB server recorded an SMBv1 connection attempt. This does not identify an authenticated account or prove successful access.'
            $action = 'Review the server event and client owner, then migrate the dependency to SMB2/3.'
        }
        default { return }
    }
    [ordered]@{ subject = $identity; detail = $detail; action = $action; evidence = $source }
}

function Get-AdHealthLegacyAuth {
    param([string[]]$Hosts, [string[]]$DomainControllers, [int]$Days, [int]$Limit, [bool]$Enabled)
    $rows = [Collections.Generic.List[object]]::new()
    $coverage = 'Point-in-time event evidence from explicitly scoped hosts only. Audit policy and log retention are not verified. No events does not prove absence; standalone app and network protocols are not covered.'
    if (-not $Enabled -or -not $Hosts) {
        $subject = if ($Enabled) { 'No event hosts discovered' } else { 'Legacy audit not requested' }
        $rows.Add([ordered]@{ subject=$subject; detail='No event data was collected.'; action='Use -IncludeLegacyAuth and specify approved -LegacyEventHosts when needed.' })
        return [ordered]@{ key='legacy-auth'; status='unknown'; summary='Legacy authentication was not assessed.'; coverage=$coverage; rows=$rows.ToArray() }
    }
    $ms = [long]$Days * 86400000
    $time = "TimeCreated[timediff(@SystemTime) &lt;= $ms]".Replace('&lt;','<')
    $scope = @(
        @{Name='Security'; Label='NTLMv1 and Digest'; DC=$false; Query="*[System[EventID=4624 and $time] and EventData[(Data[@Name='AuthenticationPackageName']='NTLM' and Data[@Name='LmPackageName']='NTLM V1') or Data[@Name='AuthenticationPackageName']='WDigest' or Data[@Name='AuthenticationPackageName']='Digest']]"},
        @{Name='Security'; Label='Kerberos RC4/DES'; DC=$true; Query="*[System[(EventID=4768 or EventID=4769) and $time] and EventData[Data[@Name='Status']='0x0' and ((Data[@Name='TicketEncryptionType']='0x1' or Data[@Name='TicketEncryptionType']='0x3' or Data[@Name='TicketEncryptionType']='0x17' or Data[@Name='TicketEncryptionType']='0x18') or (Data[@Name='SessionKeyEncryptionType']='0x1' or Data[@Name='SessionKeyEncryptionType']='0x3' or Data[@Name='SessionKeyEncryptionType']='0x17' or Data[@Name='SessionKeyEncryptionType']='0x18'))]]"},
        @{Name='Directory Service'; Label='LDAP signing and channel binding'; DC=$true; Query="*[System[(EventID=2887 or EventID=2889 or EventID=3039) and $time]]"},
        @{Name='Microsoft-Windows-SMBServer\Audit'; Label='SMBv1 attempts'; DC=$false; Query="*[System[EventID=3000 and $time]]"}
    )
    $success = 0
    $gaps = 0
    $signals = 0
    $hostsToCheck = @($Hosts | Sort-Object -Unique)
    foreach ($h in $hostsToCheck) {
        foreach ($q in $scope) {
            if ($q.DC -and $h -notin $DomainControllers) { continue }
            try {
                $records = @(Get-AdHealthAuditEvents -HostName $h -LogName $q.Name -XPath $q.Query -Limit ($Limit + 1))
                $success++
                if ($records.Count -gt $Limit) {
                    $gaps++
                    $rows.Add([ordered]@{subject="$h | $($q.Label)"; detail="Event cap reached ($Limit). Older matching records were not reviewed."; action='Use a shorter window or approved centralized log search.'})
                }
                foreach ($evt in ($records | Select-Object -First $Limit)) {
                    try {
                        $row = Convert-AdHealthLegacyEvent -Event $evt -HostName $h -Channel $q.Name
                        if ($null -ne $row) { $rows.Add($row); $signals++ }
                    } catch {
                        $gaps++
                        $rows.Add([ordered]@{subject="$h | $($q.Label)"; detail="An event could not be parsed (record $($evt.RecordId))."; action='Inspect the native event; its finding is not inferred.'})
                    }
                }
                if (-not $records.Count) {
                    $rows.Add([ordered]@{subject="$h | $($q.Label)"; detail="No matching events returned in the $Days-day query. Audit enablement and retention were not verified."; action='Confirm audit policy, log retention, and whether the relevant endpoints were included.'})
                }
            } catch {
                $gaps++
                $rows.Add([ordered]@{subject="$h | $($q.Label)"; detail="Event query unavailable: $($_.Exception.Message)"; action='Verify approved log-read access, channel availability, and remote event log connectivity.'})
            }
        }
    }
    if (-not @($hostsToCheck | Where-Object { $_ -in $DomainControllers }).Count) {
        $gaps++
        $rows.Add([ordered]@{subject='Domain controller coverage'; detail='No selected host matched a discovered controller FQDN; Kerberos and LDAP DC checks were skipped.'; action='Include approved DC FQDNs and verify controller discovery.'})
    }
    $status = if (-not $success) { 'unknown' } elseif ($gaps) { 'partial' } elseif ($signals) { 'review' } else { 'unknown' }
    [ordered]@{key='legacy-auth'; status=$status; summary="$signals event signal(s) across $($hostsToCheck.Count) host(s), with $gaps coverage gap(s). Requested window: $Days day(s)."; coverage=$coverage; rows=$rows.ToArray()}
}

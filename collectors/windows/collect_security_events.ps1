param(
    [switch]$Once,
    [int]$PollSeconds = 30
)

$ErrorActionPreference = 'Stop'

function Get-CollectorConfig {
    $baseUrl = $env:BLACKSIGNAL_API_BASE_URL
    $apiKey = $env:BLACKSIGNAL_COLLECTOR_API_KEY
    if ([string]::IsNullOrWhiteSpace($baseUrl)) {
        throw 'BLACKSIGNAL_API_BASE_URL is required.'
    }
    if ([string]::IsNullOrWhiteSpace($apiKey) -or $apiKey.Length -lt 32) {
        throw 'BLACKSIGNAL_COLLECTOR_API_KEY must contain at least 32 characters.'
    }
    $uri = [Uri]$baseUrl
    if ($uri.Scheme -ne 'https' -and $uri.Host -notin @('localhost', '127.0.0.1', '::1')) {
        throw 'Remote collector endpoints must use HTTPS.'
    }
    return @{ BaseUrl = $baseUrl.TrimEnd('/'); ApiKey = $apiKey }
}

function Get-EventFieldMap($EventRecord) {
    [xml]$xml = $EventRecord.ToXml()
    $fields = @{}
    foreach ($item in $xml.Event.EventData.Data) {
        $name = [string]$item.Name
        if (-not [string]::IsNullOrWhiteSpace($name)) {
            $fields[$name] = [string]$item.'#text'
        }
    }
    return $fields
}

function Send-EventBatch([array]$Events, [hashtable]$Config) {
    if ($Events.Count -eq 0) { return 0 }
    $body = @{ events = $Events } | ConvertTo-Json -Depth 10 -Compress
    $headers = @{ 'X-Collector-Key' = $Config.ApiKey }
    $uri = "$($Config.BaseUrl)/api/v1/events/ingest/batch"
    for ($attempt = 0; $attempt -lt 3; $attempt++) {
        try {
            $result = Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -ContentType 'application/json' -Body $body -TimeoutSec 15
            Write-Output "Accepted $($result.accepted) events; duplicates $($result.duplicates)."
            return [int]$result.accepted
        }
        catch {
            $statusCode = 0
            if ($_.Exception.Response) { $statusCode = [int]$_.Exception.Response.StatusCode }
            if ($statusCode -notin @(429, 500, 502, 503, 504) -or $attempt -eq 2) {
                # Avoid printing response bodies, request headers, or collector credentials.
                throw "Collector delivery failed (HTTP $statusCode)."
            }
            Start-Sleep -Seconds ([Math]::Pow(2, $attempt))
        }
    }
    return 0
}

function Invoke-CollectionCycle([hashtable]$Config, [string]$StatePath) {
    $computer = $env:COMPUTERNAME.ToLowerInvariant()
    $lastRecordId = 0L
    $startTime = (Get-Date).AddMinutes(-5)
    if (Test-Path -LiteralPath $StatePath) {
        try {
            $state = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
            $lastRecordId = [long]$state.last_record_id
            $startTime = [datetime]$state.checked_at
            if ($startTime.Kind -ne [DateTimeKind]::Local) { $startTime = $startTime.ToLocalTime() }
            $startTime = $startTime.AddSeconds(-5)
        }
        catch {
            throw 'Collector state file is invalid; preserve it for review, then restart with a clean state path.'
        }
    }

    $records = @(Get-WinEvent -FilterHashtable @{
        LogName = 'Security'
        Id = @(4624, 4625, 4728, 4732, 4756, 4719, 1102)
        StartTime = $startTime
    } -MaxEvents 200 -ErrorAction SilentlyContinue | Sort-Object RecordId)
    $events = [System.Collections.Generic.List[object]]::new()
    $newestRecordId = $lastRecordId
    foreach ($record in $records) {
        if ([long]$record.RecordId -le $lastRecordId) { continue }
        if ([long]$record.RecordId -gt $newestRecordId) { $newestRecordId = [long]$record.RecordId }
        $fields = Get-EventFieldMap $record
        $eventType = switch ([int]$record.Id) {
            4625 { 'failed_login' }
            4624 { 'successful_login' }
            { $_ -in @(4728, 4732, 4756) } { 'security_group_membership_change' }
            4719 { 'audit_policy_changed' }
            1102 { 'security_log_cleared' }
        }
        $username = [string]$fields['TargetUserName']
        if ([string]::IsNullOrWhiteSpace($username)) { $username = [string]$fields['MemberName'] }
        if ($username -in @('', '-', 'SYSTEM')) { $username = $null }
        $sourceIp = [string]$fields['IpAddress']
        if ($sourceIp -in @('', '-', '::1', '127.0.0.1')) { $sourceIp = $null }
        $hashInput = "$computer|$($record.RecordId)"
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($hashInput)) }
        finally { $sha.Dispose() }
        $eventId = 'win-' + [Convert]::ToHexString($hashBytes).ToLowerInvariant()
        $events.Add(@{
            event_id = $eventId
            timestamp = $record.TimeCreated.ToUniversalTime().ToString('o')
            hostname = $computer
            host_id = $computer
            username = $username
            source = 'windows_event'
            category = if ($record.Id -in @(4624, 4625)) { 'authentication' } elseif ($record.Id -in @(4728, 4732, 4756)) { 'account_management' } else { 'audit_configuration' }
            event_type = $eventType
            source_ip = $sourceIp
            severity = if ($record.Id -eq 1102) { 'critical' } elseif ($record.Id -in @(4719, 4728, 4732, 4756)) { 'high' } elseif ($record.Id -eq 4625) { 'medium' } else { 'low' }
            raw_event = @{ event_id = $record.Id; record_id = $record.RecordId; provider = $record.ProviderName; fields = $fields }
            tags = @('windows', 'security-log', 'authentication')
            simulated = $false
        })
    }

    $accepted = 0
    for ($index = 0; $index -lt $events.Count; $index += 100) {
        $count = [Math]::Min(100, $events.Count - $index)
        $batch = @($events.GetRange($index, $count))
        $accepted += Send-EventBatch $batch $Config
    }

    $directory = Split-Path -Parent $StatePath
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    $stateTemp = "$StatePath.tmp"
    @{ last_record_id = $newestRecordId; checked_at = (Get-Date).ToUniversalTime().ToString('o') } |
        ConvertTo-Json -Compress | Set-Content -LiteralPath $stateTemp -Encoding utf8
    Move-Item -LiteralPath $stateTemp -Destination $StatePath -Force
    return $accepted
}

try {
    $config = Get-CollectorConfig
    $statePath = Join-Path $env:LOCALAPPDATA 'BLACKSIGNAL\windows-security-state.json'
    if ($Once) {
        Invoke-CollectionCycle $config $statePath | Out-Null
        exit 0
    }
    while ($true) {
        try {
            Invoke-CollectionCycle $config $statePath | Out-Null
        }
        catch {
            Write-Warning "Collection cycle failed ($($_.Exception.GetType().Name)); event offset was not advanced."
        }
        Start-Sleep -Seconds ([Math]::Max(10, $PollSeconds))
    }
}
catch {
    Write-Error "Collector could not start ($($_.Exception.GetType().Name))."
    exit 1
}

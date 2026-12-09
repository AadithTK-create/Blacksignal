param(
    [switch]$Once,
    [int]$PollSeconds = 30
)

$ErrorActionPreference = 'Stop'
$LogName = 'Microsoft-Windows-Sysmon/Operational'
$EventTypeMap = @{
    1 = 'process_create'
    3 = 'network_connection'
    11 = 'file_create'
    12 = 'registry_object_create_delete'
    13 = 'registry_value_set'
    14 = 'registry_key_value_rename'
}

function Get-SysmonConfig {
    $baseUrl = $env:BLACKSIGNAL_API_BASE_URL
    $apiKey = $env:BLACKSIGNAL_COLLECTOR_API_KEY
    if ([string]::IsNullOrWhiteSpace($baseUrl)) { throw 'BLACKSIGNAL_API_BASE_URL is required.' }
    if ([string]::IsNullOrWhiteSpace($apiKey) -or $apiKey.Length -lt 32) { throw 'BLACKSIGNAL_COLLECTOR_API_KEY must contain at least 32 characters.' }
    $uri = [Uri]$baseUrl
    if ($uri.Scheme -ne 'https' -and $uri.Host -notin @('localhost', '127.0.0.1', '::1')) { throw 'Remote collector endpoints must use HTTPS.' }
    return @{ BaseUrl = $baseUrl.TrimEnd('/'); ApiKey = $apiKey }
}

function Convert-SysmonEvent($Record) {
    [xml]$xml = $Record.ToXml()
    $fields = @{}
    foreach ($item in $xml.Event.EventData.Data) {
        $name = [string]$item.Name
        if (-not [string]::IsNullOrWhiteSpace($name)) { $fields[$name] = [string]$item.'#text' }
    }
    $computer = ([string]$Record.MachineName).ToLowerInvariant()
    $hashInput = "$computer|$($Record.RecordId)"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $digest = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($hashInput)) }
    finally { $sha.Dispose() }
    $username = [string]$fields['User']
    if ([string]::IsNullOrWhiteSpace($username) -or $username -eq '-') { $username = $null }
    $process = [string]$fields['Image']
    if ([string]::IsNullOrWhiteSpace($process)) { $process = [string]$fields['TargetFilename'] }
    return @{
        event_id = 'sysmon-' + [Convert]::ToHexString($digest).ToLowerInvariant()
        timestamp = $Record.TimeCreated.ToUniversalTime().ToString('o')
        hostname = $computer
        host_id = $computer
        username = $username
        source = 'sysmon'
        category = if ($Record.Id -eq 1) { 'process' } elseif ($Record.Id -eq 3) { 'network' } else { 'system_change' }
        event_type = $EventTypeMap[[int]$Record.Id]
        source_ip = if ($fields['SourceIp'] -and $fields['SourceIp'] -notin @('-', '::1', '127.0.0.1')) { $fields['SourceIp'] } else { $null }
        destination_ip = if ($fields['DestinationIp'] -and $fields['DestinationIp'] -ne '-') { $fields['DestinationIp'] } else { $null }
        process_name = if ($process) { $process } else { $null }
        severity = 'low'
        raw_event = @{ event_id = $Record.Id; record_id = $Record.RecordId; provider = $Record.ProviderName; fields = $fields }
        tags = @('windows', 'sysmon', 'authorized-telemetry')
        simulated = $false
    }
}

function Send-SysmonBatch([array]$Events, [hashtable]$Config) {
    if ($Events.Count -eq 0) { return }
    $body = @{ events = $Events } | ConvertTo-Json -Depth 10 -Compress
    for ($attempt = 0; $attempt -lt 3; $attempt++) {
        try {
            $response = Invoke-RestMethod -Method Post -Uri "$($Config.BaseUrl)/api/v1/events/ingest/batch" -Headers @{ 'X-Collector-Key' = $Config.ApiKey } -ContentType 'application/json' -Body $body -TimeoutSec 15
            Write-Output "Accepted $($response.accepted) events; duplicates $($response.duplicates)."
            return
        }
        catch {
            $code = 0
            if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
            if ($code -notin @(429, 500, 502, 503, 504) -or $attempt -eq 2) { throw "Collector delivery failed (HTTP $code)." }
            Start-Sleep -Seconds ([Math]::Pow(2, $attempt))
        }
    }
}

function Invoke-SysmonCycle([hashtable]$Config, [string]$StatePath) {
    $lastRecordId = 0L
    $startTime = (Get-Date).AddMinutes(-5)
    if (Test-Path -LiteralPath $StatePath) {
        try {
            $state = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
            $lastRecordId = [long]$state.last_record_id
            $startTime = ([datetime]$state.checked_at).ToLocalTime().AddSeconds(-5)
        }
        catch { throw 'Collector checkpoint is invalid; preserve it for review before changing the state path.' }
    }
    $records = @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = @($EventTypeMap.Keys); StartTime = $startTime } -MaxEvents 10000 -ErrorAction SilentlyContinue | Sort-Object RecordId)
    $events = [System.Collections.Generic.List[object]]::new()
    $newest = $lastRecordId
    foreach ($record in $records) {
        if ([long]$record.RecordId -le $lastRecordId) { continue }
        if ([long]$record.RecordId -gt $newest) { $newest = [long]$record.RecordId }
        $events.Add((Convert-SysmonEvent $record))
    }
    for ($index = 0; $index -lt $events.Count; $index += 100) {
        $batchSize = [Math]::Min(100, $events.Count - $index)
        Send-SysmonBatch @($events.GetRange($index, $batchSize)) $Config
    }
    $directory = Split-Path -Parent $StatePath
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    $temporary = "$StatePath.tmp"
    @{ last_record_id = $newest; checked_at = (Get-Date).ToUniversalTime().ToString('o') } | ConvertTo-Json -Compress | Set-Content -LiteralPath $temporary -Encoding utf8
    Move-Item -LiteralPath $temporary -Destination $StatePath -Force
}

try {
    $config = Get-SysmonConfig
    $statePath = Join-Path $env:LOCALAPPDATA 'BLACKSIGNAL\sysmon-state.json'
    if ($Once) { Invoke-SysmonCycle $config $statePath; exit 0 }
    while ($true) {
        try { Invoke-SysmonCycle $config $statePath }
        catch { Write-Warning "Sysmon collection cycle failed ($($_.Exception.GetType().Name)); checkpoint was not advanced." }
        Start-Sleep -Seconds ([Math]::Max(10, $PollSeconds))
    }
}
catch {
    Write-Error "Sysmon collector could not start ($($_.Exception.GetType().Name))."
    exit 1
}

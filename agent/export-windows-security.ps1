<#
.SYNOPSIS
    Export supported Windows Security events as JSON Lines for the CyberSentinel agent.

.DESCRIPTION
    Reads only the local Security log of a machine you own or are authorized to
    monitor. It runs no other commands and changes nothing. Reading the
    Security log requires an elevated PowerShell or membership in the
    "Event Log Readers" group.

    Status: written against the documented Get-WinEvent output; it has not
    been run on a Windows host by this project's CI. The collector itself is
    tested with the fixture agent/fixtures/windows-security.jsonl.

.EXAMPLE
    .\agent\export-windows-security.ps1 -Hours 24 -Path security.jsonl
    python -m cybersentinel_agent --windows-security security.jsonl --dry-run
#>
param(
    [ValidateRange(1, 720)][int]$Hours = 24,
    [ValidateRange(1, 100000)][int]$MaxEvents = 5000,
    [Parameter(Mandatory = $true)][string]$Path
)

$ErrorActionPreference = "Stop"
$ids = 1102, 4624, 4625, 4720, 4726, 4728, 4732, 4756
$filter = @{ LogName = "Security"; Id = $ids; StartTime = (Get-Date).AddHours(-$Hours) }

$lines = Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction SilentlyContinue |
    ForEach-Object {
        $xml = [xml]$_.ToXml()
        $data = [ordered]@{}
        foreach ($item in $xml.Event.EventData.Data) { $data[$item.Name] = $item.'#text' }
        [ordered]@{
            EventID       = $_.Id
            EventRecordID = $_.RecordId
            TimeCreated   = $_.TimeCreated.ToUniversalTime().ToString("o")
            Computer      = $_.MachineName
            EventData     = $data
        } | ConvertTo-Json -Compress -Depth 3
    }

# UTF-8 without BOM, one JSON object per line.
[System.IO.File]::WriteAllLines($Path, [string[]]@($lines), [System.Text.UTF8Encoding]::new($false))
Write-Output "Wrote $(@($lines).Count) events to $Path"

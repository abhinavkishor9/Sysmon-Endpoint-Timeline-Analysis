
# Troubleshooting Notes – Endpoint Timeline Analysis

## 1. Sysmon Service Not Running

### Symptoms

- Sysmon64 service is stopped.
- Expected Sysmon events are not available.

### Checks

```powershell
Get-Service -Name "Sysmon*"
```

Check the event channel:

```powershell
Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" |
    Select-Object LogName, IsEnabled, RecordCount
```

### Investigation

Verify whether Sysmon is installed and whether the service is running.

Check the Windows Event Log for related service errors.

Do not reinstall Sysmon or modify its configuration without first understanding the cause.

---

## 2. Sysmon Event Channel Disabled or Unavailable

### Symptoms

- Get-WinEvent cannot access the Sysmon Operational channel.
- The event channel is disabled.
- No records are returned.

### Checks

```powershell
Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" |
    Format-List *
```

### Investigation

Verify:

- Event channel availability.
- Channel enabled status.
- Access permissions.
- Sysmon service status.
- Whether records exist in the selected collection window.

---

## 3. Expected Event IDs Are Missing

### Symptoms

Some event IDs are returned while others are absent.

### Check

```powershell
$EventIDs = 1, 3, 11, 12, 13, 14, 22

Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = $EventIDs
} -MaxEvents 100 |
    Group-Object Id |
    Select-Object Name, Count
```

### Investigation

Sysmon event collection depends on the active configuration and filtering rules.

In this lab, Event IDs 1, 3, 11, 13 and 22 were returned. Event IDs 12 and 14 were not returned during the collection window.

Do not assume that all event types are enabled or that the absence of an event proves that the corresponding activity never occurred.

---

## 4. No Events Returned for the Investigation Window

### Symptoms

The Get-WinEvent query returns no records.

### Checks

```powershell
$LabStartTime
$LabEndTime

Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    StartTime = $LabStartTime
    EndTime = $LabEndTime
} -MaxEvents 20
```

### Investigation

Check:

- Whether the start and end times are correct.
- Whether the variables are available in the current PowerShell session.
- Whether the system clock is correct.
- Whether events exist during the selected period.
- Whether the event log has overwritten older records.

The collection window must include the activity being investigated.

---

## 5. Understanding PowerShell Temporary Script Files

### Observation

The collected timeline contained Event ID 11 records for files with names similar to:

`C:\Windows\SystemTemp\__PSScriptPolicyTest_*.ps1`

### Investigation

PowerShell can generate temporary script-policy test files during execution.

Do not automatically classify these files as malware.

Review:

- The associated process.
- The process command line.
- The user account.
- The event timestamp.
- The process GUID.
- The referenced script, if available.

In this lab, the repeated PowerShell executions referenced a separate script:

`C:\WMIPermanentEventLab\Payload\wmi-payload.ps1`

The temporary files and the referenced WMI payload are different artifacts. Their relationship must be established from evidence.

---

## 6. Repeated WMI-Launched PowerShell Executions

### Observation

Repeated Event ID 1 records showed:

- Parent: WmiPrvSE.exe
- Child: powershell.exe
- User: NT AUTHORITY\SYSTEM
- Script: C:\WMIPermanentEventLab\Payload\wmi-payload.ps1
- Command-line option: -ExecutionPolicy Bypass

### Why This Requires Investigation

WMI can legitimately launch processes for administration and management tasks.

However, WMI permanent event subscriptions can also be abused to execute commands when specified events occur.

The observed execution pattern requires validation. It is not sufficient by itself to confirm malicious activity.

### Recommended Read-Only Checks

Inspect the referenced script:

```powershell
$ScriptPath = "C:\WMIPermanentEventLab\Payload\wmi-payload.ps1"

Get-Item $ScriptPath |
    Select-Object FullName, Length, CreationTime, LastWriteTime

Get-FileHash $ScriptPath -Algorithm SHA256

Get-Content $ScriptPath
```

Enumerate WMI event filters:

```powershell
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter |
    Select-Object Name, EventNamespace, QueryLanguage, Query
```

Enumerate WMI event consumers:

```powershell
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer |
    Select-Object *
```

Enumerate filter-to-consumer bindings:

```powershell
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding |
    Select-Object Filter, Consumer
```

Review the results and identify the filter, consumer and binding associated with the observed execution.

Do not delete the subscription or payload before its purpose and ownership have been established.

---

## 7. Process Correlation Does Not Find a Matching Process

### Symptoms

An event does not have a corresponding process-creation record.

### Explanation

The process may have started before the investigation window.

Other possible explanations include:

- The process creation event was not collected.
- The relevant record is missing from the exported dataset.
- The event does not contain a usable ProcessGuid.

### Investigation

Check the event's ProcessGuid and compare it with the Event ID 1 records.

For process hierarchy reconstruction, compare the child's ParentProcessGuid with the parent's ProcessGuid.

A missing match is a collection or correlation limitation. It is not proof of malicious activity.

---

## 8. Understanding the Export-Csv Warning

### Observation

PowerShell displayed:

`Parameter 'NoTypeInformation' is obsolete.`

### Explanation

In PowerShell 7, NoTypeInformation is no longer required because type information is not included by default.

The warning does not necessarily mean that the CSV export failed.

### Alternative

```powershell
$Events |
    Export-Csv "$BasePath\logs\sysmon-timeline-events.csv"
```

---

## 9. Empty or Incomplete CSV Files

### Symptoms

- CSV file is empty.
- Some fields are blank.
- Expected columns contain no values.

### Investigation

Check whether events were collected:

```powershell
$Events.Count
```

Check the event IDs:

```powershell
$Events |
    Group-Object Id |
    Select-Object Name, Count
```

Blank fields may be normal when a particular event type does not contain those fields.

For example, a file creation event does not necessarily contain DNS query or destination IP information.

Examine the original XML before concluding that the parsing process failed.

---

## 10. Local Time and UTC Differences

### Observation

The event records contain both TimeCreated and UtcTime.

For example, an event recorded at 11:31:32 local time had a corresponding UTC timestamp of 06:01:32.

### Investigation

Use a consistent time zone when comparing events from different sources.

Do not compare local Windows timestamps with UTC timestamps without converting or accounting for the difference.

Preserve original timestamps in the evidence.

---

## 11. Network Test Succeeded but Attribution Is Unclear

### Observation

Test-NetConnection returned:

`TcpTestSucceeded : True`

Sysmon Event ID 3 records were also collected.

### Investigation

A successful connectivity test confirms that the TCP test succeeded. It does not identify a particular Sysmon record.

Review:

- Destination IP.
- Destination port.
- Protocol.
- Process image.
- Process GUID.
- Source IP and port, where available.
- Event timestamp.
- DNS resolution results.

Only attribute a network event to the controlled test when the available fields support that association.

---

## 12. Investigation Best Practices

- Preserve raw event XML.
- Keep evidence separate from analysis outputs.
- Record the collection time window.
- Validate process relationships using Process GUIDs.
- Review command lines and executable paths in context.
- Investigate repeated SYSTEM-level process execution.
- Do not delete suspicious-looking artifacts before preserving evidence.
- Do not change endpoint security settings to force telemetry.
- Document missing event types and other collection limitations.
- Clearly distinguish confirmed observations from assumptions.


# Investigation Timeline – Endpoint Timeline Analysis

## Investigation Details

| Field | Value |
|---|---|
| Hostname | DESKTOP-9MMM37V |
| Date | 13 December 2026 |
| Collection Start | 11:31:17 |
| Collection End | 11:39:54 |
| Duration | 8 minutes 37 seconds |
| Data Source | Sysmon Operational Log |

All displayed times are local system times unless otherwise stated.

## 1. Initial Validation

| Time | Activity | Observation |
|---|---|---|
| 11:28 | Lab workspace created | Evidence, logs, analysis and reports directories created |
| 11:30:10 | System information collected | Host and PowerShell details recorded |
| 11:30:11 | Sysmon event channel checked | Channel enabled; 51,169 records |
| Before 11:31:17 | Sysmon service checked | Sysmon64 was running |
| 11:31:17 | Collection started | Investigation window opened |

## 2. Endpoint Activity

The collected timeline contained activity from multiple Windows processes and applications.

| Time | Event ID | Observation |
|---|---:|---|
| 11:31:17 | 1 | PowerShell execution launched by WmiPrvSE.exe under SYSTEM |
| 11:31:17 | 11 | PowerShell-associated temporary script-policy test file recorded |
| 11:31:21 | 1 | svchost.exe process creation activity |
| 11:31:22 onward | 1, 11 | Repeated WMI-launched PowerShell executions and associated file events |
| 11:32:00 | 3 | Network activity from Zoho Mail Desktop |
| 11:32:28 | 22 | DNS queries from Firefox |
| 11:34:30 | 11 | Controlled timeline-test.txt file creation time |
| 11:34 onward | 1, 11 | Repeated WMI-launched PowerShell activity continued |
| 11:37:46 | 1, 13 | sdbinst.exe process creation and registry value-set activity recorded |
| 11:39:54 | — | Collection ended |

This is a selection of notable observations, not a complete listing of all 281 events.

## 3. Controlled Activities

| Activity | Result |
|---|---|
| Create timeline-test.txt | Successful |
| Execute cmd.exe /c whoami.exe | Command executed |
| Create test registry key | Successful |
| Set LabMarker registry value | Successful |
| Read back LabMarker | Successful |
| Resolve example.com | DNS records returned |
| Test TCP connectivity to example.com:443 | Successful |
| Remove test registry key | Successful; Test-Path returned False |

The corresponding Sysmon events should be matched using their timestamps and process identifiers before assigning event-level attribution.

## 4. Event Collection Summary

| Event ID | Activity | Count |
|---|---|---:|
| 1 | Process Creation | 140 |
| 3 | Network Connection | 11 |
| 11 | File Create | 104 |
| 13 | Registry Value Set | 4 |
| 22 | DNS Query | 22 |
| | **Total** | **281** |

Event IDs 12 and 14 were queried but no matching records were returned.

## 5. Significant Investigation Observation

Repeated PowerShell executions were observed with:

- Parent process: WmiPrvSE.exe
- Child process: powershell.exe
- User: NT AUTHORITY\SYSTEM
- Script: C:\WMIPermanentEventLab\Payload\wmi-payload.ps1
- Command-line option: -ExecutionPolicy Bypass

The executions appeared repeatedly during the collection window.

This is an investigation lead requiring validation of the WMI permanent event subscription and its referenced script.

## 6. Investigation Conclusion

The collected events provided visibility into process creation, file creation, registry value changes, DNS queries and network connections.

The most significant observation was the repeated WMI-launched PowerShell execution under SYSTEM.

The execution pattern is confirmed by the collected telemetry. Whether the activity was authorized or malicious remains undetermined and requires further investigation.

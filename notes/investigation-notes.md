
# Investigation Notes – Endpoint Timeline Analysis

## 1. Investigation Details

| Field | Details |
|---|---|
| Lab | Step 02 – Lab 02 |
| Investigation | Endpoint Timeline Analysis |
| Hostname | DESKTOP-9MMM37V |
| Username | Dell |
| Operating System | Windows 11 Pro |
| PowerShell | 7.7.0 |
| Sysmon | 15.21 |
| Collection Date | 13 December 2026 |
| Collection Start | 11:31:17 |
| Collection End | 11:39:54 |
| Data Source | Sysmon Operational Log |

## 2. Investigation Objective

The objective was to reconstruct endpoint activity by collecting and correlating Sysmon events across different telemetry categories.

The investigation focused on:

- Process creation.
- File creation.
- Registry modifications.
- DNS queries.
- Network connections.
- Process execution context.
- Chronological relationships between events.

## 3. Initial System Validation

The following checks were performed before event collection.

### Sysmon Service

The Sysmon service was found running.

| Field | Result |
|---|---|
| Service | Sysmon64 |
| State | Running |
| Startup Type | Automatic |
| Executable | C:\Windows\Sysmon64.exe |

### Sysmon Event Channel

The following event channel was checked:

`Microsoft-Windows-Sysmon/Operational`

Observed status:

- Channel enabled: True
- Record count: 51,169
- Last write time: 13 December 2026, 11:30:11

This confirmed that the Sysmon Operational channel was available for collection.

## 4. Investigation Window

The collection window was recorded as:

- Start: 13 December 2026, 11:31:17
- End: 13 December 2026, 11:39:54

The duration was 8 minutes and 37 seconds.

The collection used the recorded start and end times to retrieve relevant Sysmon events.

## 5. Controlled Endpoint Activity

The following activities were performed during the investigation.

### 5.1 File Creation

Created:

`C:\EPP-EDR-Labs\Step02-Lab02\evidence\timeline-test.txt`

Observed file details:

| Field | Value |
|---|---|
| File size | 71 bytes |
| Creation time | 13-12-2026 11:34:30 |
| Last write time | 13-12-2026 11:34:30 |

### 5.2 Process Execution

Executed:

`cmd.exe /c whoami.exe`

The command was launched through PowerShell using Start-Process.

This provided controlled process activity for reviewing Event ID 1.

The actual parent-child relationship should be established from the process creation records.

### 5.3 Registry Modification

Created the registry key:

`HKCU:\Software\EDR-Timeline-Lab`

Created the following string value:

| Field | Value |
|---|---|
| Value name | LabMarker |
| Value data | EndpointTimelineTest |
| Property type | String |

The value was successfully read back.

The test registry key was subsequently removed.

The removal was verified using Test-Path, which returned False.

### 5.4 DNS Lookup

Performed a DNS lookup for:

`example.com`

The command returned the following addresses:

| Record Type | Address |
|---|---|
| AAAA | 2606:4700:99e5:72db:f2ca:0:ef6b:ff98 |
| A | 104.20.23.154 |
| A | 172.66.147.243 |

### 5.5 Network Connectivity Test

Performed a TCP connectivity test to:

- Destination: example.com
- Port: 443
- Remote address: 104.20.23.154
- Source address: 192.168.0.104
- Network interface: Wi-Fi
- Next hop: 192.168.0.1

Result:

`TcpTestSucceeded : True`

This confirms that the connectivity test succeeded.

It does not establish that a particular Sysmon Event ID 3 record belongs to this test. The destination, process and timestamp fields must be matched before making that attribution.

## 6. Sysmon Event Collection

The following event IDs were queried:

| Event ID | Description |
|---|---|
| 1 | Process Creation |
| 3 | Network Connection |
| 11 | File Create |
| 12 | Registry Object Create/Delete |
| 13 | Registry Value Set |
| 14 | Registry Key/Value Rename |
| 22 | DNS Query |

The raw event records were exported to XML.

A CSV export was also created for easier review.

### Event Count Summary

| Event ID | Description | Count |
|---|---|---:|
| 1 | Process Creation | 140 |
| 3 | Network Connection | 11 |
| 11 | File Create | 104 |
| 13 | Registry Value Set | 4 |
| 22 | DNS Query | 22 |
| | **Total** | **281** |

Event IDs 12 and 14 did not return records in the selected collection window.

This is a statement about the collected dataset, not proof that registry object creation, deletion or rename activity never occurred.

## 7. Process Execution Review

The Event ID 1 records contained repeated PowerShell executions.

The observed process context was:

| Field | Observed Value |
|---|---|
| Process image | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| Parent image | C:\Windows\System32\wbem\WmiPrvSE.exe |
| User | NT AUTHORITY\SYSTEM |
| Parent command line | C:\WINDOWS\system32\wbem\wmiprvse.exe -Embedding |
| Script path | C:\WMIPermanentEventLab\Payload\wmi-payload.ps1 |

The command line was:

`powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\WMIPermanentEventLab\Payload\wmi-payload.ps1"`

The executions appeared repeatedly during the collection window, at approximately five-second intervals in the observed sequence.

### Investigation Significance

WMI is a legitimate Windows management technology and can launch processes for administrative purposes.

However, WMI permanent event subscriptions can also be abused to execute commands when specified events occur.

The repeated execution of PowerShell through WmiPrvSE.exe under SYSTEM therefore requires validation.

The command-line option `-ExecutionPolicy Bypass` is an investigation indicator in this context, not proof of malicious behaviour.

## 8. File Activity Review

Event ID 11 records included temporary files with names similar to:

`C:\Windows\SystemTemp\__PSScriptPolicyTest_*.ps1`

These records were associated with PowerShell executions running under SYSTEM.

PowerShell can generate temporary script-policy test files during execution.

These files should not automatically be classified as malicious.

The temporary script-policy test files are distinct from the referenced WMI payload:

`C:\WMIPermanentEventLab\Payload\wmi-payload.ps1`

The relationship between these artifacts should be assessed using process GUIDs, timestamps and file details.

Other file activity was also recorded, including activity involving:

`C:\Windows\System32\drivers\DriverData\Intel\DPTF\dv\dptf.dv.tmp`

This event was associated with WUDFHost.exe under NT AUTHORITY\LOCAL SERVICE.

It should be treated as an observed file event, not automatically as suspicious activity.

## 9. DNS and Network Activity Review

DNS Event ID 22 records included queries from applications such as:

- Mozilla Firefox.
- Microsoft OneDrive.
- PowerShell 7.

Network Event ID 3 records included activity from Zoho Mail Desktop.

For example, records at approximately 11:32:00 included:

- Destination IP: 1.1.1.1
- Destination port: 53
- Protocol: UDP

Other records from the same application included a TCP connection to destination port 443.

These are observed application network events.

The presence of DNS or network activity does not establish malicious communication. Destination context, process ownership and expected application behaviour must be reviewed.

## 10. Process Correlation

Process correlation helps associate endpoint events with the process responsible for generating them.

Sysmon Process GUIDs are preferable to PID-only matching because PIDs can be reused.

For process hierarchy reconstruction, the relationship is:

`Child.ParentProcessGuid = Parent.ProcessGuid`

For file, registry, DNS and network events, the event's ProcessGuid can be matched against the ProcessGuid recorded in Event ID 1.

A missing process creation record does not automatically indicate invalid or suspicious activity. The process may have started before the collection window, or its creation event may not have been collected.

## 11. WMI Investigation Lead

The repeated PowerShell executions are the most significant observation from this collection.

The following should be validated:

1. Whether C:\WMIPermanentEventLab belongs to an authorized lab or administrative activity.
2. The contents of wmi-payload.ps1.
3. The SHA256 hash of the script.
4. The WMI permanent event filter.
5. The WMI event consumer.
6. The filter-to-consumer binding.
7. The creation context of the subscription.
8. Whether the subscription explains the repeated executions.

Recommended read-only commands:

```powershell
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter |
    Select-Object Name, EventNamespace, QueryLanguage, Query
```

```powershell
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer |
    Select-Object *
```

```powershell
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding |
    Select-Object Filter, Consumer
```

Inspect the referenced script:

```powershell
$ScriptPath = "C:\WMIPermanentEventLab\Payload\wmi-payload.ps1"

Get-Item $ScriptPath |
    Select-Object FullName, Length, CreationTime, LastWriteTime

Get-FileHash $ScriptPath -Algorithm SHA256

Get-Content $ScriptPath
```

These checks should be performed before attempting to remove or modify any WMI subscription or payload.

## 12. Evidence and Analysis

### Evidence

- system-information.txt
- sysmon-status.txt
- sysmon-log-status.txt
- collection-start-time.txt
- collection-end-time.txt
- controlled-activity.txt
- timeline-test.txt

### Raw Logs

- sysmon-timeline-events.xml
- sysmon-timeline-events.csv

### Analysis

- endpoint-timeline.csv
- process-event-correlation.csv
- event-summary.csv
- investigation-observations.md

Only list files that were actually generated and verified in the final repository inventory.

## 13. Findings

### Confirmed Observations

- Sysmon64 was running.
- The Sysmon Operational channel was enabled.
- 281 Sysmon events were collected.
- The controlled test file was created.
- The controlled process command was executed.
- The test registry value was created and verified.
- The test registry key was removed.
- The DNS lookup for example.com returned records.
- The TCP connectivity test to example.com:443 succeeded.
- Repeated PowerShell executions were recorded with WmiPrvSE.exe as parent.
- The repeated PowerShell executions ran under NT AUTHORITY\SYSTEM.
- The command line referenced wmi-payload.ps1.

### Requires Further Validation

- Whether the WMI subscription is authorized.
- Whether the referenced script belongs to an earlier lab.
- Whether the WMI subscription explains all repeated executions.
- Whether any additional telemetry changes the interpretation.
- Which specific network records correspond to the controlled TCP test.

## 14. Investigation Conclusion

The collected Sysmon telemetry provided visibility into process, file, registry, DNS and network activity during the investigation window.

The repeated WMI-launched PowerShell executions under SYSTEM were the most significant investigation lead.

The evidence confirms the process execution pattern, but does not establish malicious intent or endpoint compromise.

The next step is to validate the WMI permanent event subscription and its referenced script, preserving the evidence before making any changes.

# Sysmon Endpoint Timeline Analysis

A hands-on SOC investigation focused on reconstructing Windows endpoint activity using Sysmon telemetry.

This lab demonstrates how process creation, file activity, registry modifications, DNS queries and network connections can be examined together to build a chronological view of endpoint behaviour.

## Lab Overview

The investigation uses Sysmon events collected from a Windows endpoint during a defined time window. The collected records are exported, normalized and reviewed to understand the sequence of activity and identify processes associated with different events.

The lab also includes controlled endpoint activity to generate known process, file, registry, DNS and network events.

## Lab Environment

| Component | Details |
|---|---|
| Operating System | Windows 11 Pro |
| Hostname | DESKTOP-9MMM37V |
| Username | Dell |
| PowerShell | 7.7.0 |
| Sysmon | 15.21 |
| Monitoring Platform | Wazuh |
| Event Channel | Microsoft-Windows-Sysmon/Operational |
| Lab Path | C:\EPP-EDR-Labs\Step02-Lab02 |

## Sysmon Events Investigated

| Event ID | Description |
|---|---|
| 1 | Process Creation |
| 3 | Network Connection |
| 11 | File Create |
| 12 | Registry Object Create/Delete |
| 13 | Registry Value Set |
| 14 | Registry Key/Value Rename |
| 22 | DNS Query |

The events available for analysis depend on the active Sysmon configuration and filtering rules.

## Investigation Window

**Date:** 13 December 2026

**Start:** 11:31:17

**End:** 11:39:54

**Duration:** 8 minutes and 37 seconds

## Collection Results

A total of 281 Sysmon events were collected.

| Event ID | Activity | Events |
|---|---|---:|
| 1 | Process Creation | 140 |
| 3 | Network Connection | 11 |
| 11 | File Create | 104 |
| 13 | Registry Value Set | 4 |
| 22 | DNS Query | 22 |
| | **Total** | **281** |

Event IDs 12 and 14 were included in the query but no matching records were returned.

## Controlled Activities

The following activities were performed during the investigation:

- Created a test file named `timeline-test.txt`.
- Executed `cmd.exe /c whoami.exe`.
- Created a test registry key.
- Set and verified a registry value named `LabMarker`.
- Performed a DNS lookup for `example.com`.
- Tested TCP connectivity to `example.com` on port 443.
- Removed the test registry key after the activity.

The TCP connectivity test succeeded.

## Important Investigation Observation

Repeated PowerShell executions were recorded with the following characteristics:

| Field | Observed Value |
|---|---|
| Child Process | powershell.exe |
| Parent Process | WmiPrvSE.exe |
| User | NT AUTHORITY\SYSTEM |
| Script | C:\WMIPermanentEventLab\Payload\wmi-payload.ps1 |
| Command-line option | -ExecutionPolicy Bypass |

The executions appeared repeatedly during the collection window.

This pattern requires further investigation. The process telemetry confirms the execution relationship and command line, but does not establish whether the WMI subscription or referenced script was authorized or malicious.

The WMI event filter, consumer, binding and referenced script should be examined before reaching a conclusion.

## Investigation Workflow

1. Verify the Sysmon service and event channel.
2. Record the investigation start time.
3. Generate controlled endpoint activity.
4. Record the investigation end time.
5. Collect relevant Sysmon events.
6. Preserve the original XML event records.
7. Export event data into CSV format.
8. Normalize the event fields.
9. Arrange the events chronologically.
10. Correlate events with their associated processes.
11. Review unusual activity and document findings.

## Key Learning Points

- How Sysmon provides endpoint investigation telemetry.
- How multiple event types contribute to an endpoint timeline.
- How Process GUIDs support process-level correlation.
- How DNS and network events provide additional context.
- How registry and file events help reconstruct endpoint activity.
- Why repeated SYSTEM-level process execution deserves investigation.
- Why evidence must be separated from assumptions.

## Conclusion

This lab demonstrates how a SOC analyst can combine multiple Sysmon event types to understand endpoint activity rather than investigating isolated events.

The repeated WMI-launched PowerShell executions provide an important investigation lead. Further validation is required to establish the purpose and authorization of the WMI subscription and its referenced script.

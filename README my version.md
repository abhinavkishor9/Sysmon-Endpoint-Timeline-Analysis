# Sysmon-Endpoint-Timeline-Analysis
## Lab Overview
### 1. What Is Endpoint Timeline Analysis?

Endpoint timeline analysis is the process of collecting endpoint events and arranging them chronologically to understand the sequence of activities performed on a system.

Windows continuously generates activity. Applications start, processes launch other processes, files are created, registry values change, DNS queries are performed and network connections are established.

Looking at one event in isolation may not provide enough information to understand what happened.

By correlating multiple event types, a SOC analyst can build a more complete picture of endpoint activity.

The main questions are:

- What happened?
- When did it happen?
- Which process was involved?
- Which user account was associated with it?
- What happened before and after the activity?
- Does the evidence support normal, suspicious or malicious behaviour?

### 2. Why Is Timeline Analysis Important?

Consider a workstation where PowerShell is executed.

PowerShell is a legitimate Windows administration tool. Its execution alone does not establish malicious activity.

An analyst needs additional context.

| Activity | Investigation Question |
|---|---|
| Process creation | Which process launched it? |
| Child process creation | What did it launch? |
| File creation | Which process created the file? |
| Registry modification | Which process changed the registry? |
| DNS query | Which domain was queried? |
| Network connection | Which remote endpoint was contacted? |

When these events are reviewed together, the analyst can understand the sequence of activity and identify relationships that may require further investigation.

### 3. What Is Sysmon?

Sysmon is a Windows system monitoring utility that records selected system activity and writes events to the Windows Event Log.

The event channel used in this lab is:

`Microsoft-Windows-Sysmon/Operational`

Sysmon provides detailed telemetry that can help with:

- Endpoint investigation.
- Process execution analysis.
- File activity monitoring.
- Network investigation.
- Detection engineering.
- Incident response.

Sysmon does not automatically record every possible system activity. Event collection depends on its configuration and filtering rules.

### 4. Sysmon Event IDs Used in This Lab

| Event ID | Event | Purpose |
|---|---|---|
| 1 | Process Creation | Records process execution |
| 3 | Network Connection | Records network connection activity |
| 11 | File Create | Records file creation or overwrite activity |
| 12 | Registry Object Create/Delete | Records registry object creation or deletion |
| 13 | Registry Value Set | Records registry value modifications |
| 14 | Registry Key/Value Rename | Records registry rename activity |
| 22 | DNS Query | Records DNS query activity |

These events provide different pieces of information. Their value increases when they are correlated.

### 5. Process Creation – Event ID 1

Sysmon Event ID 1 records process creation.

It can include:

- Image.
- CommandLine.
- ProcessId.
- ProcessGuid.
- ParentImage.
- ParentProcessId.
- ParentProcessGuid.
- User.
- Hashes.
- IntegrityLevel.

For example:

```text
pwsh.exe
    |
    +---- cmd.exe
    |        |
    |        +---- whoami.exe
    |
    +---- notepad.exe
```

This is an example of a possible process hierarchy.

The actual parent-child relationship must be confirmed from the process creation records.

### 6. Process ID vs. Process GUID

A Process ID (PID) identifies a running process on Windows.

However, PIDs can be reused after a process terminates.

This can create ambiguity when investigating events collected over a longer period.

Sysmon also records a Process GUID, which provides a stronger identifier for correlating a specific process instance.

For example:

```text
Process Creation Event

ProcessGuid = {ABC-123}
Image       = powershell.exe

File Creation Event

ProcessGuid    = {ABC-123}
TargetFilename = C:\Temp\test.txt
```

The matching Process GUID helps associate the file creation event with the PowerShell process.

For parent-child correlation:

`Child.ParentProcessGuid = Parent.ProcessGuid`

A missing matching process creation record does not automatically mean that the event is invalid. The process may have started before the collection window.

### 7. File Activity – Event ID 11

File creation events can help an analyst understand which processes created files during an investigation.

Relevant fields include:

- Image.
- ProcessGuid.
- ProcessId.
- TargetFilename.
- UtcTime.

For example, a PowerShell process creating a script in a temporary directory may deserve review.

However, a file in a temporary directory is not automatically malicious.

The analyst should consider:

- File location.
- File name.
- File content.
- File hash.
- Creating process.
- User account.
- Timestamp.
- Related activity.

### 8. Registry Activity – Event IDs 12, 13 and 14

The Windows Registry stores configuration information used by Windows and installed applications.

Registry activity can be important when investigating configuration changes or possible persistence mechanisms.

| Event ID | Description |
|---|---|
| 12 | Registry object creation or deletion |
| 13 | Registry value modification |
| 14 | Registry key or value rename |

A registry modification does not automatically establish persistence or malicious activity.

The affected key, value, process, user and surrounding events must be considered.

### 9. DNS Investigation – Event ID 22

DNS translates domain names into IP addresses.

For example:

```text
example.com
     |
     v
 DNS query
     |
     v
IP address returned
```

Sysmon Event ID 22 records DNS query activity.

Relevant fields include:

- QueryName.
- QueryResults.
- Image.
- ProcessId.
- ProcessGuid.
- UtcTime.

DNS telemetry helps an analyst understand which applications requested particular domains.

A DNS query alone does not establish command-and-control communication.

Domain reputation, process context and other evidence are required.

### 10. Network Connection – Event ID 3

Sysmon Event ID 3 records network connection activity.

Relevant fields include:

- Image.
- ProcessGuid.
- SourceIp.
- SourcePort.
- DestinationIp.
- DestinationPort.
- Protocol.
- UtcTime.

These fields help an analyst understand which process was associated with a connection and which remote endpoint was involved.

A successful connection does not automatically indicate data exfiltration or malicious communication.

The connection must be examined in context.

### 11. Event Normalization

Sysmon stores detailed event information in XML.

Manually reviewing hundreds of XML records can be difficult.

Normalization extracts relevant fields into a consistent structure, such as CSV.

For example:

| Time | Event ID | Process | Activity |
|---|---|---|---|
| 10:00:01 | 1 | powershell.exe | Process created |
| 10:00:03 | 1 | cmd.exe | Child process created |
| 10:00:05 | 11 | powershell.exe | File created |
| 10:00:08 | 22 | firefox.exe | DNS query |

This makes the data easier to sort, filter and correlate.

The original XML should remain preserved as evidence. Normalized files are analysis outputs, not replacements for the original records.

### 12. Building an Endpoint Timeline

A practical timeline investigation follows this sequence:

1. Define the investigation time window.
2. Collect relevant Sysmon events.
3. Preserve the raw event data.
4. Extract relevant event fields.
5. Normalize the records.
6. Sort the events chronologically.
7. Correlate events using Process GUIDs.
8. Examine parent-child process relationships.
9. Review unusual activity.
10. Document findings and limitations.

Chronological proximity alone does not prove that one event caused another.

Correlation and context are required.

### 13. Understanding WMI-Launched Processes

Windows Management Instrumentation (WMI) provides management and monitoring capabilities.

The WMI Provider Host executable is:

`WmiPrvSE.exe`

WMI can legitimately launch processes for administration and management tasks.

However, WMI permanent event subscriptions can also be abused to execute commands when specified events occur.

A process relationship such as:

```text
WmiPrvSE.exe
      |
      v
powershell.exe
```

requires investigation when it appears unexpectedly, especially when PowerShell runs under SYSTEM and references an unfamiliar script.

An analyst should validate:

- WMI event filter.
- WMI event consumer.
- Filter-to-consumer binding.
- Referenced script.
- Script hash and contents.
- Subscription creation context.
- Whether the activity is authorized.

The process relationship alone does not prove malicious persistence.

### 14. Evidence vs. Assumption

A good investigation separates confirmed observations from interpretation.

| Category | Meaning |
|---|---|
| Confirmed observation | Directly supported by collected evidence |
| Suspicious indicator | Activity that requires additional review |
| Plausible explanation | A possible reason that has not been validated |
| Unknown | Information not available from the current evidence |

Example:

**Confirmed:** PowerShell was launched by WmiPrvSE.exe under SYSTEM.

**Requires validation:** Whether the WMI subscription was created for an authorized lab or administrative task.

**Not established:** That the endpoint was compromised.

This distinction prevents an analyst from making conclusions that go beyond the available evidence.

### 15. Investigation Limitations

Timeline analysis depends on the quality and completeness of available telemetry.

Common limitations include:

- Event types not enabled in Sysmon configuration.
- Events filtered by Sysmon rules.
- Processes created before the collection window.
- Missing process creation records.
- Event log rollover.
- Incomplete process or network attribution.
- Differences between local time and UTC.
- Background application activity.

These limitations should be documented in the investigation report.

### 16. Key Takeaway

Endpoint timeline analysis helps a SOC analyst move beyond individual alerts and isolated events.

By correlating process, file, registry, DNS and network telemetry, an analyst can reconstruct endpoint activity, identify meaningful relationships and decide what requires further investigation.

The objective is not to label every unusual event as malicious.

The objective is to establish what happened, support conclusions with evidence and clearly identify what remains unknown.

## Lab Objectives

### 1. Primary Objective

Develop practical skills in reconstructing Windows endpoint activity by collecting, organizing and correlating Sysmon events across multiple telemetry categories.

The lab focuses on understanding the sequence of endpoint activity, identifying the processes associated with events and documenting investigation findings accurately.

### 2. Technical Objectives

By completing this lab, the learner should be able to:

1. Verify the availability and operational status of the Sysmon service.

2. Check whether the Sysmon Operational event channel is enabled.

3. Define an investigation window using PowerShell timestamps.

4. Generate controlled process, file, registry, DNS and network activity.

5. Collect relevant Sysmon events using Get-WinEvent.

6. Export raw event records in XML format.

7. Extract relevant event fields from XML.

8. Normalize event records into structured CSV files.

9. Arrange collected records chronologically.

10. Explain the purpose of Sysmon Event IDs 1, 3, 11, 12, 13, 14 and 22.

### 3. Process Investigation Objectives

The learner should be able to:

- Identify process creation activity.
- Interpret process command lines.
- Identify parent and child process relationships.
- Understand the difference between PID and Process GUID.
- Use Process GUIDs to correlate events with process creation records.
- Recognize why a missing process creation record may be a collection limitation.

### 4. Endpoint Telemetry Objectives

The learner should develop the ability to examine:

- File creation activity.
- Registry value modifications.
- DNS query activity.
- Network connection records.
- Process execution context.
- User accounts associated with endpoint events.

The learner should understand how different telemetry sources contribute to a single investigation.

### 5. Investigation Objectives

The learner should be able to:

- Identify repeated or unexpected process execution patterns.
- Recognize why SYSTEM-level process execution requires context.
- Understand why WMI-launched processes may require additional investigation.
- Distinguish suspicious indicators from confirmed malicious activity.
- Identify missing telemetry and explain its impact on conclusions.
- Recommend additional investigation where evidence is incomplete.

### 6. Evidence Handling Objectives

The learner should demonstrate the ability to:

- Preserve original event XML.
- Maintain separate evidence, logs, analysis and report directories.
- Record investigation start and end times.
- Retain timestamps, event IDs and process identifiers.
- Document collection limitations.
- Avoid modifying endpoint security controls during investigation.
- Keep raw evidence separate from analysis outputs.

### 7. Expected Skills After Completion

After completing the lab, the learner should be able to explain:

- How an endpoint timeline is constructed.
- How Sysmon supports endpoint investigation.
- How process activity can be correlated with other telemetry.
- How DNS and network events provide additional context.
- Why missing events do not prove that activity never occurred.
- How a suspicious execution pattern can become an investigation lead.
- Why findings must be supported by evidence rather than assumptions.

### 8. Success Criteria

The lab is considered complete when:

- Endpoint and Sysmon status have been recorded.
- Controlled test activity has been performed.
- Relevant Sysmon events have been collected.
- Raw XML evidence has been preserved.
- Event fields have been normalized.
- A chronological timeline has been generated.
- Process correlation has been performed where supported by the data.
- Event counts and telemetry gaps have been reviewed.
- Investigation observations have been documented.
- Confirmed findings and unresolved questions have been clearly separated.


## Lab Scenario 

### 1. Scenario Background

A Windows workstation has been selected for an endpoint security investigation.

The analyst has access to the workstation's Sysmon Operational event log and must reconstruct the activity recorded during a defined investigation window.

The available telemetry includes process creation, file creation, registry modifications, DNS queries and network connections.

Instead of examining each event independently, the analyst must combine the records to understand the sequence of activity and identify which processes were associated with the observed events.

### 2. Investigation Situation

The analyst is required to establish:

- Which processes were created during the collection window.
- Whether processes launched other processes.
- Which processes were associated with file activity.
- Whether registry values were modified.
- Which applications performed DNS queries.
- Which processes established network connections.
- Whether repeated or unexpected execution patterns require further investigation.

The analyst also performs controlled activity to generate known process, file, registry, DNS and network events.

This provides a practical reference for understanding how different types of activity appear in Sysmon telemetry.

### 3. Investigation Lead

During the review, repeated PowerShell executions are observed.

The records indicate that:

- PowerShell was launched by WmiPrvSE.exe.
- The process ran under NT AUTHORITY\SYSTEM.
- The command line referenced a script under C:\WMIPermanentEventLab\Payload.
- Similar executions appeared repeatedly during the collection window.

This pattern requires additional investigation.

The analyst must determine whether the WMI subscription and referenced script belong to an authorized lab or administrative activity, or whether they represent an unexpected execution mechanism.

The available process telemetry is not sufficient by itself to establish malicious intent.

### 4. Analyst Responsibilities

The analyst must:

1. Validate the endpoint and Sysmon telemetry sources.
2. Define and record the investigation window.
3. Preserve the relevant event records.
4. Build a chronological timeline.
5. Correlate events with process identifiers.
6. Review the repeated WMI-launched PowerShell activity.
7. Identify related file, registry, DNS and network events.
8. Document missing telemetry and collection limitations.
9. Separate confirmed observations from assumptions.
10. Recommend additional investigation where evidence is incomplete.

### 5. Investigation Constraints

The investigation must be conducted without weakening endpoint security controls.

The analyst must not:

- Disable Microsoft Defender or other endpoint protection.
- Modify the active Sysmon configuration.
- Change Windows security settings to generate additional events.
- Delete suspicious-looking files or WMI subscriptions before preserving and validating the evidence.
- Treat a process name, command line or event ID as proof of compromise.

Only controlled test artifacts created for this lab should be cleaned up after evidence collection.

### 6. Expected Outcome

The analyst should produce a structured endpoint timeline that explains the recorded activity and demonstrates how different event types can be correlated.

The final investigation should identify the repeated WMI-launched PowerShell execution as an important lead.

The report should document the evidence supporting that observation and list the additional validation required to determine whether the activity was authorized.

The outcome should be an evidence-based assessment, not an unsupported declaration that the endpoint is compromised.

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


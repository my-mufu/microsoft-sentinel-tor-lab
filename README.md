# Microsoft Sentinel SOC Lab: Simulated Tor-Based Sign-in Detection

## Project Overview

A self-directed Security Operations Centre (SOC) lab using Microsoft Sentinel and Kusto Query Language (KQL) to test detection of simulated sign-in activity associated with a known Tor exit-node IP address.

The exercise focused on scheduled analytics rules, synthetic security telemetry, entity mapping, alert generation and incident documentation.

**Important scope clarification:** This was a controlled simulation. No real user authentication, live Tor traffic or external attacker activity was generated.

## Objectives

- Configure a scheduled Microsoft Sentinel analytics rule.
- Write and test a KQL query using synthetic sign-in telemetry.
- Examine detection of a known Tor exit-node IP address.
- Configure Account and IP entity mapping.
- Examine generated alerts and the resulting incident.
- Export and document incident evidence.

## Technologies and Tools

- Microsoft Sentinel
- Microsoft Azure
- Kusto Query Language (KQL)
- Tor Project public exit-node list
- MITRE ATT&CK (for contextual analysis, where applicable)

## Detection Methodology

A synthetic sign-in event was created using KQL `datatable`.

The test used the following indicator:

- **IP address:** `185.220.101.10`
- **Indicator source:** Tor Project public exit-node list
- **User:** `attacker@sentinel-lab.onmicrosoft.com`
- **Simulation method:** Static synthetic event injection
- **Network impact:** No actual authentication or external connection was performed.

The analytics rule was configured as follows:

| Configuration | Recorded setting |
|---|---|
| Rule type | Scheduled analytics |
| Severity | High |
| Execution frequency | Every 5 minutes |
| Query period | Last 10 minutes |
| Event grouping | Group all events into a single alert |
| Alert grouping | Enabled |
| Alert suppression | Not configured |
| Incident creation | Enabled |

## Analytics Rule Configuration Evidence

The following recording demonstrates the original KQL query and the analytics rule configuration used in the exercise.

**Video evidence:**

[Watch the Sentinel analytics rule demonstration](evidence/recordings/sentinel-rule.mp4)

## Original Detection Logic

The original query used a fixed synthetic event and mapped the user and IP fields for Sentinel entity recognition.

```kusto
datatable(TimeGenerated: datetime, UserPrincipalName: string, IPAddress: string)
[
    datetime(2026-01-04T13:15:00Z),
    "attacker@sentinel-lab.onmicrosoft.com",
    "185.220.101.10"
]
| extend AccountCustomEntity = UserPrincipalName,
         IPEntity = IPAddress
| where isnotempty(IPEntity)
```

**Technical limitation:** The query used a static event and did not filter records by `TimeGenerated`. Consequently, repeated scheduled executions could return the same synthetic event and generate repeated alerts. This is a potential explanation for the multiple alerts associated with the incident.

## Observed Results

The exported Microsoft Sentinel incident report recorded:

- Incident ID: 7
- Incident name: Simulated Tor Sign-in Detection involving one user
- Severity: High
- Status: Active at the time of export
- Impacted users: 1
- IP evidence: `185.220.101.10`
- Alerts recorded in exported report: 150

### Incident Screenshot — 67 Alerts

The screenshot below shows the earlier recorded state of Incident ID 7, displaying 67 alerts.

![Microsoft Sentinel incident overview showing 67 alerts](evidence/screenshots/incident.png)

*Evidence: `evidence/screenshots/incident.png`*

### Exported Incident Report — 150 Alerts

The exported incident report provides a more detailed record of the incident, including the affected account, suspicious IP address and alert information.

[Open the exported Microsoft Sentinel incident report (PDF)](evidence/reports/incident-report.pdf)

*Evidence: `evidence/reports/incident-report.pdf`*

### Understanding the 67-versus-150 Alert Difference

The earlier screenshot recorded 67 alerts, while the exported PDF recorded 150 alerts.

Both records relate to Incident ID 7 and the same simulated Tor sign-in event. The difference is documented as an unresolved historical discrepancy. Repeated scheduled executions of the static query could have generated repeated alerts, but the original rule execution history is no longer available to establish the precise cause.

## Limitations and Lessons Learned

1. The detection test used synthetic telemetry rather than actual authentication events.
2. The original query used one hardcoded Tor exit-node IP rather than dynamically retrieving threat intelligence indicators.
3. The absence of a `TimeGenerated` filter may have allowed the static event to be returned on repeated scheduled executions.
4. The exported incident remained Active; completed incident closure was not demonstrated by the available evidence.
5. The original incident report did not record MITRE ATT&CK tactics.
6. The historical difference between 67 and 150 alerts cannot be conclusively resolved without the original alert and rule execution history.

## Future Improvements

- Introduce event-time filtering and unique event identifiers.
- Test duplicate-alert prevention and alert suppression.
- Evaluate dynamic threat-intelligence indicator matching.
- Validate entity mapping and incident grouping.
- Perform a fresh controlled detection test and document its results.
- Review alert fidelity and false-positive handling.

## Evidence Directory

| Evidence | Repository location |
|---|---|
| Incident screenshot | `evidence/screenshots/incident.png` |
| Analytics rule demonstration | `evidence/recordings/sentinel-rule.mp4` |
| Exported incident report | `evidence/reports/incident-report.pdf` |

## Repository

[GitHub – Microsoft Sentinel Tor Detection Lab](https://github.com/my-mufu/microsoft-sentinel-tor-lab)

*This is an independently conducted lab project and is not a representation of production SOC employment or a live enterprise security deployment.*

# ADR 0014: Classify Techniques from Authentication Logs

**Status:** Accepted
**Context:** Mapping LANL authentication events to MITRE ATT&CK techniques

## Decision

Use a confidence-aware, three-tier classification based on documented
logon-type semantics and independently collected flow evidence. Use a specific
technique only when the available evidence supports it; otherwise use a broader
classification with lower confidence.

## Rationale

LANL authentication records do not contain enough information to confidently
assign a specific remote-service technique to every event. Flow records can
corroborate host pairs and timing, but the absence of a matching flow does not
prove there was no authentication. A layered classification preserves useful
evidence without overstating certainty or using red-team labels to assign
techniques.

## Data Normalization

LANL outcomes use values such as `Success` and `Fail`, while downstream stages
expect normalized values. `_OUTCOME_NORMALIZATION` maps the source values to
the formats expected by Graph Builder and Feature Extraction, preventing
missing authentication edges and silently incorrect failure ratios.

## Classification Rules and Exclusions

Use these three evidence tiers:

1. `logon_type == "RemoteInteractive"` maps to T1021.001 (RDP) with high
   confidence. Windows defines logon type 10 specifically for RDP/Terminal
   Services sessions.
2. `logon_type` is `Network` or `NetworkCleartext`, and a flow record matches
   the same host pair and time on port 445 or 139: map to T1021.002 (SMB) with
   high confidence. This cross-validates the port mapping already used by the
   pcap Collector.
3. `Network` or `NetworkCleartext` without a matching flow maps to general
   T1021 with low confidence. This honestly records remote access without
   inventing a sub-technique.

Do not assign T1078 (Valid Accounts): auth logs cannot distinguish a legitimate
user from an attacker using stolen credentials. Red-team labels would be the
only way to make that distinction and are prohibited as ground truth leakage.
Exclude `Interactive`, `CachedInteractive`, and `Unlock` (local logins);
`Service` and `Batch` (background services/scheduled tasks); machine accounts
whose names end in `$`; and `ANONYMOUS LOGON`. Non-success outcomes create no
graph edge but remain in the event list for `failed_auth_ratio`.

## Cross-Validation Coverage Finding

In a six-hour real-data run, only about 1.85% of `Network`-type auth events
could be cross-validated against flows (tier 2); the remaining roughly 98%
used tier 3. This was investigated and found to reflect LANL collection
coverage, not a classifier bug: flow records were collected at only a few key
router locations, while auth logs cover authentication across the network.
Traffic within the same switch/segment does not cross those routers and is
structurally absent from `flows.txt`; widening the time tolerance cannot fix a
coverage gap. The three-tier design prevents those events from being silently
lost.

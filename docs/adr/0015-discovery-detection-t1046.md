# ADR 0015: Detect Network Service Discovery (T1046)

**Status:** Accepted
**Context:** Leakage-resistant evaluation against LANL data

## Decisions

- Keep `discovery_detection/` (statistical T1046 detection) independent of
  `packet_translation.py` (port-based T1021 classification). A shared detector
  interface is premature with only two methods.
- Derive each host's fan-out threshold from its own baseline distribution using
  Tukey's IQR rule (`Q3 + 1.5 × IQR`), rather than fixed thresholds from
  different network contexts.
- Prevent labeling leakage, parameter-tuning leakage, and baseline
  contamination. Do not inspect `redteam.txt` when assigning techniques or
  choosing thresholds. Base thresholds on external statistical principles and
  calculate the baseline from a separate window when feasible.
- Combine fan-out with low byte volume when the source provides byte counts.
  Without volume data, use fan-out alone and document the higher false-positive
  risk.
- Emit one set of graph edges per continuous detection episode, not one set per
  event, to avoid duplicates while a rolling window remains above threshold.
- Keep relation priors and technique severity values consistent with existing
  internal scales. Map T1046 to MITRE mitigation M1030.

## Evaluation Limitations

LANL labels only attack events, not confirmed benign events, so a rigorous
false-positive rate cannot be calculated. Report recall alongside an
appropriately qualified estimate of precision. A single-window evaluation may
rely on the Tukey method's tolerance for a minority of contaminated samples,
but that limitation must be explicit.

The initial full 30-day evaluation could not fit in memory because collectors
accumulate all events in a list. An end-to-end check on a shorter real-data
window confirmed correct pipeline operation, but did not satisfy the original
large-scale quantitative evaluation goal. Streaming or generator-based
collection is needed for that scale.

## Scope Finding

In the observed 24-hour window, host C17693 contacted only 20 distinct targets,
below its baseline threshold of 23.50. The detector correctly did not flag this
narrow, repetitive pattern as broad network discovery (T1046); it is more
consistent with targeted lateral movement (T1021). This is a scope limit, not a
detector defect.

## Detection Threshold and Leakage Controls

Fixed thresholds from Zeek (100 ports/60 seconds), Snort, and SOC practice
(roughly 10 targets in five minutes) were researched and rejected: they measure
many ports on one host rather than many hosts contacted by one source, and are
calibrated for noisy internet-facing networks rather than a closed enterprise
network such as LANL. `InMemoryBaselineBehavior` instead derives a separate
five-minute threshold for each host using Tukey's IQR rule. Relation prior
`OBSERVED_SCANNING` is 0.5, one step below the existing 1.0-3.0 relation scale.
`TECHNIQUE_SEVERITY["T1046"]` is 0.40, consistent with discovery as earlier,
weaker evidence. MITRE mitigation M1030 was verified against the official
T1046 page, rather than inferred from memory.

Three leakage risks are blocked independently: do not inspect `redteam.txt`
when labeling auth/flow events; do not select any threshold, window size,
Tukey factor, or low-volume cutoff based on the best Top-K result; and do not
contaminate the baseline with labels. The baseline uses the explicit window
parameters already present under ADR 0006 instead of a new mechanism.

Fan-out alone would also flag legitimate high-volume systems such as backup
servers. When `byte_count` exists, low-volume probe behavior is required. For
sources without volume data, including the current pcap Collector, fan-out
alone remains the documented higher-false-positive limitation. Episode-based
emission outputs one set of edges per continuous above-threshold interval,
weighted by the maximum ratio in that episode, instead of producing hundreds
of repeated edges for one host/target pair.

## Evaluation Caveats and Single-Window Decision

Red-team events are about 0.00007% of LANL data, so recall alone is misleading.
LANL has attack labels but no set confirmed clean, meaning a rigorous false
positive rate cannot be claimed. Report an explicitly qualified estimate of
precision: how many detections occurred near a known red-team event in time
and host, with the known contamination tolerance stated.

All 749 red-team events were concentrated in approximately the first 30 days
of the 58-day dataset, making the initially planned clean calibration period
followed by an attack period impractical. No events were manually removed by
looking at `redteam.txt`. Instead, the same day 0-30 window was used for
baseline and evaluation, relying on Tukey IQR's roughly 25% breakdown point:
attacks were spread over many hosts, so the attack-related windows for any one
host were expected to remain well below that contamination tolerance. The
collectors' `until` argument was added only for performance and does not alter
this methodology.

## Scale and Coverage Findings

A full 30-day `auth.txt` load exhausted memory on a consumer machine because
`collect()` retains every event in one Python list. A shorter six-hour real
LANL run successfully verified end-to-end operation, but did not deliver the
original quantitative Top-K/MRR evaluation over all 749 red-team events.
Streaming or generator-based collection is required for that evaluation and
should be added to the README future plan.

In a 24-hour window, C17693 produced 20,486 flow events but contacted only 20
distinct targets, below its baseline threshold of 23.50. It did not qualify as
broad discovery and was not detected by T1046. This is correct scope behavior:
the observed pattern is narrow and repetitive, better associated with targeted
T1021 lateral movement than T1046 discovery. A later ranking check likewise
did not place C17693 among the strongest scan signals. This concrete real-data
finding validates the distinction between the two ATT&CK tactics.

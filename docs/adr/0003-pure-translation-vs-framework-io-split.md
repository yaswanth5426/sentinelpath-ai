# ADR 0003: Separate Framework I/O from Pure Translation

**Status:** Accepted
**Date:** Phase 2
**Context:** Collector adapters, beginning with `PcapFileCollector`

## Decision

Split each Collector adapter that depends on an external library into:

1. A pure translation module (for example, `packet_translation.py`) that uses
   only the standard library and `sentinelpath.core.models`. It contains domain
   interpretation and imports no framework-specific types.
2. A thin I/O adapter (for example, `pcap_adapter.py`), the only module that
   imports the external library. It converts library objects into an
   intermediate framework-independent type such as `PacketRecord`; it makes no
   domain decisions such as mapping ports to techniques.

## Rationale and Consequences

This pattern became important when Scapy could not be installed in the Phase 2
development environment. Keeping domain logic in a framework-independent
module lets it be tested without optional dependencies, avoids requiring
contributors and CI to install heavy packages for every test, and separates
library API failures from domain-logic failures. The Phase 2 translation tests
passed without Scapy installed.

The pattern adds an intermediate type and module, which may be unnecessary for
a very small adapter. Use it when the translation contains important domain
logic that needs independent testing (such as port-to-technique mapping). A
simple format copy or CSV conversion does not need this extra layer.

## Future Phases

Future Sysmon or Zeek parsers should use the same thin framework-dependent
layer plus pure translation when their domain conversion warrants it.

## Additional Rationale

The Scapy installation problem in the Phase 2 development environment exposed
a general issue: when framework I/O and domain interpretation share a file,
testing the domain logic requires the framework to be operational. That causes
three costs: CI may need optional or heavyweight dependencies (Scapy can need
privileges, and some ML libraries are large); contributors changing only
domain rules must install the whole framework; and framework API quirks can be
confused with domain-logic failures during diagnosis.

The pattern was validated in Phase 2: all 10 `packet_translation.py` tests
passed without Scapy installed. Do not add the extra `PacketRecord` layer to a
trivial adapter that only copies data, such as a simple CSV-to-NormalizedEvent
conversion. Apply it when the conversion contains important independently
testable domain logic, such as port-to-technique mapping.

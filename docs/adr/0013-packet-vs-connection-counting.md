# ADR 0013: Count Connections Instead of Packets

**Status:** Accepted
**Context:** Translating packet captures into network events

## Decision

Count a TCP connection from its initial SYN packet, rather than counting every
packet in the connection as a separate event. SYN-ACK, ACK, and data packets do
not each create another connection event.

## Rationale

Packet counts reflect protocol behavior and connection duration as much as
activity frequency. Counting initial connection attempts better represents
observed connections and produces graph weights that are more useful for path
analysis. This distinction was confirmed using a real VirtualBox lab capture,
not only synthetic demo data.

## Consequences

Event weights represent connection starts rather than raw packet volume. Any
future packet-volume analysis should be modeled separately.

## Lab Evidence and UDP Limitation

A real VirtualBox lab capture (host ? Windows 10 ? Windows Server 2022) exposed
the issue; synthetic events had assumed one connection equals one event and
could not reveal it. One SMB browsing action generated 38 packet events, while
one RDP session generated 1,042, even though both represented one connection.
Raw packet counts therefore made RDP appear about 27 times more frequent and
reflected protocol behavior rather than attack frequency.

Only pure TCP SYN packets (`SYN=1`, `ACK=0`) are marked as new connections.
`PacketRecord.is_new_connection` carries that flag and
`packet_translation.py` drops TCP records where it is false. UDP is
connectionless, so the filter cannot identify a connection start and
`is_new_connection` remains true for UDP. This remains an important limitation:
RDP's video/audio traffic can still generate many UDP events. A second lab run
showed SMB at one event and RDP at 695, mostly UDP.

Possible future approaches are to define a UDP flow by a five-tuple within a
time window, or to weight by payload size and interpret large transfers as one
session. Neither is part of the MVP. Edge weights now mean observed connection
starts rather than packet counts, but UDP-heavy protocols can retain volume
bias.

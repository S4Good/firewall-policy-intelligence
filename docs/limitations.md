# Limitations and boundaries

This phase builds synthetic inputs and data contracts only. It does not implement policy
detectors, Batfish analysis, Mangle reasoning, OPI process mining, a dashboard, a customer
adapter, or remediation. The benchmark is **not evidence of production accuracy**, recall,
precision, or suitability for operational decisions.

## Model boundaries

The first model supports IPv4, ordered first-match stateless ACLs, source/destination
CIDRs, `ip`/TCP/UDP/ICMP, and optional TCP/UDP destination-port ranges. No session state,
return-traffic inference, IPv6, NAT, routing, interface binding, object/service groups,
vendor-specific object expansion, time-based ACL activation, logging, TCP flags,
fragments, ICMP types, or platform-specific implicit behavior is modeled. Expiry and
governance dates are metadata; the packet matcher does not evaluate time.

The Cisco IOS exporter emits named extended ACL content only. It does not emit interface
attachment, deployment commands, or a full device configuration. Temporary and disabled
rules are omitted with explicit reasons. Unsupported ACL constructs are not translated.
Exported snapshots remain marked **unverified** until parsed by Batfish; this environment
does not currently provide the Batfish backend. Go is also unavailable for a future
Mangle runtime. No simulated Batfish or Mangle result is represented as genuine output.

The enterprise filler is designed to avoid collisions with fixture match spaces, but a
future independent parser/reachability analysis is needed to establish that no unintended
shadowing or conflict remains. Usage values and approval events are synthetic and are not
empirical. The generated benchmark is not production-ready.

## Future authorized assessments

Applying this methodology to customer configurations requires explicit authorization,
vendor-specific parsing, secure local evidence handling, validation against source
semantics, and independently reviewed ground truth. Findings should be evidence-backed,
annotated with confidence and uncertainty, and reviewed by qualified operators. This
repository makes no claim that its synthetic outcomes transfer to a real environment.

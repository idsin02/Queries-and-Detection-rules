
/*
Purpose: Hunt the reported destination in outbound IPv4 and DNS telemetry.
Mapping: TEMP.Hex network IOC.
Sources: NetworkConnectIP4 and DnsRequest.
Tuning: No process-path correlation here. Pivot via aid + ContextProcessId when present.
DNS is not a connection; a network event is not application-layer L2 proof.
Inbound NetworkReceiveAcceptIP4 is intentionally not included.
*/

event_platform=Win
| case {
    #event_simpleName=NetworkConnectIP4 RemoteAddressIP4="103.15.29.17"
      | Indicator := RemoteAddressIP4
      | Signal := "Reported IP in outbound network telemetry";

    #event_simpleName=DnsRequest DomainName=/^asiacloudserver\.com\.?$/i
      | Indicator := lower(DomainName)
      | Signal := "Reported domain in DNS telemetry";
  }
| groupBy([aid, #event_simpleName, Signal, Indicator], function=[
    min(field=@timestamp, as=FirstSeen),
    max(field=@timestamp, as=LastSeen),
    count(as=Hits)
  ])
| Priority := "Hunting"

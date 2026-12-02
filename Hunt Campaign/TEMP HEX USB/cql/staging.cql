// Purpose: Find Windows PE writes in the reported staging paths.
// Mapping: TEMP.Hex artifact staging. Sources: Falcon PE/new-executable writes with TargetFileName.
// Limitation: Not parity with all file action types or AvastAuth.dat. Use a separately
// mapped generic file-write feed for non-PE coverage. Validate both event names in your tenant.
// Tuning: Do not widen to names alone. Verify approved packaging and test fixtures.
in(field=#event_simpleName, values=["PeFileWritten","NewExecutableWritten"])
| event_platform=Win
| case {
    TargetFileName=/\\RECYCLER\.BIN\\([^\\]+\\)*(wsc\.dll|CEFHelper\.exe|explorer\.exe)$/i
      | Signal := "Recycler PE staging";
    TargetFileName=/\\Users\\Public\\Libraries\\Dialogui\\(EVENT\.dll|SPrintDialog\.exe)$/i
      | Signal := "Dialogui PE staging";
    TargetFileName=/\\ProgramData\\Intel(_|\\_)\\(EVENT\.dll|u2ec\.dll|UsbConfig\.exe)$/i
      | Signal := "Intel-like PE staging";
    TargetFileName=/\\ProgramData\\AvastSvcpCP\\(wsc\.dll|AvastSvc\.exe)$/i
      | Signal := "Avast-like PE staging";
  }
| groupBy([aid, #event_simpleName, Signal, TargetFileName], function=[
    min(field=@timestamp, as=FirstSeen),
    max(field=@timestamp, as=LastSeen),
    count(as=Hits)
  ])
| Priority := "Medium"

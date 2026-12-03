
// Purpose: Find removable-media execution candidates for manual mount validation.
// Mapping: Built from described technique, not a sample.
// Source: Windows ProcessRollup2.
// No honest mount correlation with only the supplied Falcon schema.
// This proxy matches campaign paths, not USB devices.
// NT paths do not establish drive type either.
// Tuning: Correlate with Device Control or mapped Windows mount telemetry before escalation.
// Verify fixed disks and legitimate test or deployment activity.

#event_simpleName=ProcessRollup2 event_platform=Win
| case {
    ImageFileName=/^(?:[a-z]:|\\Device\\HarddiskVolume[0-9]+)\\Removable Disk\(57GB\)\.exe$/i
      ParentBaseFileName=/^explorer\.exe$/i
      | Signal := "Volume-root lure candidate; mount not verified";

    ImageFileName=/^(?:[a-z]:|\\Device\\HarddiskVolume[0-9]+)\\RECYCLER\.BIN\\([^\\]+\\)*(CEFHelper|explorer)\.exe$/i
      | Signal := "Volume-root Recycler candidate; mount not verified";
  }
| groupBy([aid, Signal, ImageFileName], function=[
    min(field=@timestamp, as=FirstSeen),
    max(field=@timestamp, as=LastSeen),
    count(as=Hits)
  ])
| Priority := "Hunting"

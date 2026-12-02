// Purpose: Find reported lure, Recycler shell and staged executable activity.
// Mapping: TEMP.Hex Windows execution; no CVE. Source: raw Win ProcessRollup2.
// Tuning: Retain name/path or lure/parent pairs. Validate approved package and replay hits.
#event_simpleName=ProcessRollup2 event_platform=Win
| case {
    ImageFileName=/\\Removable Disk\(57GB\)\.exe$/i ParentBaseFileName=/^explorer\.exe$/i //check for other exes
      | Signal := "Explorer launched lure name";
    ImageFileName=/\\cmd\.exe$/i CommandLine=/\s\/q\s+\/c\s+/i
      CommandLine=/(^|[\\\s"])RECYCLER\.BIN\\(1\\)?(CEFHelper|explorer)\.exe\b/i
      | Signal := "Recycler shell command";
    ImageFileName=/\\RECYCLER\.BIN\\([^\\]+\\)*(CEFHelper|explorer)\.exe$/i
      | Signal := "Recycler binary execution";
    ImageFileName=/\\ProgramData\\Intel(_|\\_)\\UsbConfig\.exe$/i
      | Signal := "Intel-like UsbConfig execution";
    ImageFileName=/\\Users\\Public\\Libraries\\Dialogui\\SPrintDialog\.exe$/i
      | Signal := "Public Dialogui execution";
    ImageFileName=/\\ProgramData\\(AvastSvcpCP|AvastSvcXoF)\\AvastSvc\.exe$/i
      | Signal := "Avast-like staging execution";
    ImageFileName=/\\ProgramData\\Acrobatir\\Acrobat\.exe$/i
      | Signal := "Adobe-like staging execution";
}
| groupBy([aid, Signal, ImageFileName], function=[
    min(field=@timestamp, as=FirstSeen),
    max(field=@timestamp, as=LastSeen),
    count(as=Hits)
  ])
| Priority := "Medium"

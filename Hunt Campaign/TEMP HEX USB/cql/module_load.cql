// Purpose: Verify a named process instance loaded the paired DLL from the same directory.
// Mapping: TEMP.Hex DLL side-loading. Sources: raw Win DllImageLoad and ProcessRollup2.
// Assumes ImageFileName on both events and Falcon process identifiers, not Windows PIDs.
// Tune the search interval for process starts; a loader may start before the selected window.
// Validate path representation parity and subquery limits; missed joins are coverage gaps.
#event_simpleName=DllImageLoad 
| event_platform=Win
| ImageFileName=/\\(wsc|EVENT|u2ec)\.dll$/i ContextProcessId=*
| join(
    query={
      #event_simpleName=ProcessRollup2 event_platform=Win
      | ImageFileName=/\\(CEFHelper|SPrintDialog|UsbConfig|AvastSvc)\.exe$/i TargetProcessId=*
      | LoaderPath := ImageFileName
    },
    field=[aid, ContextProcessId],
    key=[aid, TargetProcessId],
    include=[LoaderPath],
    mode=inner
  )
| regex("^(?<DllDir>.*)\\\\[^\\\\]+$", field=ImageFileName)
| regex("^(?<LoaderDir>.*)\\\\[^\\\\]+$", field=LoaderPath)
| DllDir := lower(DllDir)
| LoaderDir := lower(LoaderDir)
| test(DllDir == LoaderDir)
| case {
    LoaderPath=/\\RECYCLER\.BIN\\([^\\]+\\)*CEFHelper\.exe$/i ImageFileName=/\\wsc\.dll$/i
      | Signal := "CEFHelper loaded colocated wsc.dll";
    LoaderPath=/\\Users\\Public\\Libraries\\Dialogui\\SPrintDialog\.exe$/i ImageFileName=/\\EVENT\.dll$/i
      | Signal := "SPrintDialog loaded colocated EVENT.dll";
    LoaderPath=/\\ProgramData\\Intel(_|\\_)\\UsbConfig\.exe$/i ImageFileName=/\\u2ec\.dll$/i
      | Signal := "UsbConfig loaded colocated u2ec.dll";
    LoaderPath=/\\ProgramData\\AvastSvcpCP\\AvastSvc\.exe$/i ImageFileName=/\\wsc\.dll$/i
      | Signal := "AvastSvc loaded colocated wsc.dll";
  }
| groupBy([aid, ContextProcessId, Signal, LoaderPath, ImageFileName], function=[
    min(field=@timestamp, as=FirstSeen),
    max(field=@timestamp, as=LastSeen),
    count(as=Loads)
  ])
| Priority := "High"

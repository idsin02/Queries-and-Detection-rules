
// Purpose: Detect DLL loads from the same directory as a named executable.
// Detection: Potential Windows DLL side-loading.
// Sources: DllImageLoad and ProcessRollup2.

// DLL load events
#event_simpleName=DllImageLoad event_platform=Win
| ImageFileName=/\\(wsc|EVENT|u2ec)\.dll$/i
| ContextProcessId=*

// Correlate with process creation events
| join(
    query={
      #event_simpleName=ProcessRollup2 event_platform=Win
      | ImageFileName=/\\(CEFHelper|SPrintDialog|UsbConfig|AvastSvc)\.exe$/i
      | TargetProcessId=*
      | LoaderPath := ImageFileName
    },
    field=[aid, ContextProcessId],
    key=[aid, TargetProcessId],
    include=[LoaderPath],
    mode=inner
  )

// Extract directory paths
| regex("^(?<DllDir>.*)\\\\[^\\\\]+$", field=ImageFileName)
| regex("^(?<LoaderDir>.*)\\\\[^\\\\]+$", field=LoaderPath)

// Normalize paths
| DllDir := lower(DllDir)
| LoaderDir := lower(LoaderDir)

// Require matching directories
| test(DllDir == LoaderDir)

// Classify detection signals
| case {
    LoaderPath=/\\RECYCLER\.BIN\\([^\\]+\\)*CEFHelper\.exe$/i ImageFileName=/\\wsc\.dll$/i
      | Signal := "CEFHelper loaded colocated wsc.dll";

    LoaderPath=/\\Users\\Public\\Libraries\\Dialogui\\SPrintDialog\.exe$/i ImageFileName=/\\EVENT\.dll$/i
      | Signal := "SPrintDialog loaded colocated EVENT.dll";

    LoaderPath=/\\ProgramData\\Intel\\UsbConfig\.exe$/i ImageFileName=/\\u2ec\.dll$/i
      | Signal := "UsbConfig loaded colocated u2ec.dll";

    LoaderPath=/\\ProgramData\\AvastSvcpCP\\AvastSvc\.exe$/i ImageFileName=/\\wsc\.dll$/i
      | Signal := "AvastSvc loaded colocated wsc.dll";
  }

// Aggregate matching events
| groupBy([aid, ContextProcessId, Signal, LoaderPath, ImageFileName], function=[
    min(field=@timestamp, as=FirstSeen),
    max(field=@timestamp, as=LastSeen),
    count(as=Loads)
  ])

// Assign priority
| Priority := "High"

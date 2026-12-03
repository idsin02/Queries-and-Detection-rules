
// Purpose: Find the exact reported Run value written to a user or WOW6432Node machine hive.
// Mapping: TEMP.Hex persistence.
// Source: raw Win RegGenericValueUpdate.
// Assumes RegObjectName is the key and RegValueName is separate.
// Check native versus alias hive prefixes.
// Inspect raw data and writer; this is not proof of subsequent execution.

#event_simpleName=RegGenericValueUpdate event_platform=Win
| RegValueName=/^AvastSvcpCP$/i
| (
    RegObjectName=/^(\\REGISTRY\\USER\\[^\\]+|HKEY_USERS\\[^\\]+|HKU\\[^\\]+|HKEY_CURRENT_USER|HKCU)\\Software\\Microsoft\\Windows\\CurrentVersion\\Run$/i
    OR
    RegObjectName=/^(\\REGISTRY\\MACHINE|HKEY_LOCAL_MACHINE|HKLM)\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run$/i
  )
| groupBy([aid, RegObjectName, RegValueName], function=[
    min(field=@timestamp, as=FirstSeen),
    max(field=@timestamp, as=LastSeen),
    count(as=Hits)
  ])
| Signal := "Campaign-named Run value updated"
| Priority := "High"

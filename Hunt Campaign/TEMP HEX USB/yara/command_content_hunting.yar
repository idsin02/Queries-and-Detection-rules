/*
Purpose: HUNTING ONLY. Find reported Recycler command markers in collected file content.
Mapping: Built from described technique, not a sample. Scan collected scripts and text artifacts.
Tuning: Exclude reports, rule repositories, telemetry exports and replay fixtures from scan scope.
MZ and ELF magic exclusions remove conventional PE/ELF inputs, not all legitimate files.
This rule does not prove the strings form a single command or that a command executed.
*/
rule TEMPHEX_Recycler_Command_Content_HUNTING_ONLY
{
    meta:
        author = "Dhruv Singh"
        date = "2026-12-02"
        confidence = "HUNTING ONLY"
    strings:
        $shell = "cmd.exe" ascii wide nocase
        $switches = "/q /c" ascii wide nocase
        $path_1 = "RECYCLER.BIN\\1\\CEFHelper.exe" ascii wide nocase
        $path_2 = "RECYCLER.BIN\\CEFHelper.exe" ascii wide nocase
        $path_3 = "RECYCLER.BIN\\explorer.exe" ascii wide nocase
    condition:
        filesize >= 4 and
        uint16(0) != 0x5a4d and
        uint32be(0) != 0x7f454c46 and
        $shell and $switches and any of ($path_*)
}

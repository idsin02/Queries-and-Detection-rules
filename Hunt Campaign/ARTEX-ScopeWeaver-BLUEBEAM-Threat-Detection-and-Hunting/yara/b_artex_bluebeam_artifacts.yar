/*
Purpose : High-confidence string rules from observed artifacts. For scripts, staged files,
shell history, web/app logs, and memory-dumped command buffers.
FP note : Will match this repo and intel notes. Exclude detection/intel paths when scanning.
*/

rule ARTEX_Operational_Markers
{
    meta:
        author = "Dhruv Singh"
        date = "2026-11-06"
        description = "ARTEX framework literal markers: ntfy topic prefix, probe files, beacon strings, SQL module output"
        confidence = "high"
    strings:
        $m1 = "ntfy.sh/artex-" ascii wide nocase
        $m2 = ".artex_probe_" ascii wide
        $m3 = "artex_probe.txt" ascii wide nocase
        $m4 = "artex-probe-" ascii wide nocase
        $m5 = "HELLO1298_TEST_041923" ascii wide
        $m6 = "SQLPWN WROTE" ascii wide
        $m7 = "Artex-Four-" ascii wide
        $m8 = "i17761_pth.ps1" ascii wide
    condition:
        filesize < 10MB and any of them
}

rule BLUEBEAM_Operator_Artifacts
{
    meta:
        author = "Dhruv Singh"
        date = "2026-11-06"
        description = "BLUEBEAM operator artifacts: staging host, reverse-shell target, Accept-Language header, PoC name, Potato cmdline, hex-boundary wrapper"
        confidence = "high"
    strings:
        $s1 = "103.140.154.152:8080" ascii wide
        $s2 = "/dev/tcp/154.197.141.246/8889" ascii wide
        $s3 = "zh-CN,zh;q=0.8,zh-TW;q=0.7,zh-HK;q=0.5,en-US;q=0.3,en;q=0.2" ascii wide
        $s4 = "copy_fail_exp.py" ascii wide
        $s5 = "McpManagementPotato" ascii wide nocase
        $s6 = "-t * -p cmd.exe -l 1337" ascii wide
        $w1 = /echo [0-9a-f]{4,16};\s?pwd;\s?echo [0-9a-f]{4,16}/ ascii
        $w2 = /& echo [0-9a-f]{4,16} & cd & echo [0-9a-f]{4,16}/ ascii
    condition:
        filesize < 10MB and (any of ($s*) or any of ($w*))
}

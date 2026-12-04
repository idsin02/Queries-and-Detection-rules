/*
HUNTING ONLY. Built from described technique, not a sample.
Do not auto-quarantine. Expect hits on admin tools and some legitimate frameworks.
All rules exclude PE (MZ) and ELF headers.
*/

rule HUNT_ASPX_Reflective_Process_Webshell
{
    meta:
        author = "Dhruv Singh"
        date = "2026-11-06"
        description = "HUNTING ONLY - ASP.NET page resolving Process via AppDomain reflection or Assembly.Load with request input"
        confidence = "low"
    strings:
        $h = "<%@" ascii nocase
        $r1 = "AppDomain.CurrentDomain.GetAssemblies" ascii
        $r2 = "System.Diagnostics.Process" ascii
        $r3 = "Assembly.Load" ascii
        $i1 = "Request.Form" ascii
        $i2 = "Request.Cookies" ascii
    condition:
        uint16(0) != 0x5A4D and
        uint32(0) != 0x464C457F and
        filesize < 500KB and
        $h and
        ($r1 or $r3) and
        $r2 and
        any of ($i*)
}

rule HUNT_PHP_XOR_Eval_Session_Backdoor
{
    meta:
        author = "Dhruv Singh"
        date = "2026-11-06"
        description = "HUNTING ONLY - PHP with session init or base64, XOR decode loop, and dynamic eval (BLUEBEAM-like technique)"
        confidence = "low"
    strings:
        $php = "<?php" ascii nocase
        $sess = "@session_start" ascii
        $b64 = "base64_decode" ascii
        $xor = /\$\w+\[\$\w+\]\s*\^\s*\$\w+\[/ ascii
        $e1 = "eval(" ascii
        $e2 = "assert(" ascii
        $e3 = "create_function" ascii
    condition:
        uint16(0) != 0x5A4D and
        uint32(0) != 0x464C457F and
        filesize < 200KB and
        $php and
        $xor and
        ($sess or $b64) and
        any of ($e*)
}

rule HUNT_JSP_Written_Via_MySQL_General_Log
{
    meta:
        author = "Dhruv Singh"
        date = "2026-11-06"
        description = "HUNTING ONLY - JSP file containing MySQL general-log headers plus executable scriptlet (query-log poisoning)"
        confidence = "medium"
    strings:
        $log1 = "Tcp port:" ascii
        $log2 = "Unix socket:" ascii
        $log3 = "Id Command" ascii
        $jsp = "<%" ascii
        $x1 = "getRuntime" ascii
        $x2 = "ProcessBuilder" ascii
        $x3 = "request.getParameter" ascii
    condition:
        uint16(0) != 0x5A4D and
        uint32(0) != 0x464C457F and
        filesize < 100MB and
        2 of ($log*) and
        $jsp and
        any of ($x*)
}

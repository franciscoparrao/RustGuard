rule SuspiciousScriptStrings {
    meta:
        description = "Detects files containing multiple suspicious script/shell patterns"
        severity = "high"
        author = "RustGuard"

    strings:
        $cmd = "cmd.exe /c" ascii wide nocase
        $ps = "powershell" ascii wide nocase
        $wscript = "WScript.Shell" ascii wide nocase
        $run_key = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase

    condition:
        2 of them
}

/*
 * An AV - YARA rule set
 * ----------------------------------
 * Rules are deliberately conservative to avoid false positives on normal
 * software. They are used as an additional layer on top of SHA-256 matching.
 *
 * Tested with yara-python 4.5+.
 */

rule EICAR_Test_File
{
    meta:
        description = "Standard EICAR antivirus test file (harmless)"
        severity = "test"
        author = "An AV"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii wide
    condition:
        $eicar
}

rule Suspicious_PowerShell_Encoded
{
    meta:
        description = "PowerShell with a long encoded command (common dropper pattern)"
        severity = "suspicious"
    strings:
        $ps = "powershell" nocase ascii wide
        $enc = /-(e|en|enc|enco|encod|encode|encodedcommand)[\s]+[A-Za-z0-9+\/]{60,}/ ascii wide
    condition:
        uint16(0) != 0x5A4D and $ps and $enc
}

rule Ransomware_Note_Artifacts
{
    meta:
        description = "Common ransom note wording found in dropped text files"
        severity = "suspicious"
    strings:
        $a1 = "your files have been encrypted" nocase ascii wide
        $a2 = "your files are encrypted" nocase ascii wide
        $a3 = "all your files have been encrypted" nocase ascii wide
        $a4 = "to decrypt your files" nocase ascii wide
        $a5 = "decryption key will be" nocase ascii wide
        $a6 = "bitcoin" nocase ascii wide
    condition:
        filesize < 2MB and 2 of ($a*)
}

rule Ransomware_ShadowCopy_Deletion
{
    meta:
        description = "Attempts to delete shadow copies and disable recovery"
        severity = "malicious"
    strings:
        $s1 = "vssadmin delete shadows" nocase ascii wide
        $s2 = "wmic shadowcopy delete" nocase ascii wide
        $s3 = "bcdedit /set {default} recoveryenabled no" nocase ascii wide
        $s4 = "wbadmin delete catalog" nocase ascii wide
    condition:
        any of ($s*)
}

rule Process_Injection_API_Set
{
    meta:
        description = "Imports used together for classic remote process injection"
        severity = "suspicious"
    strings:
        $i1 = "VirtualAllocEx" ascii
        $i2 = "WriteProcessMemory" ascii
        $i3 = "CreateRemoteThread" ascii
        $i4 = "OpenProcess" ascii
    condition:
        uint16(0) == 0x5A4D and 3 of ($i*)
}

rule Credential_Dumping_Tools
{
    meta:
        description = "Strings associated with LSASS credential dumping"
        severity = "malicious"
    strings:
        $c1 = "sekurlsa::logonpasswords" ascii wide
        $c2 = "lsass.exe" ascii wide
        $c3 = "MiniDumpWriteDump" ascii
        $c4 = "procdump" nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and 2 of ($c*)
}

rule Autorun_USB_Abuse
{
    meta:
        description = "autorun.inf that launches a payload from removable media"
        severity = "malicious"
    strings:
        $a1 = "shellexecute=" nocase ascii wide
        $a2 = "open=" nocase ascii wide
        $a4 = /(powershell|cmd\.exe|wscript|cscript|mshta|rundll32)/ nocase ascii wide
    condition:
        filesize < 64KB and $a1 and $a2 and $a4
}

rule LNK_PowerShell_Launcher
{
    meta:
        description = "Windows shortcut that launches a hidden PowerShell command"
        severity = "suspicious"
    strings:
        $lnk = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $p1 = "powershell" nocase wide
        $p2 = "-windowstyle hidden" nocase wide
        $p3 = "-encodedcommand" nocase wide
        $p4 = "cmd.exe /c" nocase wide
    condition:
        $lnk at 0 and 2 of ($p*)
}

rule Crypto_Miner_Indicators
{
    meta:
        description = "Strings commonly found in crypto-mining payloads"
        severity = "suspicious"
    strings:
        $m1 = "stratum+tcp://" nocase ascii wide
        $m2 = "xmrig" nocase ascii wide
        $m3 = "minergate" nocase ascii wide
        $m4 = "cryptonight" nocase ascii wide
        $m5 = "nicehash" nocase ascii wide
    condition:
        2 of ($m*)
}

rule Suspicious_WMI_Lateral_Movement
{
    meta:
        description = "WMI based process creation used for lateral movement"
        severity = "suspicious"
    strings:
        $w1 = "wmic" nocase ascii wide
        $w2 = "process call create" nocase ascii wide
        $w3 = "win32_process" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and 2 of ($w*)
}

rule Hidden_Executable_Dropper_Strings
{
    meta:
        description = "Attacker staging strings: temp path plus download plus execute"
        severity = "suspicious"
    strings:
        $d1 = "URLDownloadToFile" ascii
        $d2 = "WinExec" ascii
        $d3 = "%temp%" nocase ascii wide
        $d4 = "\\AppData\\Local\\Temp\\" nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and $d1 and ($d2 or $d3 or $d4)
}

/*
 * peSentinel generic behaviour rules.
 *
 * These are broad, behaviour-oriented signatures that complement the
 * family rule packs. Severity drives the verdict:
 *   high   -> malicious, medium -> suspicious, low -> suspicious (weak)
 */

private rule is_pe
{
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
}

rule packer_upx_sections
{
    meta:
        description = "UPX packer section names present"
        family = "Packer.UPX"
        severity = "low"
        attack = "T1027.002"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
    condition:
        is_pe and all of them
}

rule process_injection_api_combo
{
    meta:
        description = "Classic remote-thread process injection API set"
        family = "Behaviour.ProcessInjection"
        severity = "medium"
        attack = "T1055"
    strings:
        $a = "VirtualAllocEx" ascii
        $b = "WriteProcessMemory" ascii
        $c = "CreateRemoteThread" ascii
    condition:
        is_pe and all of them
}

rule powershell_encoded_command
{
    meta:
        description = "Launches PowerShell with an encoded or hidden command"
        family = "Behaviour.PowerShell"
        severity = "medium"
        attack = "T1059.001"
    strings:
        $ps = "powershell" ascii wide nocase
        $e1 = "-enc" ascii wide nocase
        $e2 = "-encodedcommand" ascii wide nocase
        $e3 = "-w hidden" ascii wide nocase
    condition:
        $ps and any of ($e*)
}

rule shadow_copy_deletion
{
    meta:
        description = "Deletes Volume Shadow Copies (common ransomware step)"
        family = "Behaviour.Ransomware"
        severity = "high"
        attack = "T1490"
    strings:
        $v1 = "vssadmin delete shadows" ascii wide nocase
        $v2 = "wmic shadowcopy delete" ascii wide nocase
        $v3 = "bcdedit /set {default} recoveryenabled no" ascii wide nocase
    condition:
        any of them
}

rule run_key_persistence
{
    meta:
        description = "References the Windows Run key used for autostart"
        family = "Behaviour.Persistence"
        severity = "low"
        attack = "T1547.001"
    strings:
        $r = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
    condition:
        is_pe and $r
}

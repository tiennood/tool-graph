/*
 * baseline.yar -- signatures that used to be Python string tables.
 *
 * Written as YARA rather than dicts in consumers.py for two reasons: the rule
 * text says what it matches (meta.description shows up in the finding), and an
 * analyst can add a rule by dropping a file in this directory.
 *
 * Contract for this directory: every rule carries
 *     meta: severity = "info"|"low"|"medium"|"high", description = "..."
 * severity falls back to [yara].default_severity in rewb_config.toml.
 */

rule Packer_UPX_Signature {
    meta:
        severity = "high"
        category = "packer"
        description = "UPX packer markers next to an executable header"
    strings:
        $upx = "UPX!" ascii
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
    condition:
        filesize < 64MB and $upx and any of ($upx0, $upx1)
}

rule PE_RemoteThread_APIs {
    meta:
        severity = "high"
        category = "injection"
        description = "VirtualAllocEx + WriteProcessMemory + CreateRemoteThread"
    strings:
        $alloc = "VirtualAllocEx" ascii
        $write = "WriteProcessMemory" ascii
        $thread = "CreateRemoteThread" ascii
    condition:
        uint16(0) == 0x5A4D and all of them
}

rule PE_AntiDebug_Strings {
    meta:
        severity = "medium"
        category = "anti-analysis"
        description = "debugger-detection API names present in the image"
    strings:
        $a = "IsDebuggerPresent" ascii
        $b = "CheckRemoteDebuggerPresent" ascii
        $c = "NtQueryInformationProcess" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule ELF_Direct_Syscall_Plain {
    meta:
        severity = "low"
        category = "suspicious"
        description = "ELF image carrying raw syscall stubs, not just libc imports"
    strings:
        $svc = { 0f 05 c3 }   // x86-64: syscall; ret
        $svc32 = { cd 80 c3 } // x86: int 0x80; ret
    condition:
        uint32(0) == 0x464C457F and any of them
}

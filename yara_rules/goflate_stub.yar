/*
   Go crypter stub (GoFlateLoader-like) and its Vidar-like payload
   Stub:    b6497f8b9ea7bd76b41d9cdeda25969c35d4cff9274560f49d129dc3e94767a9
   Payload: 1daa16dc07d62b03bf880f7fc9b8c4f73b487d0fd7ecc82bf675a5b39b3ea24b

   Test:    yara -s goflate_stub.yar <file>
*/

import "pe"

rule GoFlate_Stub_Decoder_b6497f8b
{
    meta:
        description = "Go crypter stub: payload decoder main.tQlWEGDNWsNOx with this build's seeds and array head"
	author      = "0xbad-exe"
        date = "2026-12-29"
        hash = "b6497f8b9ea7bd76b41d9cdeda25969c35d4cff9274560f49d129dc3e94767a9"
        scope = "file"
    strings:
        $go_buildinf = { FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A }   // "\xff Go buildinf:"
        $go_buildid  = "Go build ID: \"" ascii
        // LCG 1: IMUL r32, r32, 0x41C64E6D ; ADD r32, 0x3039
        $lcg1  = { 69 ?? 6D 4E C6 41 81 ?? 39 30 00 00 }
        // LCG 2: IMUL r32, r32, 0x19660D ; ADD r32, 0x3C6EF35F
        $lcg2  = { 69 ?? 0D 66 19 00 81 ?? 5F F3 6E 3C }
        // MOVQ $0x870b076061253c37, AX  (first 8 bytes of the encrypted array)
        $head  = { 48 B8 37 3C 25 61 60 07 0B 87 }
        // MOVL $0x58fe6495, r32  /  MOVL $0xbc9df643, r32  (seeds)
        $seed1 = { B? 95 64 FE 58 }
        $seed2 = { B? 43 F6 9D BC }
        // CMPQ r64, $0xa9e28  (array length)
        $len   = { 48 81 F? 28 9E 0A 00 }
    condition:
        uint16(0) == 0x5A4D and any of ($go_*) and
        $lcg1 and $lcg2 and 2 of ($head, $seed1, $seed2, $len)
}

rule GoFlate_Stub_Decoder_Generic
{
    meta:
        description = "Hunting: Go binary with the two-LCG decoder and manual-mapping API names (other builds of the same crypter)"
        author = "0xbad-exe"
        date = "2026-12-29"
        scope = "file"
    strings:
        $go_buildinf = { FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A }
        $go_buildid  = "Go build ID: \"" ascii
        $lcg1 = { 69 ?? 6D 4E C6 41 81 ?? 39 30 00 00 }
        $lcg2 = { 69 ?? 0D 66 19 00 81 ?? 5F F3 6E 3C }
        $a1 = "RtlAddFunctionTable" ascii
        $a2 = "NtQueryInformationThread" ascii
        $a3 = "CreateActCtxW" ascii
        $a4 = "ActivateActCtx" ascii
    condition:
        uint16(0) == 0x5A4D and any of ($go_*) and
        $lcg1 and $lcg2 and 2 of ($a*)
}

rule GoFlate_Stub_Junk_Template
{
    meta:
        description = "Crypter junk-code template: stack string A-5|B-3|C-8 repeated in hundreds of functions, plus its println labels"
        author = "0xbad-exe"
        date = "2026-12-29"
        hash = "b6497f8b9ea7bd76b41d9cdeda25969c35d4cff9274560f49d129dc3e94767a9"
        scope = "file"
    strings:
        $go_buildinf = { FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A }
        $go_buildid  = "Go build ID: \"" ascii
        $stk = { 7C 42 2D 33 7C 43 2D 38 }   // imm64 0x382d437c332d427c = "|B-3|C-8"
        $p1 = "Refill Log Entry:" ascii
        $p2 = "Strokes in group:" ascii
        $p3 = "Running LCM:" ascii
        $p4 = "Value and Sum:" ascii
    condition:
        uint16(0) == 0x5A4D and any of ($go_*) and
        #stk > 50 and 2 of ($p*)
}

rule GoFlate_Stub_Granite_Certificate
{
    meta:
        description = "Self-signed 'Granite Systems Systems' code-signing certificate used by the stub"
        author = "0xbad-exe"
        date = "2026-12-29"
        hash = "b6497f8b9ea7bd76b41d9cdeda25969c35d4cff9274560f49d129dc3e94767a9"
        scope = "file"
    condition:
        uint16(0) == 0x5A4D and
        for any s in pe.signatures : (
            s.serial == "15:83:fd:1a:20:bb:de:72:f3:cd:79:0a:f0:16:61:e5" or
            (s.subject contains "Granite Systems Systems" and s.issuer == s.subject)
        )
}

rule GoFlate_Stub_Inflated_Signed_Go
{
    meta:
        description = "Hunting: Go PE inflated past 50 MB with appended data, carrying a signature, with a stale PE checksum (padding added after signing)"
        author = "0xbad-exe"
        date = "2026-12-29"
        scope = "file"
        note = "Many scanners skip files this large; run YARA on the full file"
    strings:
        $go_buildinf = { FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A }
        $go_buildid  = "Go build ID: \"" ascii
    condition:
        uint16(0) == 0x5A4D and any of ($go_*) and
        filesize > 50MB and pe.overlay.size > 50MB and
        pe.number_of_signatures > 0 and
        pe.checksum != 0 and pe.checksum != pe.calculate_checksum()
}

rule GoFlate_Payload_b6497f8b_PE
{
    meta:
        description = "Payload decrypted from the Go stub: fixed base 0x148670000, no imports, four sections"
        author = "0xbad-exe"
        date = "2026-12-29"
        hash = "1daa16dc07d62b03bf880f7fc9b8c4f73b487d0fd7ecc82bf675a5b39b3ea24b"
        scope = "file, memory dump"
    condition:
        uint16(0) == 0x5A4D and pe.is_64bit() and
        pe.image_base == 0x148670000 and
        pe.size_of_image == 0xEF000 and
        pe.entry_point_raw == 0x69A78 and
        pe.number_of_sections == 4 and
        pe.number_of_imports == 0 and
        (pe.characteristics & pe.RELOCS_STRIPPED) != 0
}

rule GoFlate_Payload_C2_Strings
{
    meta:
        description = "Payload C2 configuration observed in the sandbox (build_id, dead-drop resolvers, C2 IP, User-Agents)"
        author = "0xbad-exe"
        date = "2026-12-29"
        hash = "1daa16dc07d62b03bf880f7fc9b8c4f73b487d0fd7ecc82bf675a5b39b3ea24b"
        scope = "memory dump, process scan"
        note = "Unverified on the payload file: if the payload encrypts its strings, this matches only in memory"
    strings:
        $bid   = "db4d875902e94b6304cafb7569445d0e" ascii wide
        $tg    = "telegram.me/kg03rs" ascii wide
        $steam = "steamcommunity.com/profiles/76561198589331741" ascii wide
        $ip    = "172.235.164.187" ascii wide
        $ua1   = "rv:162.0) Gecko/20100101 Firefox/162.0" ascii wide
        $ua2   = "Chrome/71.0.2270.126 Safari/537.36" ascii wide
    condition:
        $bid or 2 of ($tg, $steam, $ip, $ua1, $ua2)
}

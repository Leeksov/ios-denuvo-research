/*
 * bqmhouj.yar — YARA rules for the bqmhouj / "OetkEncryption / AWSP" protector
 *
 * Three tiers:
 *   - bqmhouj_vendor:       protector-vendor-stable; matches any binary from this obfuscator
 *   - bqmhouj_at:           feature-set-stable; matches the anti-tamper subsystem
 *   - bqmhouj_v_1_10_3:     this exact build (key + mini-header + dispatch-table address)
 *
 * Compatible with libyara (no PE-specific helpers used).
 */

import "math"

/* ───────────── Tier-1: protector vendor ───────────── */

rule bqmhouj_vendor_buildpath
{
    meta:
        description = "OetkEncryption / AWSP* obfuscation pipeline (build-path string in LC_ID_DYLIB)"
        author = "bqmhouj-research"
        tier = 1

    strings:
        $buildpath = /\/mnt\/OetkEncryption\/[0-9]+\/AWSP[0-9]+\/enc\/temp\/obfuscation\/post\//

    condition:
        $buildpath
}

rule bqmhouj_vendor_vm_dispatch_tail
{
    meta:
        description = "VM threaded-dispatch tail: MOVZ/MOVK #0x11A60 + MUL + ADRP+ADD + LDR table[X9,LSL#3] + BR X1"
        author = "bqmhouj-research"
        tier = 1
        hint = "matches the *exact* register choice of this build; loose form lives in scan.py"

    strings:
        // MOVZ W10, #0x1A60 ; MOVK W10, #1, LSL #16 ; MUL X10, X8, X10
        $tail = { 0A 4C 83 52   2A 00 A0 72   0A 7D 0A 9B }
        // ADD X8, X8, X10 ; LDR X1, [X8, X9, LSL #3]
        $disp = { 08 01 0A 8B   01 79 69 F8 }
        // BR X1
        $br_x1 = { 20 00 1F D6 }

    condition:
        // at least 100 dispatch tails — the binary has ~9 K handlers
        #tail > 100 and $disp and $br_x1
}

rule bqmhouj_vendor_cancelload_idiom
{
    meta:
        description = "Cancel-load idiom (SUBS Xs,Xs,Xn followed immediately by ADD Xs,Xs,Xn) — the protector's anti-static-analysis tell"
        author = "bqmhouj-research"
        tier = 1

    strings:
        // SUBS Xa, Xa, Xn ; ADD Xa, Xa, Xn  with same Xn — limited pattern, any registers
        // EB pattern for SUBS Xa, Xa, Xn (where Xa = bits 4..0, Xn = bits 20..16)
        // 8B pattern for ADD  Xa, Xa, Xn (same)
        // Encoding: 0xEB000000 | (Xn<<16) | (Xa<<5) | Xa
        // Common pair: EB 0a 01 08 / 8B 0a 01 08 (Xn=10, Xa=8)
        $pair0 = { 08 01 0A EB   08 01 0A 8B }   /* X8 -=/+= X10 */
        $pair1 = { 09 01 0A EB   09 01 0A 8B }   /* X9 -=/+= X10 */
        $pair2 = { 0A 01 0B EB   0A 01 0B 8B }   /* X10 -=/+= X11 */
        $pair3 = { 0B 01 0C EB   0B 01 0C 8B }   /* X11 -=/+= X12 */

    condition:
        any of ($pair*) and #pair0 + #pair1 + #pair2 + #pair3 > 500
}

/* ───────────── Tier-2: AT subsystem ───────────── */

rule bqmhouj_at_macho_segnames
{
    meta:
        description = "Mach-O self-inspection: __LINKEDIT, __DATA, __PAGEZERO segment names in __cstring"
        author = "bqmhouj-research"
        tier = 2

    strings:
        $linkedit  = "__LINKEDIT\x00"
        $data      = "__DATA\x00"
        $pagezero  = "__PAGEZERO\x00"

    condition:
        $linkedit and $data and $pagezero and
        // All three must be near each other (within 256 bytes)
        @data[1] > @linkedit[1] and @data[1] - @linkedit[1] < 256 and
        @pagezero[1] > @linkedit[1] and @pagezero[1] - @linkedit[1] < 256
}

rule bqmhouj_at_telemetry_template
{
    meta:
        description = "JSON telemetry template with field set {a,b,c,f,g,h,i}"
        author = "bqmhouj-research"
        tier = 2

    strings:
        $a = "{\"a\":\""
        $b = "\",\"b\":\""
        $c = "\",\"c\":\""
        $g = "\",\"g\":\""
        $h = "\",\"h\":\""
        $i = "\",\"i\":\""
        $f = ",\"f\":\""

    condition:
        all of ($a, $b, $c, $g, $h, $i) and $f and
        @b[1] - @a[1] < 32 and @c[1] - @b[1] < 32 and @g[1] - @c[1] < 32
}

rule bqmhouj_at_imports
{
    meta:
        description = "Anti-tamper import set: the exact mix of libc/Mach/dyld functions used by the AT subsystem"
        author = "bqmhouj-research"
        tier = 2

    strings:
        $i01 = "_sysctl\x00"
        $i02 = "_task_info\x00"
        $i03 = "_task_threads\x00"
        $i04 = "_mach_task_self_\x00"
        $i05 = "_getpid\x00"
        $i06 = "_getppid\x00"
        $i07 = "_dlopen\x00"
        $i08 = "_dlsym\x00"
        $i09 = "_dladdr\x00"
        $i10 = "__dyld_image_count\x00"
        $i11 = "__dyld_get_image_name\x00"
        $i12 = "__dyld_get_image_header\x00"
        $i13 = "_mprotect\x00"
        $i14 = "_signal\x00"
        $i15 = "_isatty\x00"
        $i16 = "_posix_memalign\x00"
        $i17 = "_CCCrypt\x00"
        $i18 = "_CC_SHA256\x00"

    condition:
        // 16 of 18 must match — protector has all of them
        16 of them
}

rule bqmhouj_at_ntlm_libcurl_static
{
    meta:
        description = "Static libcurl + NTLM LM-OWF magic — the SDK statically links libcurl"
        author = "bqmhouj-research"
        tier = 2

    strings:
        $kgs   = "KGS!@#$%GMT"
        $ntlm  = "NTLMSSP"
        $alpn  = "ALPN: curl offers"
        $cn1   = "CONNECT tunnel"

    condition:
        $kgs and ($ntlm or $alpn or $cn1)
}

/* ───────────── Tier-3: this-build-specific ───────────── */

rule bqmhouj_v_1_10_3
{
    meta:
        description = "Exact bqmhouj v1.10.3 fingerprint (SHA-256 763aa276...)"
        author = "bqmhouj-research"
        tier = 3
        version = "1.10.3"
        sha256  = "763aa276c500b56a93e26bb24f392f74ebc5ce6d9b8260d59ae26aff24c3373e"

    strings:
        // 32-byte SIMD literal pool — 8-byte pattern × 4 repeats
        $key8x4 = { 11 34 22 2A 1B 33 5A 7B
                    11 34 22 2A 1B 33 5A 7B
                    11 34 22 2A 1B 33 5A 7B
                    11 34 22 2A 1B 33 5A 7B }

        // 13-byte mini-header at AT-resolver region start (repeated twice w/ overlap)
        $miniheader = { 06 04 06 13 02 06 65 05 10 1C 1F 03 73
                        06 04 06 13 02 06 65 05 10 1C 1F 03 73 }

        // Version string in __cstring
        $version = "1.10.3\x00"

        // MBA magic — appearance of all 3 magic constants together is rare-enough
        $mba_a = { 3D 06 58 F8 49 79 FE A9 }   /* 0xA9FE7949F858063D */
        $mba_b = { C3 F9 A7 07 B6 86 01 56 }   /* 0x560186B607A7F9C3 */
        $mba_c = { A5 DB BD A2 85 D4 4D 08 }   /* 0x894DD485A2BDBA5  */

    condition:
        $key8x4 and $miniheader and $version and ($mba_a or $mba_b or $mba_c)
}

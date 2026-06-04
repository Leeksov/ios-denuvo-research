# VM bytecode tape

## ★ Location & boundaries

| What | Address / value |
|---|---|
| Tape start | **`0x12E8D78`** (start of `__data` segment; also labelled `dword_12E8D78`) |
| Tape end | **`0x14773C0`** (just before the encrypted string blob region) |
| Size | **`0x18E648` = 1 631 816 bytes** |
| First opcode | **`0x1A16` = 6678** → dispatch_table[6678] = **`sub_CF50D0`** |
| Format | u32 little-endian opcodes interleaved with operand immediates (u32/u64) |
| File | [`data/dumps/vm_bytecode.bin`](../../data/dumps/vm_bytecode.bin) (1 631 816 B) — MD5 `a65a17f4c57879bef9ee2c18bb07f844` |

## How we proved it

1. **`sub_5440` writes the tape pointer** into the VM-IP slot — confirmed via Hex-Rays:
   ```c
   STACK[0x350] = (unsigned __int64)&dword_12E8D78;
   ```
   The stack offset 0x350 corresponds to the **`ctx + 0x1B8` VM IP slot** in the standard VM-context model (ctx base at SP+0x198 in this handler).

2. **`sub_44BC`** (the first handler reached after bootstrap allocator) leads — through a chain of bootstrap helpers — to `sub_5440`, which performs the IP initialisation.

3. The first u32 at the tape start (`*(uint32_t*)0x12E8D78` = `0x00001A16` = 6678) is a valid index into the 9039-entry dispatch table (`off_12D48B0[6678] = sub_CF50D0`). Every later u32 in the tape that occupies a "opcode" slot also falls below 9039 — confirming the integer-density signature.

## Tape head (first 64 bytes)

```
offset  +0   +4   +8   +c  | interpretation
0x00    1A16 46FB0 0    315  → OP 6678, imm 0x46FB0, imm 0, OP 789
0x10    46FA8 0    1D    0  → imm 0x46FA8, imm 0, OP 29, imm 0
0x20    FE7  1    80000000 556  → OP 4071, OP 1, imm 0x80000000, OP 1366
0x30    1070 0    13E60 0    → OP 4208, imm 0, imm 0x13E60, imm 0
```

The very first opcode (6678) is paired with an immediate `0x46FB0` — the same value `posix_memalign` was given for the heap context size. So the first VM instruction likely **records the heap ctx size into a virtual register**. The second opcode (789) similarly takes `0x46FA8` (which equals `0x46FB0 - 8`, i.e. `ctx_end - 8`). The third (29) takes no immediate. The fourth (4071) consumes `0x80000000` (a flag bit or sentinel).

## Mixed structure — opcode vs operand identification

In this VM model **operands are read by each handler independently**, not parsed by a generic decoder. So statically distinguishing "opcode word" from "operand word" requires understanding each handler's operand layout. The general heuristics:

- A u32 < 9039 in a "natural position" (right after the previous handler's last read) is an opcode.
- A u32 value ≥ 9039 (e.g. `0x46FB0`, `0x80000000`, `0x13E60`) is an immediate.
- A `0x00000000` between opcodes can be either zero-immediate or padding.

To get exact instruction boundaries, an emulator-driven walk is required.

## Why the tape lives in `__data`

The `__data` (rw) section holds the tape because the protector wants **the same memory area to act as both bytecode and cancel-load decoy target**. Every VM handler does:

```asm
LDR  Xn, [X_base, #(qword_XXXX - 0x12E8D78)]    ; "cancel-load" from somewhere in the tape
SUBS Xs, Xs, Xn ; ADD Xs, Xs, Xn                ; cancels out
```

The "qword_XXXX" globals are simply byte addresses *inside the tape*. The value at that address is whatever the bytecode happens to contain at that offset — a number that doesn't matter for the AT logic, but produces realistic-looking xref churn that defeats static analysis.

Side-effect: any naive bytecode-tape detection that looks for "high-density u32-opcode runs" will fail, because half the tape values are large operand immediates.

## Related VM handlers (confirmed)

| Handler | Role |
|---|---|
| `sub_5440` | IP init: writes `0x12E8D78` into VM IP slot |
| `sub_CF50D0` | First opcode (#6678) — likely sets up the global frame & initial registers |
| `sub_9FA460` | "Load string-key" — loads pointer to `0x12D04D0` (8-byte key candidate, repeated 4×) |
| `sub_2578E0` | "Load string-key (dup)" — duplicate of the above |
| `sub_70ABC` | "Load slot-table base" — pointer to descriptor table `off_1477640` |
| `sub_762004` | "Load slot ptr → 0x14773C0" (start of encrypted blob A) |
| `sub_A3F418` | "Load slot ptr → 0x1477400" (resolver-pattern region) |
| `sub_D63680` | "Load slot ptr → 0x14774D0" (start of encrypted blob B) |

## Implications for string decryption

The encrypted string blobs are addressed as **slots** through the descriptor table `off_1477640..`. Each slot has a small handler that:

1. Loads the slot's start pointer (one of the `sub_*` above).
2. Loads the slot's length (likely encoded in the descriptor pair).
3. Loads the 8-byte key (via `sub_9FA460`).
4. Iterates a per-slot decoded loop **emitted as VM ops** (no central decryptor function).

So **bulk-decrypting** the blobs requires either:
- (a) **Reversing the VM** opcode semantics for the dozen-or-so opcodes the decryption loop uses, then re-implementing in Python; or
- (b) **Emulating** the VM (Unicorn/QEMU) starting from `0x5440` and dumping every stack-buffer that becomes printable.

(b) is faster. The plan is in [`../strings/decrypt_status.md`](../strings/decrypt_status.md).

## Why this isn't a "true" VM image

In a traditional VM (Lua, .NET, dexvm) the bytecode is a separate artefact that's portable across hardware. Here:

- The bytecode IS `__data` memory bytes — a 1.6 MB binary blob.
- The bytecode is **arch-independent** (it's u32 indices into a handler table), but the dispatch table addresses are **arm64 native code pointers**, so the bytecode is meaningless without this exact `bqmhouj` binary's `__text`.
- There is no "VM image header" — no magic number, no version, no symbol table — because the dispatch table's index space *is* the ISA.

In other words, **the VM and its ISA are fused with the obfuscator's per-build output**. A different build of the same source code would compile to a different opcode space.

# VM architecture — CFG-flattened threaded dispatch

## TL;DR

`bqmhouj` is protected by a **CFG-flattening obfuscator** that turns the program into a sequence of **9039 unique native handlers** dispatched via a flat table at `off_12D48B0`. Every handler ends with a tail-call to the next handler indexed by a 32-bit "opcode" read from a per-thread VM context. Although the dispatcher behaves like a classical bytecode VM (fetch-decode-dispatch), each handler is itself **compiled native ARM64 code** — there is no separate bytecode interpreter loop.

This is the same model used by Irdeto Cloakware Transcoder, Guardsquare iXGuard's "function virtualization" mode, and Denuvo Mobile's recent (2023+) builds.

---

## 1 · Bootstrap

| Stage | Address | What happens |
|---|---|---|
| `__mod_init_func[0]` | `0x1478C78` | dyld runs the first init function (`InitFunc_0`) on dylib load. |
| `InitFunc_0` | `0x124B9C0` | Calls `sub_4000(0, 0)`. |
| `sub_4000` | `0x4000` | Reserves 0x300-byte VM-state on the stack, calls **`posix_memalign(&heap_ctx, 0x80, 0x46FB0)`**, then tail-calls `off_12D4778` on success (`sub_44BC`) or `off_12D4780` on failure (`sub_40F0`). |
| `sub_44BC` | `0x44BC` | First real VM handler. Reads the heap pointer from caller's stack slot `[SP, #0x118]`, computes `ctx_end = ctx + 0x46FB0`, and stores it byte-by-byte into scattered slots in the on-stack VM state. Tail-jumps internally to other bootstrap handlers (`sub_40F0`, `sub_4458`, `sub_41D0`, …). |

The 9 specialized bootstrap handlers (sized 16–256 B) live at:

```
off_12D4778 → sub_44BC
off_12D4780 → sub_40F0
off_12D4788 → sub_4458
off_12D4790 → sub_41D0
off_12D4798 → sub_4474
off_12D47A0 → sub_4180
off_12D47A8 → sub_4270
off_12D47B0 → sub_422C
off_12D47B8 → sub_4460
```

They share code paths through forward/backward `B` branches inside a 1.5 KB code region (`0x4000..0x45B0`). The chain eventually settles into the main VM main dispatch loop.

---

## 2 · VM state (context)

Two state buffers are in use:

1. **Stack context (≈ 0x300 B)** — reserved by `sub_4000` on the kernel stack of the caller. Scattered byte registers live here.
2. **Heap context (`0x46FB0` = 290 800 B)** — allocated by `posix_memalign` with 128-byte alignment. This is the "big" buffer; presumably it holds:
   - The decompressed VM bytecode tape (hypothesis: produced by `inflate()` at startup);
   - Larger working buffers (HTTP request bodies, JSON, decrypted strings, …);
   - Per-routine scratch space.

Key fixed offsets in the stack context (`ctx`):

| Offset | Type | Role |
|---|---|---|
| `+0x1B8` (440) | `void *` | **VM IP** — pointer into bytecode tape; read by every handler. |
| various single bytes at offsets `0x4, 0x1B, 0x3C, 0x45, 0x48, 0x64, 0xA7, 0xAB, 0xAC, 0xCA, 0xEF, 0xF4, 0x10D, 0x140, 0x14B, 0x167, 0x171, 0x17F, 0x185, 0x190, 0x1AA, 0x1CA, 0x1D9, 0x1F4` and many more | **Virtual registers** — single-byte slots; logical 32/64-bit regs are reassembled by shift-and-OR from 4 or 8 scattered byte slots. The order of slots is uniform across handlers (anti-pattern: not strictly random, but pseudorandom from a per-build seed). |

The context is **scaled** by `0x1B5` (437) or `0x1D8` (472) bytes in handler arithmetic (`MUL X10, X10, #0x1B5`). At runtime the scale factor is always multiplied by zero (anti-static-analysis), so only "slot 0" of the array is ever accessed.

---

## 3 · Dispatch table

`off_12D48B0`, located in the read-write `__const` segment:

```
extent : 0x12D48B0 .. 0x12E6328
size   : 72 312 B
entries: 9039
stride : 8 B (raw qword)
```

Each entry is the address of one native handler.
**Dump:** `data/dumps/dispatch_table.bin` and `data/dumps/opcode_handler_table.csv`.

### Pre-table at `0x12D47C0`

Before the main dispatch table sits a small **entry-points / lookup table** (240 B = 30 entries) starting at `0x12D47C0`. Entries 0..12 point to bootstrap helpers (`sub_4CF4`, `sub_5F7C`, `sub_5440`, …); entries 13.. point to addresses near `0x735XXX` — these are likely entry-points for **distinct VM "programs" or routines** (e.g. "perform AT check #N", "decrypt string", "send telemetry").

---

## 4 · Handler shape (canonical dispatch tail)

Every VM handler ends with this tail-call sequence (from `sub_5FBC` @ `0x6350-0x6364`):

```asm
;; (1) Compute "table base" — always 0 at runtime, decoy at static
MOV  W10, #(qword_1374C98 - 0x12E8D78)   ; per-handler-unique decoy offset
LDR  X10, [X9, X10]
MOV  X8,  #0
SUBS X8,  X8, X10
ADD  X8,  X8, X10                         ; X8 = X10 (cancellation pattern)
MOV  W10, #0x11A60                        ; per-build stride (decoy)
MUL  X10, X8, X10                         ; X10 = 0 in practice

;; (2) Real dispatch
ADRL X8,  off_12D48B0
ADD  X8,  X8, X10                          ; X8 = dispatch_table base (X10 == 0)
LDR  X1,  [X8, X9, LSL #3]                 ; X1 = handler_table[opcode]   (X9 = opcode u32)
ADD  SP,  SP, #0xC0                        ; restore frame
BR   X1                                    ; threaded tail-call
```

Inside the handler, before this tail, the **next opcode** is read from `ctx+0x1B8`:

```asm
LDR  X11, [SP, #ctx_ptr]
LDR  X10, [X11, #0x1B8]                    ; X10 = current IP
LDR  W8,  [X10]                            ; X8 = u32 opcode
;... operate on operands at [X10+4], [X10+8], ...
STR  Xnew, [X11, #0x1B8]                   ; advance IP
```

24 008 `STR Xt, [Xn, #0x1B8]` instructions exist in the binary — each handler writes the IP back at least twice.

---

## 5 · Handler examples

### MOV-immediate-like handler (`sub_2EE434`)

```c
// reads 8-byte immediate from bytecode
v6  = *(__int64**)(ctx + 0x1B8);
v12 = *v6;
ctx[0x1B8] = v6 + 1;                 // advance IP by 8

// builds 64-bit key from 8 scattered byte registers
key  = byte_at(ctx+0x4) | byte_at(ctx+0x1B)<<8 | byte_at(ctx+0x64)<<16 | …;

// MBA-mixes immediate with key
result = mba(v12, key);

// writes 8 result bytes to scattered destination slots in ctx
byte_at(ctx+0x4F4) = result_byte_0;
byte_at(ctx+0x45)  = result_byte_1;
…
```

### Conditional-branch handler (`sub_5FBC`)

```c
// flag = MBA(ctx byte regs == -1)
ctx[0x17F] = flag;

// branch_target_u32 = *(IP); IP += 4
target  = *((uint32_t*)(ctx[0x1B8]));
new_IP  = ctx[0x1B8] + 4;

// optionally add branch target to IP
new_IP += flag ? mba_encode(target, K1=0xA9FE7949F858063D, K2=0x560186B607A7F9C3) : 0;

// next opcode from new IP
op = *((uint32_t*)new_IP);
ctx[0x1B8] = new_IP + 4;
goto dispatch_table[op];
```

---

## 6 · Anti-analysis patterns inside handlers

| Pattern | Purpose | Example |
|---|---|---|
| **Cancel-load** | Make every handler appear to depend on a unique global, but the dependency mathematically cancels. | `LDR X9, [X_BASE, #(qword_X - 0x12E8D78)]; SUBS X8, X8, X9; ADD X8, X8, X9` |
| **MBA (Mixed Boolean-Arithmetic)** | Hide `XOR/ADD/SUB` under non-obvious algebra. | `result = 2*(a | b) - (a ^ b)` (equivalent to `a + b`) |
| **Struct-array scaling** | Pretend ctx is an array of structs of size 0x1B5/0x1D8. | `MUL X, X, #0x1B5; ADD ctx, ctx, X` — array index always 0 at runtime |
| **Scattered registers** | Each logical register lives in 4–8 non-adjacent byte slots, requiring shift/OR to read and mask/store to write. | `byte_at(ctx+0x4) | byte_at(ctx+0x45)<<8 | byte_at(ctx+0xA7)<<16 | …` |
| **Wrapper-per-import** | Each external function has 8–28 thunk wrappers — every call-site uses a different wrapper, so xref-graphs to imports look "spread out". | `__dyld_get_image_header` has 28 wrappers in `0x12573E8..0x12608D0` |
| **Decoy struct-stride 0x11A60** | The dispatch tail multiplies by `0x11A60` (= 72 288 ≈ table size in bytes ÷ ε) so a static reader thinks the binary uses a 2-D table. The multiplier always hits 0. | see canonical tail above |

---

## 7 · Numbers worth remembering

```
Total functions in IDB           : 23 701
Library functions (libcurl etc.) : ~1 000 (estimated, plaintext native code)
VM handlers                      : 9 039
Avg handler size                 : 2 028 B (≈500 ARM64 instructions)
Smallest handler                 : 4 B (single BR)
Largest handler                  : 4 648 B
Total handler bytes              : 18 331 176 B (≈97% of __text)
Stores to ctx+0x1B8 (IP writes)  : 24 008
Most common dispatch tail        : 'STR X8, [X11, #0x1B8]' (3 953 occurrences)
```

---

## 8 · Open questions

- **Bytecode tape origin** — unconfirmed. Most likely zlib-decompressed at startup into the heap context (zlib is statically linked: `_inflateInit2_`, `_inflate`, `_inflateEnd`). Needs dynamic trace.
- **Opcode → semantic mapping** — only two handlers manually decoded (`sub_2EE434` = mov-imm, `sub_5FBC` = cond-branch). Classifying all 9 039 by pseudocode pattern would build an "opcode dictionary". A practical attack is to cluster handlers by their AST shape after symbolic-execution decompilation.
- **Pre-table at `0x12D47C0`** — exactly which "programs" do the late entries (`0x735XXX` family) start? Smells like 16 distinct routines (one per AT check, one per crypto op, one for the telemetry path).

See [`handler_patterns.md`](./handler_patterns.md) for the deeper MBA / scattered-register catalog.

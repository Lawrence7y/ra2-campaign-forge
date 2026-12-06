"""R228 e1 — 0xb78564 lazy-init / 0x7d745b / 0x7d7491 / 0x7c9b72 verdict.

Binary: ra2bench/gamemd.exe
SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Size: 4825360 bytes; ImageBase 0x400000; .text raw [0x401000,0x7e1000).
All values below are measured statically with lib_r228.py (CFG = cfg/extent).
No gamemd.exe execution; no detail=True on bulk sweeps.

1. 0x7d745b extent and IAT resolution
  - CFG instruction count = 18; bytespan = 54; extent = [0x7d745b,0x7d7491).
  - Ret sites = [0x7d748c,0x7d7490]. 0x7d748c is push 1 / pop eax / leave / ret (EAX=1).
    0x7d7490 is xor eax,eax / leave / ret (EAX=0).
  - Entries: push ebp; mov ebp,esp; sub esp,0x94; lea eax,[ebp-0x94];
    mov dword ptr [ebp-0x94],0x94; push eax; call dword ptr [0x7e1184];
    test eax,eax; je 0x7d748d; cmp dword ptr [ebp-0x84],2; jne 0x7d748d.
  - 0x7e130c: static dword = 0x00410f0e. Hint/name RVA (NOT ordinal import):
    bit31=0, hintname VA = 0x400000+0x410f0e = 0x810f0e, hint = 284 (0x011c),
    name = GetLocaleInfoA (KERNEL32.dll). pefile import table agrees.
  - R227 caller note confirmed: 0x7d6d2a -> call 0x7d745b at 0x7d6d37;
    success path mov eax,[0x7e130c] at 0x7d6d40 then mov [0xb78564],eax at 0x7d6d45;
    failure path (test eax,eax / je 0x7d6d4c) writes 0x7d7491 into [0xb78564] at 0x7d6d4c.

2. Calls inside 0x7d745b and indirect slots
  - One call only: 0x7d7475 FF15 84117E00 call dword ptr [0x7e1184].
  - Slot 0x7e1184: static dword = 0x0040ff1e; hint/name RVA (not ordinal);
    hintname VA = 0x80ff1e; hint = 373 (0x0175); name = GetVersionExA (KERNEL32.dll).
  - Stack argument: [ebp-0x94] is a 0x94-byte OSVERSIONINFOA structure;
    mov dword ptr [ebp-0x94],0x94 sets dwOSVersionInfoSize = 148 before the call.
    Success additionally requires [ebp-0x84] (dwOSVersionInfoSize+16 = dwBuildNumber) == 2,
    i.e. build 2 (R227-style version gate, see verdict note).
  - No E8 direct calls inside 0x7d745b.

3. Global-reference tables (absolute addresses in instruction operands)
  - 0x7d745b: [0x7e1184] at 0x7d7475, call indirect, width 4, R (IAT pointer load).
    No 0x87cxxx and no 0xb78xxx references.
  - 0x7d7491: [0x7e130c] at 0x7d74d2, call indirect, width 4, R (IAT pointer load).
    PC-relative table reads: [ecx+0x87cc40] at 0x7d74ac (R, width 4),
    [eax+0x87cc54] at 0x7d750f (R, width 4), [eax+0x87cc4c] at 0x7d751a (R, width 4);
    plus immediate address forms add eax,0x87cc44/0x87cc50/0x87cc58/0x87cc5c/0x87cc64
    at 0x7d7543/0x7d7539/0x7d752f/0x7d7525/0x7d7505.
    No 0xb78xxx references.
  - 0xb78564 full .text reference table (12 sites, whole-blob sweep):
    read (1): 0x7d6d2d cmp dword ptr [0xb78564],ebx (null check);
    write (2): 0x7d6d45 mov [0xb78564],eax (success);
               0x7d6d4c mov [0xb78564],0x7d7491 (fallback);
    indirect call reads (9): 0x7d6e65, 0x7d6e80, 0x7d6fb4, 0x7d6ffa, 0x7d70cb,
                             0x7d720c, 0x7d7300, 0x7d73c3, 0x7d7413.
    Neither 0x7d745b nor 0x7d7491 nor 0x7c9b72 itself references [0xb78564].

4. 0x7d7491 fallback function body and semantics
  - CFG count = 87; extent = [0x7d7491,0x7d7577); bytespan = 230; single ret = 0x7d74dc (ret 0x10).
  - Entry bytes (16): 558bec5356576a1a33f65f8d04378b5d14.
  - Yes: 0x7d7491 is exactly the fallback function pointer stored to [0xb78564] at 0x7d6d4c.
  - push 0x1a / pop edi at 0x7d7497/0x7d749b: sets EDI=26. With xor esi,esi at 0x7d7499,
    binary-search table base 0x87cc40 with stride 0x2c; eax = (edi+esi)/2 truncated toward zero
    (cdq; sub eax,edx; sar eax,1), then imul ecx,eax,0x2c; mov ecx,[ecx+0x87cc40].
    Lower/upper bounds are edi = eax-1 and esi = eax+1; loop ends when esi > edi.
    Table records: dword0 = LCID (e.g. idx0=0x040a, idx13=0x100c), name like 040a/100c,
    field +0x44 = pointer to locale data, +0x4c/+0x50 = cp info, +0x64 = function pointer
    (e.g. 0x84579c). It is a binary search over the locale table, not a string-copy loop.
  - The two returns named in the card, 0x7d748c and 0x7d7490, are the two ret sites of
    0x7d745b, not of 0x7d7491. Their difference is push 1/pop eax (EAX=1) versus
    xor eax,eax (EAX=0); see item 1. 0x7d7491 has only ret 0x10 at 0x7d74dc.
  - 0x7d7491 call targets: 0x7d74d2 indirect [0x7e130c] = GetLocaleInfoA (RVA import);
    0x7d7562 direct call 0x7c91d0 (internal wide-to-ASCII conversion; entry
    mov ecx,[esp+0xc]; test ecx,ecx; ...).

5. 0x7c9b72 (charset scanner) extent and semantics
  - CFG count = 59; extent = [0x7c9b72,0x7c9bfd); bytespan = 139; single ret = 0x7c9bfc.
  - Call targets: 0x7c9b89 and 0x7c9bca, both direct call 0x7d1311.
    0x7d1311 is the bitmask lookup helper: CFG count 46, extent [0x7d1311,0x7d1386),
    rets [0x7d137c,0x7d1385], call 0x7d9729; uses [0x87c590] dynamically.
  - Global refs inside 0x7c9b72 (four, all R, width 4):
    0x7c9b7a cmp dword ptr [0x87c79c],1;
    0x7c9b95 mov ecx,dword ptr [0x87c590];
    0x7c9bbe cmp dword ptr [0x87c79c],1;
    0x7c9bd3 mov eax,dword ptr [0x87c590].
  - MaxCharSize gate: cmp dword ptr [0x87c79c],1 ; jle -> dynamic table path,
    >1 (ja fallthrough) -> wide-char path. Two identical gates exist: 0x7c9b7a/0x7c9b81
    for the leading-character classifier and 0x7c9bbe/0x7c9bc5 for the digit classifier.
    Dynamic path: movzx eax,byte ptr [edi]; mov ecx,[0x87c590];
    mov al,byte ptr [ecx+eax*2]; and eax,8 (leading) / and eax,4 (digit).
    Wide path: movzx eax,byte ptr [edi]; push 8 (leading) / push 4 (digit);
    push eax; call 0x7d1311; pop ecx; pop ecx.
  - test eax,eax; je exits the skip loop; otherwise inc edi and jump back to 0x7c9b7a.
    At 0x7c9ba8: load first char into esi, inc edi; optional + or - prefix;
    digit accumulation ebx = ebx*10 + esi - 0x30 while the digit classifier passes;
    at 0x7c9bef: cmp ebp,0x2d; mov eax,ebx; jne -> return EAX=ebx, else neg eax.
    Input [esp+0x14] is loaded at 0x7c9b76 into EDI: it is the char pointer argument
    (called with four push args followed by the pointer), advanced past leading
    whitespace and sign/digits, and never dereferenced for writing.
  - [0x87c59a] (static lead-byte table) is NOT read anywhere in 0x7c9b72.
    [0x87c590] (dynamic table pointer) IS read twice (0x7c9b95, 0x7c9bd3).

6. Self-test and sweep
  - _r228_r17/e1/m1.py: 35 assertions (positive and negative controls),
    measured result PASS=35 FAIL=0 (see m1_out.txt).
  - R227 sweep convention = single disasm_lite pass over the entire .text blob
    (no 0x10000 chunking): total_insns = 1394120, resyncs = 66; match = YES.
    Important: lib_r228.build_endmap default chunk=0x10000 produces 1394161/139 on
    this binary and does NOT reproduce the R227 value; whole-blob sweep is authoritative.

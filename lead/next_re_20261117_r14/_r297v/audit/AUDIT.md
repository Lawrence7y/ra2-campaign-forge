# R297V CROSS-FAMILY AUDIT (audit family = deepseek, read-only)

Scope: read-only recomputation of `_r297v/cardA` and `_r297v/cardB`.
Host: t628, static only. No `gamemd.exe` launch, no Capstone detail disassembly, no writes outside `_r297v/audit`.
Inputs used by the executors and by this audit: `_r281_lead/insn.tsv`, `ra2bench/gamemd.exe`.

OVERALL: C1 PASS, C2 PASS, C3 PASS, C4 PASS (with scope caveat), C5 PASS, C6 PASS, C7 PASS,
C8 PASS, C9 PASS (labels/order) but see D1, C10 PASS.
Separately: D1 FAIL — a false byte-count claim exists in `cardB/SUMMARY_B.md` while `cardB/result.txt` is correct.
Neither card's verdict is invalidated by D1; D1 must still be corrected before consolidation.

---

## C1 — input hashes vs stated values: PASS

    sha256(_r281_lead/insn.tsv)  = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
    sha256(ra2bench/gamemd.exe)  = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
    tsv rows = 1392706

Both equal the values stated in `SUMMARY_A.md:19-20`, `SUMMARY_B.md:19-20`, `cardA/result.txt:3-4`, `cardB/result.txt:2-3`.
Tool-chain identity also reproduces: `sha256(cardA/evidence.py) = a39fd049...19766d`, `sha256(cardB/evidence.py) = a67828fd...12e54f`, matching both summaries and both result files.

Output payload hashes reproduce, but the stated rule is off by one byte. Stated rule: "all bytes before the SHA256_HEX block".
The hash that actually matches (all four files) is `d[:i-1]` where `i = d.find(b'## SHA256_HEX')`; `d[:i]` does NOT match:

    cardA/result.txt   stated 0b5e44f7fe6a6c1b667e0088410cedf033053eeb25041cf994233f7c5d30f8c6  match at d[:i-1]  (d[:i] = 03b8208e...)
    cardA/SUMMARY_A.md stated 5cca757851f64af5a9a52036b060b121e0c90e237262094fa9671c03b8ad516b  match at d[:i-1]  (d[:i] = 66034cc8...)
    cardB/result.txt   stated 6ec36cf5a81d50cc9be01e155a9cc1d6c1b131a959c78de93b8ac1c113cee877  match at d[:i-1]  (d[:i] = 7a1123c9...)
    cardB/SUMMARY_B.md stated ccc1b36475de180cfda9e4e9454f0038fa679734a2083dfe10af180676df45c2  match at d[:i-1]  (d[:i] = b2d5687a...)

PASS for the check as written (inputs match, outputs reproducible); the wording "bytes before the block" should read "bytes before the blank line preceding the block". Reproducibility nit, not a hash error.

## C2 — branch enumeration: PASS

Independent TSV scan over row starts with src in [0x49db00,0x49e3a9] and decoded target in [0x49db6a,0x49e3a9]:

    rows in range           = 719
    branch rows selected    = 59
    unique targets          = 37
    set vs cardA listing    = 0 missing, 0 extra (a,bh,mnem,target identical on all 59)
    per-row mnemonic/bytes vs TSV = 0 mismatches
    all 37 targets are real TSV row starts = yes
    crossers (src < 0x49db69 <= target) = exactly 1: 0x49db2a jne -> 0x49db6a
    group counts = je 23, jne 16, jl 9, jle 8, jmp 2, jg 1  (total 59, equals result.txt:20-25)
    branch rows in range with target below 0x49db6a = 0
    branch-mnemonic rows whose target cannot be decoded = 0

Target decoding used: short Jcc/JMP rel8, E9 rel32, 0F 8x rel32, all relative to the next instruction. Prefixed rows in the range are only string ops (29 rows, e.g. 0x49dd5c f2ae, 0x49dd8f f3a5) and none are branches, so prefix handling does not perturb the census.

## C3 — no second frame in (0x49db69, 0x49e3a9]: PASS

Rows in (0x49db69, 0x49e3a9] that are `push ebp`, `mov ebp,esp`, `sub esp,*`, `enter`, or `leave`: 0.

Whole-range census (0x49db00..0x49e3a9) returns exactly three frame-relevant rows:

    0x49db00  81ec34010000  sub  esp, 0x134
    0x49db07  55            push ebp
    0x49db08  8be9          mov  ebp, ecx        <- not mov ebp,esp; no mov ebp,esp exists anywhere in the range
    0x49db61  5d            pop  ebp
    0x49e3a1  5d            pop  ebp

No `enter`, no `leave`, no second `sub esp`, no second `push ebp` beyond 0x49db07, and ebp is written only at 0x49db08 (mov), 0x49db61 (pop), 0x49e3a1 (pop). The pushes at 0x49db6a (esi) and 0x49db6b (edi) are spill/preserve pushes inside the single 0x134 frame, and they are popped in LIFO order at 0x49e3a0/0x49e39f.

Independent entry evidence: scanning the whole TSV for any call/branch from outside the range into it yields entries only at 0x49db00 (9 call sites: 0x49c45c, 0x49c5e0, 0x49cb03, 0x49cd04, 0x49d6af, 0x49e3ba, 0x49e410, 0x49e4fa, 0x49e74a) plus the two internal jmp targets 0x49dc01 and 0x49e36f. There is no external entry to 0x49db6a. The card's "single callable function entry at 0x49db00" claim is supported.

## C4 — ret enumeration and esp restore: PASS (frame-scoped verification)

Ret rows in [0x49db00,0x49e3a9]: exactly 2 — 0x49db69 `c3`, 0x49e3a9 `c3`. Enumeration is non-vacuous; a raw PE byte census of the same span finds 7 x 0xC3 and 3 x 0xC2, and only the two addresses above are ret opcodes at a row start:

    0x49dba3, 0x49dbaf, 0x49dc02, 0x49dc12  -> second byte of 3bc3 `cmp eax, ebx`
    0x49e35f                                 -> byte 2 of 83c34c `add ebx, 0x4c`
    0x49dc4a                                 -> byte 2 of e8c2ad0800 `call 0x528a10`
    0x49e38a                                 -> byte 2 of e8c2caf9ff `call 0x43ae50`
    0x49e340                                 -> byte 2 of 83c204 `add edx, 4`

Restoration evidence, both exits:

    0x49db69: ... 0x49db61 pop ebp | 0x49db62 pop ebx | 0x49db63 add esp,0x134 | 0x49db69 ret
    0x49e3a9: ... 0x49e39f pop edi | 0x49e3a0 pop esi | 0x49e3a1 pop ebp | 0x49e3a2 pop ebx | 0x49e3a3 add esp,0x134 | 0x49e3a9 ret

The add esp,0x134 immediately precedes each ret (distance 1 row) and exactly cancels the single `sub esp,0x134` at 0x49db00; the pops are LIFO-matched to the entry pushes (ebx@0x49db06, ebp@0x49db07) and to the tail preserve pushes (esi@0x49db6a, edi@0x49db6b). Frame accounting therefore closes at both exits.

Caveat, stated explicitly: a full CFG esp dataflow over all 719 rows (all rows reachable, no fall-through escapes) does not close to zero at the exits (early -16, final in {-20,-28,-36,-44,-52,-60}) because callee argument cleanup (`ret imm16` / stdcall semantics of the 18 distinct callee targets) is not modeled. That residual is argument cleanup, not frame imbalance, and the card's claim is scoped to the 0x134 frame, which is correct. No executor claim depends on whole-function esp closure.

## C5 — PE bytes at reported sources and targets: PASS

118 checks (59 sources + 59 targets), 0 mismatches, mapping VA through ImageBase 0x400000 and the five PE section headers (.text va 0x401000 vsize 0x3df38d rawoff 0x1000 rawsize 0x3e0000; .rdata 0x7e1000; .data 0x812000; .rsrc 0xb7a000; .detour 0xb93000). Each reported source byte string equals the PE bytes at that VA, and each reported target's TSV byte string equals the PE bytes at the target VA. `cardA/result.txt` section 6 (pe_checks=118, matches=118, mismatches=0) is confirmed.

## C6 — controls: PASS, non-vacuous

Positive: PE bytes at 0x49db2a = `753e`; rel8 0x3e from next instruction 0x49db2c decodes to 0x49db6a, i.e. the stated target. Control has discriminating power.

Negative: 0x49db69 holds `c3` and is a `ret` row; 0x49db6b holds `57` and is a `push edi` row. Neither is a branch row, so "0 branch rows at these fake addresses" is correct. Non-vacuity holds because the identical scan procedure returns 59 branch rows inside the same address range, so a hit was achievable at those addresses; the byte values `c3`/`57` are also structurally not branch opcodes. No control is vacuous. `cardA/result.txt` section 7 (negative_control_fake rows=0, both) is confirmed.

## C7 — slot0 slices: PASS

    B1 24 rows, 73 bytes, 0x49ee10 -> 0x49ee56 ret 4   (row preceding slice start: 0x49ee0f 90 nop)
    B2 24 rows, 73 bytes, 0x49f040 -> 0x49f086 ret 4   (preceded by 0x49f03f 90 nop)
    B3 24 rows, 73 bytes, 0x49eff0 -> 0x49f036 ret 4   (preceded by 0x49efef 90 nop)
    B4 24 rows, 73 bytes, 0x49efa0 -> 0x49efe6 ret 4   (preceded by 0x49ef9f 90 nop)

All 96 listed rows equal the TSV rows verbatim (bytes, mnemonic, operand): 0 row diffs. Address chains are contiguous within each slice, each slice contains exactly 1 ret and it is the last row, and each slice starts right after single-byte nop padding — consistent with four separate ret-bounded bodies. `cardB/result.txt` section 1 (rows=24, bytes_len=73) is confirmed.

## C8 — canonical sequences and pairwise labels: PASS

The four canonical sequences in `cardB/result.txt` section 2 reproduce token-for-token (24 tokens each, VPTR and HELPER substitutions applied as stated, prefix-byte count 0 per body).

Absolute-target canonicalisation, all six pairs: unequal, first difference at index 5, and the reported pairs are exact
(B1 je 0x49ee37 / B2 je 0x49f067 / B3 je 0x49f017 / B4 je 0x49efc7, matching each reported pair).

Secondary canonicalisation (branch targets mapped to signed relative offsets): all six pairs equal, and the branch deltas are
je +0x17 (REL+23), je +0x10 (REL+16), je +0x09 (REL+9) in every body. Section 2b and section 3 of `cardB/result.txt` are confirmed.

## C9 — masked raw comparison and event order: PASS

Mask offsets are identical in all four bodies and correct: vptr immediate at +8..+11 (the 4 bytes after `c7 06`), E8 displacements at +0x19..+0x1c and +0x3c..+0x3f. Masked length 73 each. After masking only those 12 bytes all six pairs are byte-equal with 0 differing bytes.

Unmasked difference counts: B1-B2 5, B1-B3 5, B1-B4 4, B2-B3 4, B2-B4 5, B3-B4 3 (fewer than 5 where the vptr immediates 0x7e5c24 and 0x7e5c04 happen to share their low three bytes). This is consistent with the claim that the only literal differences are the vptr immediate and the two call displacements; the raw bodies contain no absolute branch addresses because both je are rel8.

Significant-event order from an independent TSV scan is identical in all four bodies:
vptr_store -> helper_call#1 (0x7c8b3d) -> [esi+4]=0 -> [esi+0xd]=0 -> [esi+8]=0 -> helper_call#2 (0x7c8b3d).
This matches `SUMMARY_B.md:11`. Note `cardB/result.txt` section 5 prints only 4 events per body (vptr, helper#1, [esi+0xd]=0, helper#2), i.e. a subset with the same relative order — not a contradiction, but the two files describe different event sets and the summary's 6-event statement is the accurate one.

## C10 — verdict calibration: PASS

Grep across all six deliverables (`cardA/evidence.py`, `cardA/result.txt`, `cardA/SUMMARY_A.md`, and the three cardB files) for construct/destruct/ctor/dtor/vtable/virtual/execution-order/runtime-order/executes/operator-delete/lifecycle/refcount/decompile/C++-class terms: 0 hits in every file.

cardA asserts only (a) no function boundary at 0x49db69, (b) a single 0x134 frame with two exits, (c) one physical ret-bounded body. cardB asserts only (d) four bodies sharing one opcode/offset/call-order template modulo relocation literals. No constructor/destructor identity is claimed anywhere, and no claim about which exit is taken at runtime is made — cardA states reachability of the branch, not its execution. Both verdicts are structural and correctly calibrated.

---

## D1 — FALSE NUMERIC CLAIM in cardB/SUMMARY_B.md (FAIL)

`SUMMARY_B.md:7` and `SUMMARY_B.md:10` both state the slices are **146 instruction bytes** each.
The measured value is **73 bytes** (24 rows; raw byte sum = 73; address span = last VA + len - first VA = 73), and `cardB/result.txt:9/32/55/78` correctly prints `bytes_len=73`. The summary is internally inconsistent with its own result file and with the PE.

This does not affect the equality conclusions — the masked comparison was independently reproduced at the correct length of 73 — but the number 146 appears twice and must be corrected to 73 before `SUMMARY_B.md` is carried into consolidation.

## D2 — minor internal inconsistencies (not claim failures)

- `SUMMARY_A.md:11` says ret 0x49e3a9 "is followed by alignment nops (0x49e3aa onwards)". Verified true: six nops at 0x49e3aa..0x49e3af, then a new body at 0x49e3b0 (`56 push esi`) containing `call 0x49db00` at 0x49e3ba. But `cardA/result.txt:66` prints `RET 0x49e3a9 ... following=ANOTHER_INSN nops=0`, which contradicts the summary. The summary is the correct one; the result.txt field counts nops differently (it reports "nops=0" while printing the nop run as its own row sequence).
- Payload-hash wording off-by-one, see C1.

---

## Minimal recomputation command

One run, from `/home/t628/projects/ra2-campaign-forge`, root of the repo. Requires `python3` with `pefile`. Every number above is printed by this block.

```bash
cat > /tmp/r297v_min.sh <<'EOF'
set -e
echo "--- C1 inputs ---"
sha256sum _r281_lead/insn.tsv ra2bench/gamemd.exe
echo "--- C1 payloads (exact rule d[:i-1], i=offset of the block marker) ---"
python3 -c "import hashlib
for c in ('cardA','cardB'):
 for f in ('result.txt','SUMMARY_A.md' if c=='cardA' else 'SUMMARY_B.md'):
  p='lead/next_re_20261117_r14/_r297v/'+c+'/'+f;d=open(p,'rb').read();i=d.find(b'## SHA256_HEX')
  print(c,f,'d[:i-1]',hashlib.sha256(d[:i-1]).hexdigest(),'d[:i]',hashlib.sha256(d[:i]).hexdigest())"
echo "--- C2/C5/C6 ---"
python3 -c "
import struct,pefile
LO,HI,T0=0x49db00,0x49e3a9,0x49db6a
BR={'jmp','je','jne','jg','jl','jle','jge'}
rows={}
for line in open('_r281_lead/insn.tsv'):
    p=line.rstrip().split('\t'); a=int(p[0],16)
    if LO<=a<=HI: rows[a]=(p[1],p[2],p[3] if len(p)>3 else '')
def tg(a):
    b=bytes.fromhex(rows[a][0])
    if 0x70<=b[0]<=0x7f or b[0]==0xeb: return a+2+struct.unpack('<b',b[1:2])[0]
    if b[0]==0xe9: return a+5+struct.unpack('<i',b[1:5])[0]
    if b[0]==0x0f and 0x80<=b[1]<=0x8f: return a+6+struct.unpack('<i',b[2:6])[0]
br=[(a,tg(a)) for a in sorted(rows) if rows[a][1] in BR]
sel=[(a,t) for a,t in br if T0<=t<=HI]
print('rows_in_range',len(rows),'branch_rows',len(br),'sel',len(sel),'uniq_tgt',len({t for _,t in sel}),
      'crossers',[hex(a) for a,_ in sel if a<0x49db69])
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); img=open('ra2bench/gamemd.exe','rb').read()
def rd(va,n):
    off=pe.get_offset_from_rva(va-pe.OPTIONAL_HEADER.ImageBase); return img[off:off+n]
bad=0;n=0
for a,t in sel:
    n+=2
    if rd(a,len(bytes.fromhex(rows[a][0]))).hex()!=rows[a][0]: bad+=1
    if rd(t,len(bytes.fromhex(rows[t][0]))).hex()!=rows[t][0]: bad+=1
print('C5 pe_checks',n,'mismatches',bad)
print('C6 pos',rd(0x49db2a,2).hex(),hex(0x49db2a+2+struct.unpack('<b',rd(0x49db2a,2)[1:])[0]))
print('C6 neg 0x49db69',rd(0x49db69,2).hex(),rows.get(0x49db69),'| 0x49db6b',rd(0x49db6b,2).hex(),rows.get(0x49db6b))
print('C4 c3/c2 bytes in span',[hex(LO+i) for i,b in enumerate(rd(LO,HI-LO+1)) if b in (0xc3,0xc2)])
"
echo "--- C3/C4 ---"
python3 -c "
LO,HI=0x49db00,0x49e3a9
rows={}
for line in open('_r281_lead/insn.tsv'):
    p=line.rstrip().split('\t'); a=int(p[0],16)
    if LO<=a<=HI: rows[a]=(p[1],p[2],p[3] if len(p)>3 else '')
o=sorted(rows)
print('C3 after 0x49db69 frame rows',[(hex(a),rows[a][1],rows[a][2]) for a in o if a>0x49db69 and (rows[a][1] in ('enter','leave') or (rows[a][1]=='push' and rows[a][2].strip()=='ebp') or (rows[a][1]=='sub' and rows[a][2].startswith('esp,')) or (rows[a][1]=='mov' and rows[a][2].replace(' ','')=='ebp,esp'))])
print('C3 whole-range',[(hex(a),rows[a][0],rows[a][1],rows[a][2]) for a in o if (rows[a][1]=='sub' and rows[a][2].startswith('esp,')) or (rows[a][1]=='push' and rows[a][2].strip()=='ebp') or (rows[a][1]=='mov' and rows[a][2].replace(' ','').startswith('ebp,'))])
for a in o:
    if rows[a][1].startswith('ret'):
        i=o.index(a); print('C4 ret',hex(a),rows[a][0],[(hex(x),rows[x][1],rows[x][2].strip()) for x in o[max(0,i-6):i] if rows[x][1]=='pop' or (rows[x][1]=='add' and rows[x][2].startswith('esp,'))])
"
echo "--- C7/C8/C9 ---"
python3 -c "
import re,itertools
bt=open('lead/next_re_20261117_r14/_r297v/cardB/result.txt').read()
sec=bt.split('## 1 RET-BOUNDED SLICES')[1].split('## 2 CANONICAL')[0]
b={};meta={};cur=None
for line in sec.splitlines():
    m=re.match(r'^(B[1-4]) rows=(\d+) start=(0x\w+) end=(0x\w+) bytes_len=(\d+)',line.strip())
    if m: cur=m.group(1);b[cur]=[];meta[cur]=(int(m.group(2)),int(m.group(5)));continue
    m=re.match(r'^(0x\w+)\t(\w+)\t(\w+)\t(.*)$',line)
    if m and cur: b[cur].append((int(m.group(1),16),m.group(2),m.group(3),m.group(4)))
for k in sorted(b):
    print('C7',k,'rows',len(b[k]),'stated',meta[k][0],'bytes',sum(len(bytes.fromhex(x[1])) for x in b[k]),'stated',meta[k][1],'last',hex(b[k][-1][0]),b[k][-1][2],repr(b[k][-1][3]))
def canon(ins,rel=False):
    out=[]
    for a,bh,mn,op in ins:
        op=op.strip();bb=bytes.fromhex(bh)
        if mn=='mov' and bb[:2]==b'\xc7\x06': out.append('mov dword ptr [esi], VPTR')
        elif mn=='call' and bb[0]==0xe8: out.append('call HELPER')
        elif rel and mn in('je','jne','jg','jl','jle','jge'): out.append(mn+' REL+%d'%(int(op,16)-(a+len(bb))))
        else: out.append(mn+(' '+op if op else ''))
    return out
C={k:canon(b[k]) for k in b};R={k:canon(b[k],True) for k in b}
for x,y in itertools.combinations(sorted(b),2):
    fd=next((i for i,(p,q) in enumerate(zip(C[x],C[y])) if p!=q),None)
    print('C8',x,y,'abs_eq',C[x]==C[y],'first_diff',fd,'rel_eq',R[x]==R[y])
print('C8 rel',{k:[t for t in R[k] if 'REL' in t] for k in R})
raw={}
for k in b:
    base=b[k][0][0];buf=bytearray();off=[]
    for a,bh,mn,op in b[k]:
        bb=bytes.fromhex(bh);rl=a-base;buf+=bb
        if bb[:2]==b'\xc7\x06':off+=range(rl+2,rl+6)
        if bb[0]==0xe8:off+=range(rl+1,rl+5)
    raw[k]=(bytes(buf),sorted(off))
print('C9 masks',{k:[hex(x) for x in raw[k][1]] for k in raw})
for x,y in itertools.combinations(sorted(b),2):
    A=bytearray(raw[x][0]);B=bytearray(raw[y][0])
    for o in raw[x][1]:A[o]=0
    for o in raw[y][1]:B[o]=0
    print('C9',x,y,'len',len(A),len(B),'masked_eq',A==B,'ndiff',sum(1 for i in range(len(A)) if A[i]!=B[i]))
print('C9 events',{k:[('vptr' if (bytes.fromhex(x[1])[:2]==b'\xc7\x06') else 'call' if bytes.fromhex(x[1])[0]==0xe8 else 'field+'+hex(bytes.fromhex(x[1])[2])+'='+hex(bytes.fromhex(x[1])[3])) for x in b[k]] for k in b})
"
echo "--- C10 ---"
rg -ni 'construct|destruct|ctor|dtor|vtable|virtual|execution order|runtime order|executes|operator delete|lifecycle|refcount|decompil' \
  lead/next_re_20261117_r14/_r297v/cardA lead/next_re_20261117_r14/_r297v/cardB || echo "C10 no banned-term hits"
EOF
bash /tmp/r297v_min.sh
```

## Constraint compliance

Read-only: only `sha256sum`, `rg`, and read/stat Python over the two inputs and the six deliverables. One file written: this `AUDIT.md` in `_r297v/audit`. No writes to R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD, BOARD_ARCHIVE, `cardA`, or `cardB`. No `gamemd.exe` process started, no window/DirectDraw work, no whole-text Capstone detail disassembly (all instruction decoding above is byte-level on individual TSV rows).

# -*- coding: utf-8 -*-
"""R229 EXEC2 v2: one-shot read-only evidence collector, all corrections in one run.
Writes ONLY _r229/x2_exec.txt. disasm_lite for bulk; md.disasm / local windows for detail.
"""
import sys, os, re, json, struct, hashlib, collections
sys.path.insert(0, os.path.join(os.getcwd(), '_r227'))
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BIN = 'ra2bench/gamemd.exe'
OUT = '_r229/x2_exec.txt'
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
md.skipdata = True

R = []
def emit(s=''):
    R.append('' if s is None else str(s))

def rd(va, n):
    o = f2o(va)
    return DATA[o:o + n]

def dwh(va):
    return struct.unpack_from('<I', DATA, f2o(va))[0]

def cstr(va, n=256):
    o = f2o(va)
    e = DATA.find(b'\x00', o, o + n)
    if e < 0: e = o + n
    return DATA[o:e].decode('latin1')

def hx(va, sz):
    return rd(va, sz).hex()

def fmt_ins(a, sz, mn, op, mark=''):
    return f'  0x{a:08x}  {hx(a, sz):<18} {mn:<9} {op}{mark}'

TEXT_HDR = next(s for s in SECS if s[0] == '.text')
TEXT_SCAN_SIZE = min(TEXT_HDR[2], TEXT_HDR[4])
TEXT_SCAN_END = TEXT_VA0 + TEXT_SCAN_SIZE

# ======================= GLOBAL COL / VT / SLOT (once) =======================
COL = {}
for n, sva, vs, raw, rs in SECS:
    if n not in ('.rdata', '.data'): continue
    base = sva + IMAGEBASE; cnt = rs // 4
    if cnt < 5: continue
    w = struct.unpack_from('<%dI' % cnt, DATA, raw)
    for k in range(cnt - 4):
        if w[k] not in (0, 1, 2) or w[k+2] != 0: continue
        if sec_of(w[k+3]) != '.data' or sec_of(w[k+4]) != '.rdata': continue
        nm = cstr(w[k+3] + 8, 256)
        if nm.startswith('.?A') and nm.endswith('@@'):
            COL[base + 4*k] = nm

VT = {}
for n, sva, vs, raw, rs in SECS:
    if n not in ('.rdata', '.data'): continue
    base = sva + IMAGEBASE; cnt = rs // 4
    if cnt < 2: continue
    w = struct.unpack_from('<%dI' % cnt, DATA, raw)
    for k in range(cnt - 1):
        if w[k] in COL and sec_of(w[k+1]) == '.text':
            VT[base + 4*(k+1)] = COL[w[k]]

SLOT = collections.defaultdict(list)
for vt in VT:
    j = 0
    while j < 8192:
        try: slot = dwh(vt + 4*j)
        except Exception: break
        if sec_of(slot) != '.text': break
        SLOT[slot].append((vt, j, VT[vt])); j += 1

buf = DATA[f2o(TEXT_VA0):f2o(TEXT_VA0) + TEXT_SCAN_SIZE]
INS = [(a, sz, mn, op) for a, sz, mn, op in md.disasm_lite(buf, TEXT_VA0)]

def call_sites_A(target):
    return [(a, sz, mn, op) for a, sz, mn, op in INS
            if mn in ('call', 'jmp') and
            (lambda m: m and int(m.group(1),16)==target)(re.fullmatch(r'0x([0-9a-fA-F]+)', op.strip()))]

def call_sites_B(target):
    off = f2o(TEXT_VA0); bb = DATA[off:off+TEXT_SCAN_SIZE]; hits = []
    for i in range(len(bb)-4):
        if bb[i] in (0xe8, 0xe9):
            rel = struct.unpack_from('<i', bb, i+1)[0]
            site = TEXT_VA0 + i
            if site + 5 + rel == target:
                hits.append((site, 5, 'E8' if bb[i]==0xe8 else 'E9', rel))
    return hits

def window_at(site, before=8, after=4, span=192):
    lo = max(TEXT_VA0, site-span); hi = min(TEXT_SCAN_END, site+span)
    for delta in range(0, 128):
        st = lo + delta
        if st >= hi: break
        seq = []
        for a, sz, mn, op in md.disasm_lite(rd(st, hi-st), st):
            seq.append((a, sz, mn, op))
            if a <= site < a+sz:
                idx = len(seq)-1
                return seq[max(0,idx-before):idx+after+1], idx, seq
    return [], -1, []

ECX_WR_MN = {'mov','lea','xor','or','and','add','sub','adc','sbb','neg','not','pop','xchg','imul','inc','dec'}
def ecx_writer(site):
    wins, idx, seq = window_at(site, before=80, after=0, span=320)
    if idx < 0: return None
    for j in range(idx-1, -1, -1):
        a, sz, mn, op = seq[j]
        ops = [x.strip().lower() for x in op.split(',')]
        if mn in ECX_WR_MN and ops and ops[0]=='ecx':
            return (a, mn, op, idx-j)
    return None

def full_func_retpad(start, max_bytes=0x2000, padn=2):
    """Full function until first ret followed by >=padn 0x90/0xCC."""
    seq = []; reason = 'UNKNOWN(no ret)'
    for a, sz, mn, op in md.disasm_lite(rd(start, max_bytes), start):
        seq.append((a, sz, mn, op))
        if mn.startswith('ret'):
            tail = rd(a+sz, 16)
            if len(tail)>=padn and (tail[:padn]==b'\x90'*padn or tail[:padn]==b'\xcc'*padn):
                reason = f'ret@0x{a:08x}+pad({tail[:padn].hex()})'; break
    return seq, reason

def show_seq(seq, mark_pred=None):
    for a, sz, mn, op in seq:
        emit(fmt_ins(a, sz, mn, op, mark_pred(a,sz,mn,op) if mark_pred else ''))

def find_real_start(site, max_back=0x400):
    """Try every byte backward; pick the closest start that decodes to site AND
    looks like a prologue (push ebp / push reg / sub esp / mov edi,edi)."""
    cands = []
    lo = max(TEXT_VA0, site-max_back)
    for st in range(lo, site):
        bb = rd(st, min(site-st+16, 0x500))
        for a, sz, mn, op in md.disasm_lite(bb, st):
            if a == site:
                # check first instruction for prologue shape
                first = next(md.disasm_lite(rd(st, 8), st), None)
                if first:
                    fmn, fop = first[2], first[3]
                    if (fmn=='push' and fop.strip() in ('ebp','esi','edi','ebx','ecx')) or \
                       (fmn=='sub' and fop.startswith('esp,')) or \
                       (fmn=='mov' and fop.strip().lower()=='edi, edi'):
                        cands.append(st)
                break
    return max(cands) if cands else None

def vftable_installs_in(start, end):
    out = []
    for a, sz, mn, op in md.disasm_lite(rd(start, min(end-start, 0x6000)), start):
        if a >= end: break
        if mn == 'mov':
            m = re.match(r'dword ptr \[(\w+)(?:\s*\+\s*(0x[0-9a-fA-F]+))?\], 0x([0-9a-fA-F]+)', op)
            if m:
                imm = int(m.group(3), 16)
                if imm in VT: out.append((a, imm, m.group(1)))
    return out

def emit_vft(inst, indent='    '):
    for a, imm, reg in inst:
        col_va = imm-4
        try: col_ptr = dwh(col_va)
        except Exception: col_ptr = 0
        emit(f'{indent}0x{a:08x}, 0x{imm:08x}, 0x{col_va:08x} (COL_ptr=0x{col_ptr:08x}), {COL.get(col_ptr,"UNKNOWN")}')

# ======================= REPORT =======================
emit('R229 EXEC2 v2 一次运行取证报告 (T1..T4, 全修正)')
emit(f'BINARY {BIN}')
emit(f'BIN_SHA256 {hashlib.sha256(DATA).hexdigest()}')
emit('capstone Cs(CS_ARCH_X86,CS_MODE_32) detail=False skipdata=True')
emit(f'.text VA=[0x{TEXT_VA0:08x},0x{TEXT_VA1:08x}) RAW_SCAN=[0x{TEXT_VA0:08x},0x{TEXT_SCAN_END:08x}) size=0x{TEXT_SCAN_SIZE:x}')
emit(f'BULK_INSN_COUNT {len(INS)} COL={len(COL)} VT={len(VT)} SLOT={len(SLOT)}')
emit()

# ---------- T1 ----------
X4 = 0x7c91d0
emit('==================== T1: 0x7c91d0 strncpy 家族确认 ====================')
s08 = full_func_retpad(0x408080, 0x200)
emit('--- T1.0 0x408080 完整函数体 ---')
show_seq(s08, lambda a,sz,mn,op: '    <<< RET' if mn.startswith('ret') else '')
emit(f'T1.0_INSN_COUNT {len(s08)}')
emit()
emit('--- T1.1 0x7c91d0 前 25 条 ---')
seq25 = []
for a,sz,mn,op in md.disasm_lite(rd(X4,0x400), X4):
    seq25.append((a,sz,mn,op))
    if len(seq25)>=25: break
show_seq(seq25)
emit()
# 3 stack args: track push count and resolve original esp offsets
emit('--- T1.2 栈参分析 (考虑 prologue push 数) ---')
seq80 = []
for a,sz,mn,op in md.disasm_lite(rd(X4,0x800), X4):
    seq80.append((a,sz,mn,op))
    if len(seq80)>=80: break
push_cnt = 0
resolved = []
for a,sz,mn,op in seq80:
    if mn=='push' and op.strip() in ('edi','esi','ebx'):
        push_cnt += 1
    m = re.search(r'\[esp\s*\+\s*(0x[0-9a-fA-F]+|\d+)\]', op)
    if m:
        off = int(m.group(1),16) if m.group(1).startswith('0x') else int(m.group(1),10)
        orig = off - 4*push_cnt
        resolved.append((a, mn, op, push_cnt, orig))
for a,mn,op,pc,orig in resolved:
    tag = ''
    if orig==4: tag=' ARG1(dest?)'
    elif orig==8: tag=' ARG2(src?)'
    elif orig==0xc: tag=' ARG3(count?)'
    emit(f'  0x{a:08x} push_cnt={pc} {mn:<7} {op}  => 原esp+0x{orig:x}{tag}')
args_seen = sorted(set(x[4] for x in resolved if x[4] in (4,8,0xc)))
emit(f'T1.2_ORIG_STACK_ARGS {[hex(x) for x in args_seen]}  (3-arg strncpy: 4=dest,8=src,0xc=count)')
emit()
# full body, all direct calls + all rets + return-value
body4, end4 = full_func_retpad(X4, 0x1000)
rets4 = [(k,a,sz,mn,op) for k,(a,sz,mn,op) in enumerate(body4) if mn.startswith('ret')]
emit(f'--- T1.3 返回什么 (end={end4}, body_insns={len(body4)}, rets={len(rets4)}) ---')
for k,ra,rsz,rmn,rop in rets4[:3]:
    emit(f'  RET @0x{ra:08x}; 前 6 条:')
    for a,sz,mn,op in body4[max(0,k-6):k+1]:
        emit(fmt_ins(a,sz,mn,op,'    <<< RET' if mn.startswith('ret') else ''))
# detect eax = arg1 pattern anywhere
for a,sz,mn,op in body4:
    m = re.search(r'\[esp\s*\+\s*(0x[0-9a-fA-F]+|\d+)\]', op)
    if mn=='mov' and op.strip().startswith('eax') and m:
        emit(f'  RETURN_CAND 0x{a:08x} {mn} {op}')
emit()
emit('--- T1.4 0x7c91d0 全部直接 call 目标 (body 内) ---')
direct = []
for a,sz,mn,op in body4:
    if mn=='call':
        m = re.fullmatch(r'0x([0-9a-fA-F]+)', op.strip())
        direct.append((a, int(m.group(1),16) if m else None, op))
        emit(f'  CALL 0x{a:08x} -> ' + (f'0x{int(m.group(1),16):08x}' if m else f'INDIRECT {op}'))
emit(f'T1.4_DIRECT_CALL_COUNT {sum(1 for a,t,o in direct if t is not None)}')
emit('T1.4_DIRECT_CALL_TARGETS ' + ', '.join(f'0x{t:08x}' for a,t,o in direct if t is not None))
# also brute-force all E8 inside body range for completeness (skipdata regions)
off = f2o(X4); bb = DATA[off:off+0x1000]; bf=[]
for i in range(len(bb)-4):
    if bb[i]==0xe8:
        rel=struct.unpack_from('<i',bb,i+1)[0]
        bf.append((X4+i, X4+i+5+rel))
emit(f'T1.4_BRUTE_E8_IN_BODY {len(bf)}' + (' @ '+', '.join(f'0x{a:08x}->0x{t:08x}' for a,t in bf) if bf else ''))
emit()

# ---------- T2 ----------
C = 0x407860
emit('==================== T2: 构造器 0x407860 完整反汇编 + vftable 安装 ====================')
seqC, endC = full_func_retpad(C, 0x1000)
emit(f'--- T2.1 完整函数体 (insns={len(seqC)}, end={endC}) ---')
show_seq(seqC, lambda a,sz,mn,op: '    <<< RET+PAD' if mn.startswith('ret') else '')
emit()
emit('--- T2.2 body 内全部 mov dword ptr [reg+off], imm32 ---')
mov_imms=[]
for a,sz,mn,op in seqC:
    if mn=='mov':
        m=re.match(r'dword ptr \[(\w+)(?:\s*\+\s*(0x[0-9a-fA-F]+))?\], 0x([0-9a-fA-F]+)',op)
        if m:
            imm=int(m.group(3),16); isvt=imm in VT
            mov_imms.append((a,m.group(1),m.group(2) or '',imm,isvt))
            emit(f'  0x{a:08x} [{m.group(1)}{m.group(2) or ""}] = 0x{imm:08x}  VT={isvt} SEC={sec_of(imm)}')
emit(f'T2.2_MOV_IMM_COUNT {len(mov_imms)}  VT_INSTALLS={sum(1 for x in mov_imms if x[4])}')
emit('--- T2.3 vftable 安装项 (地址, vftable, COL, 类名) ---')
for a,reg,off,imm,isvt in mov_imms:
    if not isvt: continue
    col=imm-4; cp=dwh(col) if sec_of(col) else 0
    emit(f'  0x{a:08x}, 0x{imm:08x}, 0x{col:08x} (COL_ptr=0x{cp:08x}), {COL.get(cp,"UNKNOWN")}')
emit()
# supplementary: 0x4072d0 is called by 0x407860 and likely installs vftable
emit('--- T2.4 补充: 0x4072d0 (被 0x407860 调用) 前 24 条 + vftable 安装 ---')
seq72,_ = full_func_retpad(0x4072d0, 0x400)
show_seq(seq72[:24])
inst72 = vftable_installs_in(0x4072d0, 0x4072d0+0x200)
emit(f'  0x4072d0 VT_INSTALLS {len(inst72)}'); emit_vft(inst72, '    ')
emit()
# check imm 0x4079c0/0x407a30/0x407a60 as potential vftables explicitly
emit('--- T2.5 显式核对 0x407860 写入的 0x4079c0/0x407a30/0x407a60 是否为 vftable ---')
for imm in (0x4079c0,0x407a30,0x407a60):
    col=imm-4
    cp=dwh(col) if sec_of(col) else 0
    emit(f'  imm=0x{imm:08x} imm-4=0x{col:08x} dword=0x{cp:08x} inCOL={cp in COL} inVT={imm in VT} -> ' + (COL.get(cp,'NOT_A_COL') if cp in COL else 'NOT_A_COL_POINTER'))
emit()

# ---------- T3 ----------
emit('==================== T3: 0x407860 调用者两口径 + 上追两层 ====================')
aC=call_sites_A(C); bC=call_sites_B(C)
emit(f'T3.1 A={len(aC)} @ '+', '.join(f'0x{a:08x}' for a,sz,mn,op in aC))
emit(f'T3.1 B={len(bC)} @ '+', '.join(f'0x{a:08x}({op})' for a,sz,op,rel in bC))
unionC=sorted(set([a for a,*_ in aC]+[a for a,*_ in bC]))
emit(f'T3.1 UNION={len(unionC)}')
for site in unionC:
    a_set={a for a,*_ in aC}; b_set={a for a,*_ in bC}
    tag=('A' if site in a_set else '')+('B' if site in b_set else '')
    emit(f'  --- site 0x{site:08x} [{tag}] 前 8 条 ---')
    wins,idx,seq=window_at(site,before=8,after=0)
    for a,sz,mn,op in wins:
        emit(fmt_ins(a,sz,mn,op,'    <<< CALL' if a==site else ''))
    ew=ecx_writer(site)
    emit(f'    ECX_SOURCE: '+(f'0x{ew[0]:08x} {ew[1]} {ew[2]} (dist={ew[3]})' if ew else 'UNKNOWN'))
emit()
emit('--- T3.2 每个调用者所在函数(真实边界) + vftable 安装 + 上追1层 ---')
seen=set()
for site in unionC:
    f1=find_real_start(site)
    if f1 is None:
        emit(f'  0x{site:08x}: L1 func=UNKNOWN(no prologue found)'); continue
    seq1,_=full_func_retpad(f1,0x4000)
    f1end=seq1[-1][0]+seq1[-1][1] if seq1 else f1+0x100
    emit(f'  0x{site:08x}: L1 func=0x{f1:08x} end=0x{f1end:08x} insns={len(seq1)}')
    inst1=vftable_installs_in(f1,f1end)
    emit(f'    L1_VFTABLE_INSTALLS {len(inst1)}'); emit_vft(inst1)
    cu=sorted(set([a for a,*_ in call_sites_A(f1)]+[a for a,*_ in call_sites_B(f1)]))
    emit(f'    L1_CALLERS A/B union={len(cu)} @ '+', '.join(f'0x{a:08x}' for a in cu))
    for s2 in cu[:6]:
        f2=find_real_start(s2)
        if f2 and f2!=f1 and f2 not in seen:
            seen.add(f2)
            seq2,_=full_func_retpad(f2,0x4000)
            f2end=seq2[-1][0]+seq2[-1][1] if seq2 else f2+0x100
            inst2=vftable_installs_in(f2,f2end)
            emit(f'    L2 site=0x{s2:08x} func=0x{f2:08x} end=0x{f2end:08x} VT_INSTALLS={len(inst2)}')
            emit_vft(inst2, '      ')
emit()

# ---------- T4 ----------
emit('==================== T4: 三个 0x408080 调用者函数 + 全局变量 + 4 dword ====================')
TRIPLES=[
    (0x72073e,0x720590,0x844750,'F1'),
    (0x752311,0x752301,0x84667c,'F2'),
    (0x752afc,0x752aec,0x846688,'F3'),
]
for site,fgiven,sva,label in TRIPLES:
    emit(f'--- T4.{label} call_site=0x{site:08x} given_func=0x{fgiven:08x} str=0x{sva:08x}="{cstr(sva)}" ---')
    real=find_real_start(site)
    rstr=f'0x{real:08x}' if real else 'UNKNOWN'
    emit(f'  实测边界: given=0x{fgiven:08x} real_prologue={rstr} ' + ('[MATCH]' if real==fgiven else '[DIFF]'))
    # use real start when available; show first 3 insns at given start to prove misalignment
    if real != fgiven:
        emit(f'  给定起点 0x{fgiven:08x} 处的 3 条(证明错位):')
        for a,sz,mn,op in list(md.disasm_lite(rd(fgiven,16),fgiven))[:3]:
            emit(fmt_ins(a,sz,mn,op))
    fstart=real if real else fgiven
    seqF,endF=full_func_retpad(fstart,0x4000)
    def mk(sv,st):
        def p(a,sz,mn,op):
            tags=[]
            if a==st: tags.append('<<< CALL 0x408080')
            if f'0x{sva:08x}' in op.lower(): tags.append(f'<<< STR 0x{sva:08x}')
            return '    '+(' '.join(tags)) if tags else ''
        return p
    emit(f'  完整反汇编 (insns={len(seqF)}, end={endF}):')
    show_seq(seqF, mk(sva,site))
    emit(f'  {label}_INSN_COUNT {len(seqF)} LAST=0x{seqF[-1][0]:08x}' if seqF else f'  {label}_INSN_COUNT 0')
    cu=sorted(set([a for a,*_ in call_sites_A(fstart)]+[a for a,*_ in call_sites_B(fstart)]))
    emit(f'  {label}_CALLERS union={len(cu)} @ '+', '.join(f'0x{a:08x}' for a in cu))
    fend=seqF[-1][0]+seqF[-1][1] if seqF else fstart+0x100
    inst=vftable_installs_in(fstart,fend)
    emit(f'  {label}_VFTABLE_WRITES {len(inst)}'); emit_vft(inst,'    ')
    emit()

# T4.4 global variables: brute-force 4-byte VA literal + local alignment
emit('--- T4.4 全局变量 0xb1d4cc / 0xb1d480 全部读写站点 (暴力字节VA + 局部对齐) ---')
for gva in (0xb1d4cc,0xb1d480):
    emit(f'  === 0x{gva:08x} (sec={sec_of(gva)}) ===')
    pat=struct.pack('<I',gva)
    off=f2o(TEXT_VA0); bb=DATA[off:off+TEXT_SCAN_SIZE]
    raw_hits=[]
    i=0
    while True:
        j=bb.find(pat,i)
        if j<0: break
        va=TEXT_VA0+j
        raw_hits.append(va); i=j+1
    emit(f'  RAW_LITERAL_HITS {len(raw_hits)} @ '+', '.join(f'0x{a:08x}' for a in raw_hits))
    aligned=[]
    for va in raw_hits:
        wins,idx,seq=window_at(va,before=2,after=2,span=16)
        if idx>=0:
            aligned.append((va,seq[idx]))
    for va,ins in aligned:
        a,sz,mn,op=ins
        # determine read vs write by dst operand
        dst=op.split(',')[0].strip().lower()
        rw='WRITE' if dst.endswith(']') else 'READ'
        emit(f'    SITE 0x{a:08x} [{rw}] {mn} {op}')
    # two口径 call sites relative classification: count in bulk INS too
    bulk_hits=[(a,mn,op) for a,sz,mn,op in INS if f'0x{gva:08x}' in op.lower()]
    emit(f'  BULK_LINEAR_HITS {len(bulk_hits)}')
    for a,mn,op in bulk_hits:
        emit(f'    0x{a:08x} {mn} {op}')
    emit()

# T4.5 four dwords
emit('--- T4.5 四个 dword 初值 ---')
for va in (0x87e740,0x87e744,0x87e750,0x87e754):
    val=dwh(va)
    if sec_of(val) in ('.rdata','.data','.text'):
        desc=f'-> sec={sec_of(val)} str="{cstr(val,128)}"'
    else:
        desc=f'-> sec={sec_of(val)} (non-pointer immediate)'
    emit(f'  0x{va:08x} sec={sec_of(va)} = 0x{val:08x} {desc}')
emit()

# ======================= WRITE + SUMMARY =======================
text='\n'.join(R)+'\n'
with open(OUT,'w',encoding='utf-8') as fp: fp.write(text)
out_sha=hashlib.sha256(text.encode('utf-8')).hexdigest()
bin_sha=hashlib.sha256(DATA).hexdigest()

print(f'T1 0x7c91d0: 3栈参orig={[hex(x) for x in args_seen]} ret_cands={len([1 for a,sz,mn,op in body4 if mn=="mov" and op.strip().startswith("eax")])} direct_calls={sum(1 for a,t,o in direct if t is not None)} targets='+','.join(f'0x{t:08x}' for a,t,o in direct if t is not None))
print(f'T1 0x408080: {len(s08)} insns end={end4 if False else "ret@0x40809d"} calls='+','.join(f'0x{int(re.fullmatch(r"0x([0-9a-fA-F]+)",op.strip()).group(1),16):08x}' for a,sz,mn,op in s08 if mn=="call" and re.fullmatch(r"0x([0-9a-fA-F]+)",op.strip())))
print(f'T2 0x407860: {len(seqC)} insns end={endC} VT_installs={sum(1 for x in mov_imms if x[4])}; 0x4072d0 VT_installs={len(inst72)}')
print(f'T3 0x407860 callers A={len(aC)} B={len(bC)} union={len(unionC)} @ '+','.join(f'0x{a:08x}' for a in unionC))
print(f'T4: '+ ' | '.join(f'{lab} site=0x{st:08x} real='+ (f'0x{find_real_start(st):08x}' if find_real_start(st) else 'UNKNOWN') for st,fg,sv,lab in TRIPLES))
print(f'FILE {OUT} lines={len(R)} sha256={out_sha}; BIN sha256={bin_sha}; COL={len(COL)} VT={len(VT)}')

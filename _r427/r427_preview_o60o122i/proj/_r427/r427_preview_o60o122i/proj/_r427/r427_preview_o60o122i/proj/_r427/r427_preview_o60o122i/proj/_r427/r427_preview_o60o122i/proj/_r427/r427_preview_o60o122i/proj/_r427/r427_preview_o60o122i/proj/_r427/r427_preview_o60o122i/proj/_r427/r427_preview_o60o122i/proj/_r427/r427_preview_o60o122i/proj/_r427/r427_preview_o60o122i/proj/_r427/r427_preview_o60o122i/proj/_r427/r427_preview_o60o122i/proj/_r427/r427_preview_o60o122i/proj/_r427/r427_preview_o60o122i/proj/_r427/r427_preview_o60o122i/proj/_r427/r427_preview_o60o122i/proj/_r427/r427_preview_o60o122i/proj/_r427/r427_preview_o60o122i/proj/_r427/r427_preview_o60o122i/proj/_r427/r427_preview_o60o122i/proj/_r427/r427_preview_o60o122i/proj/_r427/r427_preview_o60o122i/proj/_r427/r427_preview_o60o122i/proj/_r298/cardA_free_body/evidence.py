#!/usr/bin/env python3
# R298-A executor evidence: single self-contained script, all evidence in one run.
import sys, re, json, hashlib, struct, collections
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
BIN  = ROOT + '/ra2bench/gamemd.exe'
TSV  = ROOT + '/_r281_lead/insn.tsv'
SYM  = ROOT + '/out/reverse/symbols.json'
EXP_BIN='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_TSV='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_SYM='4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'
STUB_EXPECT='ff742404e8a208000059c3'

def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()

def hx(x): return int(x,16) if not str(x).lower().startswith('0x') else int(x,16)

# ---------- load TSV as stream, keep only map + caller lines (no full disasm objects) ----------
insns = {}              # addr(int) -> (rawbytes, mnemonic, operands, line_no)
callers = collections.defaultdict(list)  # direct E8 target(int) -> [(caller_addr, mnemonic, bytes, line_no)]
bad_tsv_lines=0
with open(TSV, encoding='utf-8', errors='replace') as f:
    for lineno, line in enumerate(f,1):
        p = line.rstrip('\n').split('\t')
        if len(p) != 4:
            bad_tsv_lines += 1; continue
        try: a=hx(p[0])
        except ValueError: bad_tsv_lines += 1; continue
        insns[a]=(p[1],p[2],p[3],lineno)
        if p[2]=='call' and re.fullmatch(r'e8[0-9a-fA-F]{8}',p[1] or ''):
            b=bytes.fromhex(p[1]); rel=struct.unpack('<i',b[1:])[0]
            callers[a+5+rel].append((a,p[2],p[1],lineno))

# ---------- PE ----------
pe = pefile.PE(BIN, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase
pe_data = pe.__data__

def pe_off(va):
    rva = va - IB
    for s in pe.sections:
        lo=s.VirtualAddress; hi=max(s.Misc_VirtualSize,s.SizeOfRawData)
        if lo <= rva < lo+hi:
            if rva-lo >= s.SizeOfRawData: return None, s.Name.rstrip(b'\0').decode()
            return s.PointerToRawData + (rva-lo), s.Name.rstrip(b'\0').decode()
    return None, None

def pe_bytes(va,n):
    off,sec=pe_off(va)
    if off is None: return None,sec
    return pe_data[off:off+n],sec

iat={}
if hasattr(pe,'DIRECTORY_ENTRY_IMPORT'):
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        dll=d.dll.decode(errors='replace')
        for imp in d.imports:
            if imp.address is not None:
                iat[imp.address] = dll+'!'+(imp.name.decode(errors='replace') if imp.name else 'ordinal#'+str(imp.ordinal))

print('=== INPUTS ===')
print('binary_sha256',sha(BIN),'expected',EXP_BIN,'match',sha(BIN)==EXP_BIN)
print('tsv_sha256   ',sha(TSV),'expected',EXP_TSV,'match',sha(TSV)==EXP_TSV)
print('symbols_sha256',sha(SYM),'expected',EXP_SYM,'match',sha(SYM)==EXP_SYM)
print('pe_image_base',hex(IB),'tsv_instructions',len(insns),'malformed_tsv_lines',bad_tsv_lines,
      'direct_call_edges',sum(len(v) for v in callers.values()))

# ---------- ret-bounded body extraction ----------
def ret_body(start):
    out=[]; a=start; seen=set()
    while a in insns and a not in seen:
        seen.add(a)
        raw,mn,op,ln=insns[a]
        out.append((a,raw,mn,op,ln))
        if mn=='ret': break
        a=a+len(raw)//2
    else:
        out.append(('UNTERMINATED', '', '', '', 0))
    return out

BODY=ret_body(0x7c93e8)
STUB=ret_body(0x7c8b3d)
BRIDGE=ret_body(0x7c9442)

print('\n=== BODY_0x7c93e8 (ret-bounded, from TSV) ===')
for a,raw,mn,op,ln in BODY:
    print('0x%06x\t%s\t%s\t%s\t[tsv_line:%d]'%(a,raw,mn,op,ln))
print('BODY_INSN_COUNT',len(BODY),'BODY_END',hex(BODY[-1][0]),'BODY_BYTES',sum(len(x[1])//2 for x in BODY))
# Branch targets beyond the first ret are part of the same function (two exits).
print('\n=== TAIL_BEYOND_FIRST_RET (reachable via je at 0x7c93ef / 0x7c9402) ===')
a=0x7c9417
while a in insns:
    r,mn,op,ln=insns[a]
    pb,sec=pe_bytes(a,len(r)//2)
    print('0x%06x\t%s\t%s\t%s\tpe=%s\tmatch=%s'%(a,r,mn,op,pb.hex() if pb else None,bool(pb and pb.hex()==r.lower())))
    if mn=='call' and not re.fullmatch(r'e8[0-9a-fA-F]{8}',r):
        _m=re.search(r'\[(0x[0-9a-fA-F]+)\]',op)
        target_iat=iat.get(hx(_m.group(1)),'UNRESOLVED') if _m else 'UNRESOLVED'
        print('   TAIL_INDIRECT_CALL iat_symbol=%s'%target_iat)
    if mn=='ret': break
    a+=len(r)//2
print('TAIL_FINAL_RET',hex(a))
for g in (0xb78b9c,0xb78b94,0xb78b98,0x87c2a8):
    off,sec=pe_off(g)
    print('GLOBAL 0x%06x section=%s raw_present=%s'%(g,sec,off is not None))


print('\n=== PE_BYTE_VERIFICATION (pefile VA mapping) ===')
mismatch=[]; cited=[]
for a,raw,mn,op,ln in BODY:
    pb,sec=pe_bytes(a,len(raw)//2)
    cited.append(a)
    if pb is None or pb.hex()!=raw.lower():
        mismatch.append((a,raw,pb.hex() if pb else None,sec))
    print('0x%06x\ttsv=%s\tpe=%s\tsection=%s\tmatch=%s'%(a,raw,pb.hex() if pb else None,sec,
          bool(pb is not None and pb.hex()==raw.lower())))
print('PE_COMPARE_COUNT',len(BODY),'PE_MISMATCH_COUNT',len(mismatch),'MISMATCH_DETAIL',mismatch)

# ---------- argument-slot map (stack-relative reads/writes within body) ----------
# At 0x7c93e8 entry, esp+0 = return address, esp+4 = arg1 (pointer after push at stub).
# A 'push esi' at 0x7c93e8 shifts esp by -4 before the read at 0x7c93e9.
arg_reads=[]; arg_writes=[]; stack_ops=[]
for a,raw,mn,op,ln in BODY:
    for m in re.finditer(r'\[esp\s*([+-])\s*(0x[0-9a-fA-F]+|[0-9]+)\]',op):
        sign,val=m.group(1),m.group(2)
        off = int(val,16) if val.startswith('0x') else int(val)
        if sign=='-': off=-off
        stack_ops.append((a,off,mn,op))
    mm=re.search(r'\[esp\s*\+\s*(0x[0-9a-fA-F]+|[0-9]+)\]',op)
    if mm:
        off=int(mm.group(1),16) if mm.group(1).startswith('0x') else int(mm.group(1))
        # depth: 0x7c93e8 pushes esi (-4); after that esp+8 -> original esp+4
        # 'push esi' at 0x7c93e8 shifted esp by -4: 0x7c93e9 [esp+8] maps to entry [esp+4].
        depth_delta = -4 if a>0x7c93e8 else 0
        orig = off + depth_delta
        tag={0:'return_address',4:'arg1_ptr',8:'arg2'}.get(orig,'other')
        if mn in ('mov','cmp','test','push','pop','add','xor') and re.search(r'\besi\b|\beax\b',op):
            arg_reads.append((a,off,orig,tag,mn,op))
print('\n=== ARGUMENT_SLOT_MAP ===')
print('NOTE: 0x7c93e8 push esi shifts esp by -4; 0x7c93e9 [esp+8] == entry [esp+4] == single pointer arg.')
for x in stack_ops: print('STACK_REF', '0x%06x esp%+d %s %s'%x)
for x in arg_reads: print('ARG_READ', '0x%06x tsv_esp%+d entry_esp%+d %s %s %s'%x)
print('ARG_READ_COUNT',len(arg_reads),'ARG_SLOT_UNIQUE',sorted({x[2] for x in arg_reads}))

# ---------- direct calls / indirect calls in body ----------
print('\n=== CALLS_IN_BODY ===')
direct=[]
for a,raw,mn,op,ln in BODY:
    if mn=='call':
        if re.fullmatch(r'e8[0-9a-fA-F]{8}',raw):
            rel=struct.unpack('<i',bytes.fromhex(raw)[1:])[0]; tgt=a+5+rel
            direct.append((a,tgt))
            print('DIRECT_CALL 0x%06x -> 0x%06x  bytes=%s  corpus_calls_to_target=%d'%(a,tgt,raw,len(callers.get(tgt,[]))))
        else:
            import_name = iat.get(hx(op),'UNRESOLVED') if re.fullmatch(r'0x[0-9a-fA-F]+',op) else 'UNRESOLVED'
            print('INDIRECT_CALL 0x%06x -> %s  bytes=%s  iat_symbol=%s'%(a,op,raw,import_name))
print('DIRECT_CALL_COUNT',len(direct),'DIRECT_TARGETS',[hex(t) for _,t in direct])
print('INDIRECT_CALL_COUNT',sum(1 for x in BODY if x[2]=='call' and not re.fullmatch(r'e8[0-9a-fA-F]{8}',x[1])))

# ---------- callee prologue summary ----------
print('\n=== DIRECT_CALLEE_PROLOGUES (first 8 instructions each) ===')
for _,t in dict.fromkeys(direct):
    seq=insns.get(t)
    pr=[]
    a=t
    for _ in range(8):
        if a not in insns: break
        r,m,o,_l=insns[a]; pr.append('%06x:%s %s %s'%(a,r,m,o)); a+=len(r)//2
    print('0x%06x: %s'%(t,' | '.join(pr)))

# ---------- whole-T corpus callers ----------
print('\n=== WHOLE_T_CORPUS_DIRECT_CALLERS ===')
c93=callers.get(0x7c93e8,[])
print('CALLERS_OF_0x7c93e8',len(c93),'UNIQUE',len({c[0] for c in c93}))
print('CALLER_ADDRESSES',','.join('0x%06x'%c[0] for c in c93))
stub_addr_set={c[0] for c in c93}
print('IS_0x7c8b3d_A_CALLER', 0x7c8b3d in stub_addr_set)
print('IS_CALL_AT_0x7c8b41_A_CALLER (embedded in stub 0x7c8b3d)', 0x7c8b41 in stub_addr_set)
print('CALLERS_OF_0x7c8b3d',len(callers.get(0x7c8b3d,[])))
print('CALLERS_OF_0x7c9442',len(callers.get(0x7c9442,[])))
print('CALLERS_OF_FAKE_0x7c93e9',len(callers.get(0x7c93e9,[])))

# ---------- symbol lookups ----------
sym=json.load(open(SYM, encoding='utf-8'))
symhits={}
def walk(o,path=''):
    if isinstance(o,dict):
        for k,v in o.items(): walk(v,path+'/'+str(k))
    elif isinstance(o,list):
        for i,v in enumerate(o): walk(v,path+'[%d]'%i)
    elif isinstance(o,str):
        s=o.upper().lstrip('0X')
        for a in (0x7c93e8,0x7c8b3d,0x7c9442,0x7cd9f5,0x7cda56,0x7cf7bd,0x7cf7e8,0x7e127c):
            if ('%06x'%a).upper() in s: symhits.setdefault(a,[]).append(path+'='+o)
walk(sym)
print('\n=== SYMBOL_LOOKUPS ===')
print('symbol_file_classes',len(sym.get('classes',{})))
for a in (0x7c93e8,0x7c8b3d,0x7c9442,0x7cd9f5,0x7cda56,0x7cf7bd,0x7cf7e8,0x7e127c):
    print('SYM 0x%06x hits=%d %s'%(a,len(symhits.get(a,[])),symhits.get(a,[])[:3]))
print('IAT_RESOLUTION 0x7e127c =',iat.get(0x7e127c,'UNRESOLVED'))
print('IAT_NEIGHBORS',{hex(k):iat.get(k) for k in (0x7e1278,0x7e127c,0x7e1280)})

# ---------- comparisons ----------
print('\n=== COMPARISONS ===')
print('STUB_0x7c8b3d:')
for a,raw,mn,op,ln in STUB: print('0x%06x\t%s\t%s\t%s'%(a,raw,mn,op))
stub_raw=''.join(x[1] for x in STUB[:4])
print('STUB_RAW_FIRST4',stub_raw,'EXPECTED',STUB_EXPECT,'MATCH',stub_raw==STUB_EXPECT)
print('STUB_CALL_TARGET', [hex(t) for a,t in [(x[0],x[0]+5+struct.unpack('<i',bytes.fromhex(x[1])[1:])[0]) for x in STUB if x[2]=='call' and re.fullmatch(r'e8[0-9a-fA-F]{8}',x[1])]])
print('BRIDGE_0x7c9442:')
for a,raw,mn,op,ln in BRIDGE: print('0x%06x\t%s\t%s\t%s'%(a,raw,mn,op))
print('SHARED_DIRECT_TARGETS_BODY_vs_BRIDGE', sorted({hex(t) for _,t in direct} & {hex(x[0]+5+struct.unpack("<i",bytes.fromhex(x[1])[1:])[0]) for x in BRIDGE if x[2]=='call' and re.fullmatch(r'e8[0-9a-fA-F]{8}',x[1])}))

# ---------- controls / selfcheck ----------
pos_stub = stub_raw==STUB_EXPECT and any(t==0x7c93e8 for _,t in [(x[0],x[0]+5+struct.unpack('<i',bytes.fromhex(x[1])[1:])[0]) for x in STUB if re.fullmatch(r'e8[0-9a-fA-F]{8}',x[1])])
pos_call = 0x7c8b41 in stub_addr_set  # call site is inside the stub at 0x7c8b41
neg = len(callers.get(0x7c93e9,[]))==0
print('\n=== SELFCHECK ===')
print('CITED_ADDRESS_COUNT',len(cited))
print('PE_MISMATCH_COUNT',len(mismatch))
print('POS_CONTROL_STUB_BYTES_AND_TARGET',pos_stub)
print('POS_CONTROL_STUB_IS_CALLER',pos_call)
print('NEG_CONTROL_FAKE_7c93e9_ZERO_CALLERS',neg)
print('ARG_READ_COUNT',len(arg_reads),'DIRECT_CALL_COUNT',len(direct),'WHOLE_T_CALLERS',len(c93))
print('SELFCHECK_PASS',len(cited)>0 and len(mismatch)==0 and pos_stub and pos_call and neg)

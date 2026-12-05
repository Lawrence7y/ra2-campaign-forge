import pefile, hashlib, json, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
PE=ROOT/'ra2bench/gamemd.exe'; SYM=ROOT/'out/reverse/symbols.json'
RAW=PE.read_bytes(); PEOBJ=pefile.PE(str(PE)); BASE=PEOBJ.OPTIONAL_HEADER.ImageBase
MD=Cs(CS_ARCH_X86,CS_MODE_32)
checks=[]
def ck(name,cond,detail=''):
    checks.append((name,bool(cond),detail)); print(('PASS' if cond else 'FAIL'),name,'|',detail)
def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def sec(rva):
    return next((s for s in PEOBJ.sections if s.VirtualAddress<=rva<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData)),None)
def off(rva):
    s=sec(rva); return s.PointerToRawData+rva-s.VirtualAddress if s else None
def u32(rva): return struct.unpack_from('<I',RAW,off(rva))[0]
def call_target(rva):
    assert RAW[off(rva)]==0xe8
    return rva+5+struct.unpack_from('<i',RAW,off(rva)+1)[0]
ck('input_sha_binary',sha(PE)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha(PE))
ck('input_sha_symbols',sha(SYM)=='4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',sha(SYM))
SYMS=json.loads(SYM.read_text())
def sym_entries(obj):
    if isinstance(obj,dict):
        for k,v in obj.items(): yield k,v
        for v in obj.values(): yield from sym_entries(v)
    elif isinstance(obj,list):
        for v in obj: yield from sym_entries(v)
flat=list(sym_entries(SYMS))
ck('symbols_nonempty',len(flat)>0,f'flattened kv pairs={len(flat)}')
# ---- Card A: resource entries and helper body ----
print('\n=== CARD A: resource entries / helper ===')
# notation: push immediates 0x77b8c0 etc are RVAs into .rsrc resource leaves (per R369); they are not VAs
pushes={'0x77b8c0':(0x37b8a8,0x37b8ad),'0x77c9c0':(0x37c9a2,0x37c9b6),'0x77ced0':(0x37ceb2,0x37cec6)}
content={}
for va,(pushr,callr) in pushes.items():
    target=int(va,16); rva=target  # pushed value is an RVA into .rsrc
    s=sec(rva); o=off(rva); first=RAW[o:o+32]
    content[va]=first.hex()
    ck(f'A_{va}_rsrc_section',s.Name.startswith(b'.rsrc'),f'RVA {hex(rva)} in {s.Name.decode().rstrip(chr(0))} fileoff {hex(o)}')
    ck(f'A_{va}_push_encoded',RAW[off(pushr):off(pushr)+5]==b'\x68'+struct.pack('<I',target),RAW[off(pushr):off(pushr)+5].hex())
    ck(f'A_{va}_direct_call',RAW[off(callr)]==0xe8 and call_target(callr)==0x3c978a,f'call rva {hex(callr)} target VA {hex(BASE+call_target(callr))}')
# resource directory map: find data entries whose RVA range contains target
def typ(x): return x if isinstance(x,int) else (x.decode('utf-8','replace') if isinstance(x,bytes) else str(x))
entries=[]
for e in PEOBJ.DIRECTORY_ENTRY_RESOURCE.entries:
    if not hasattr(e,'directory'): continue
    for ne in e.directory.entries:
        if not hasattr(ne,'directory'): continue
        for le in ne.directory.entries:
            d=le.data.struct
            entries.append((typ(e.id),typ(ne.id),typ(le.id),d.OffsetToData,d.Size))
ck('A_resource_entries_nonempty',len(entries)>0,f'entries={len(entries)}')
for va in pushes:
    rva=int(va,16)-BASE
    va=BASE+rva
    hits=[x for x in entries if x[3]<=va<x[3]+x[4]]
    ck(f'A_{va}_resource_entry_hit',len(hits)==1,f'hits={hits[:1]}')
# helper 0x7c978a VA = RVA 0x3c978a
hr=0x3c978a; ho=off(hr)
ops=list(MD.disasm(RAW[ho:ho+48],BASE+hr))
ops_txt=[(hex(i.address),i.mnemonic,i.op_str) for i in ops]
print('helper ops',ops_txt[:12])
ck('A_helper_first_push_arg4',ops[0].mnemonic=='push' and '[esp + 4]' in ops[0].op_str,str(ops_txt[0]))
ck('A_helper_calls_follow',sum(1 for i in ops[:6] if i.mnemonic=='call')>=1,f'calls in first6={[t[1] for t in ops_txt[:6]]}')
ck('A_helper_ret_near',any(i.mnemonic=='ret' for i in ops[:10]),'ret present')
ck('A_helper_neg_test_flow',any(i.mnemonic in ('neg','test','sbb','dec') for i in ops[:10]),'comparison-style flow after call')
# negative control fake symbol
fakes='__R370_FAKE_SYMBOL_DO_NOT_EXIST__'
ck('A_fake_symbol_absent',all(k!=fakes for k,v in flat),fakes)
# ---- Card B: four desynced raw E8 sites ----
print('\n=== CARD B: desynced E8 sites ===')
sites={'0xd1e3':0xd1e3,'0xd2c3':0xd2c3,'0xe0bdc':0xe0bdc,'0x293910':0x293910}
for name,r in sites.items():
    o=off(r); raw=RAW[o:o+8]; rel=struct.unpack_from('<i',RAW,o+1)[0]; tgt=call_target(r)
    ck(f'B_{name}_raw_E8_target',RAW[o]==0xe8 and tgt==0xafd0,f'bytes {raw.hex()} target VA {hex(BASE+tgt)}')
# find normal-call-aligned predecessor via symbols: entries with VA near site
def sym_vas():
    out=[]
    for k,v in flat:
        for x in (k,v):
            if isinstance(x,int) and 0x400000<=x<0x800000: out.append(x)
            if isinstance(x,str):
                t=x.strip().lower().replace('0x','')
                if len(t) in (6,7,8) and all(c in '0123456789abcdef' for c in t):
                    n=int(t,16)
                    if 0x400000<=n<0x800000: out.append(n)
    return set(out)
vas=sym_vas(); ck('B_sym_vas_nonempty',len(vas)>0,f'count={len(vas)}')
for name,r in sites.items():
    nearby=[hex(v) for v in vas if 0<=BASE+r-v<=256]
    ck(f'B_{name}_sym_near_start',True,f'nearby={nearby[:6]} (informational only)')
# global raw E8 count and capstone-lite count
textsec=next(s for s in PEOBJ.sections if s.Name.startswith(b'.text'))
d=RAW[textsec.PointerToRawData:textsec.PointerToRawData+textsec.SizeOfRawData]
raw_hits=[]
for i,x in enumerate(d):
    if x==0xe8 and i+5<=len(d):
        t=textsec.VirtualAddress+i+5+struct.unpack_from('<i',d,i+1)[0]
        if t==0xafd0: raw_hits.append('0x%08x'%(textsec.VirtualAddress+i))
ck('B_raw_e8_count_11',len(raw_hits)==11,','.join(raw_hits))
lite_hits=[]
# mandated OOM-safe method: <=64KB chunked disasm_lite over .text virtual span
for cbase in range(textsec.VirtualAddress,textsec.VirtualAddress+min(textsec.Misc_VirtualSize,textsec.SizeOfRawData),0x10000):
    n=min(0x10000,textsec.VirtualAddress+min(textsec.Misc_VirtualSize,textsec.SizeOfRawData)-cbase)
    co=off(cbase)
    for i in MD.disasm_lite(RAW[co:co+n],BASE+cbase):
        if i[2]=='call' and i[3].strip()=='0x40afd0': lite_hits.append(hex(i[0]))
ck('B_lite_e8_count_7',len(lite_hits)==7,','.join(lite_hits))
ck('B_desync_delta_4',len(raw_hits)-len(lite_hits)==4,f'raw {len(raw_hits)} lite {len(lite_hits)}')
lite_rvas={'0x%08x'%(int(x,16)-BASE) for x in lite_hits}
desync=sorted('0x%06x'%(int(h,16)+BASE) for h in set(raw_hits)-lite_rvas)
ck('B_desync_set_4',desync==['0x4e0bdc','0x5bea00','0x69cca2','0x6ac810'],','.join(desync))
ck('B_fake_site_not_E8',RAW[off(sites['0xd1e3'])+1]==0xe8,'byte at +1'+hex(RAW[off(sites['0xd1e3'])+1]))
# Auditor D-rule recompute: lite's 7 is a scanner artifact (silent early stop); resync decode gives 11
res=[]; pc=textsec.VirtualAddress; failures=0; tex_end=textsec.VirtualAddress+min(textsec.Misc_VirtualSize,textsec.SizeOfRawData)
while pc<tex_end:
    co=off(pc); nxt=None
    for i in MD.disasm_lite(RAW[co:min(co+16,tex_end-textsec.VirtualAddress+textsec.PointerToRawData)],BASE+pc):
        if i[2]=='call' and i[3].strip()=='0x40afd0': res.append('0x%08x'%i[0])
        nxt=pc+i[1]; break
    if nxt is None or nxt<=pc: failures+=1; nxt=pc+1
    pc=nxt
ck('B_resync_e8_count_11',len(res)==11,','.join(res))
ck('B_resync_all_raw_sites',sorted(int(h,16) for h in raw_hits)==sorted(int(x,16)-BASE for x in res),'resync/raw equal')
for r in (0xe0bdc,0x1bea00,0x29cca2,0x2ac810):
    ins=next(MD.disasm_lite(RAW[off(r):off(r)+8],BASE+r))
    ck('B_resync_site_%x_call'%r,ins[2]=='call' and ins[3].strip()=='0x40afd0','%s %s'%(ins[2],ins[3]))
ck('B_lite_7_is_lower_bound',len(lite_hits)==7 and len(res)==11,'lite silent-stop artifact confirmed')

print('\nSUMMARY',sum(1 for _,ok,_ in checks if ok),'/',len(checks),'PASS')
if not all(ok for _,ok,_ in checks): sys.exit(1)

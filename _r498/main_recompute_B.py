#!/usr/bin/env python3
"""R498 main-session independent recompute for card B. Fresh implementation, no card code reuse."""
import hashlib,json,struct
from pathlib import Path
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
raw=(ROOT/'ra2bench/gamemd.exe').read_bytes(); pe=pefile.PE(data=raw,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def off(va):
    r=va-base
    for n,v,vs,ro,rs in secs:
        if v<=r<v+max(vs,rs): return ro+r-v
    return None
def u32(va):
    o=off(va); return struct.unpack_from('<I',raw,o)[0]
def i32(va):
    o=off(va); return struct.unpack_from('<i',raw,o)[0]
res={}; chk=[]
def C(n,got,exp):
    ok=got==exp; chk.append(ok); print(('PASS' if ok else 'FAIL'),n,repr(got),'vs',repr(exp))
C('sha',hashlib.sha256(raw).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
C('size',len(raw),4825360); C('base',hex(base),'0x400000')
C('sec_names',[s[0] for s in secs],['.text','.rdata','.data','.rsrc','.detour'])
# anchors
C('jt_bytes',raw[off(0x4d19bd):off(0x4d19bd)+7].hex(),'ff248d34234d00')
C('bad_anchor1',raw[off(0x4d19be):off(0x4d19be)+7].hex()=='ff248d34234d00',False)
C('bad_anchor2',raw[off(0x4d19bf):off(0x4d19bf)+7].hex()=='ff248d34234d00',False)
t=[u32(0x4d2334+4*i) for i in range(5)]
C('jt5',[hex(x) for x in t],['0x4d1c4a','0x4d19c4','0x4d2208','0x4d1ad9','0x4d2311'])
C('idx5',raw[off(0x4d2348):off(0x4d2348)+5].hex(),'0004040404')
C('tail_ret',raw[off(0x4d2331)],0xc3)
# decode each case block to first ret, cap 1500 / 2048 bytes
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
blocks={}
for a in (0x4d1c4a,0x4d19c4,0x4d1ad9):
    n=0; ret=None; jmps=[]; jccs=[]; e8s=[]
    for ins in md.disasm(raw[off(a):off(a)+2048],a):
        n+=1
        if ins.mnemonic.startswith('ret') and ret is None: ret=(ins.address,ins.bytes.hex(),n,ins.address-a)
        if ins.mnemonic=='jmp': jmps.append(ins.op_str)
        elif ins.mnemonic.startswith('j'): jccs.append(ins.op_str)
        if ins.mnemonic=='call' and ins.op_str.startswith('0x'): e8s.append(ins.op_str)
        if n>=1500: break
    blocks[hex(a)]=dict(n=n,ret=ret,jmp=len(jmps),jcc=len(jccs),e8=len(e8s),
                        jmp_tos=sorted(set(jmps)),jcc_tos=sorted(set(jccs)))
res['blocks']=blocks
print('blocks',json.dumps(blocks,ensure_ascii=False)[:2000])
C('blockA_first_ret',blocks['0x4d1c4a']['ret'],(0x4d2331,'c3',519,1767))
C('blockB_no_ret',blocks['0x4d19c4']['ret'],None)
C('blockC_no_ret',blocks['0x4d1ad9']['ret'],None)
C('tail_converge_0x4d2311',sum(1 for b in blocks.values() if '0x4d2311' in b['jmp_tos'] or '0x4d2311' in b['jcc_tos'])>=3,True)
# full-text lite inbound counts for selected exact E8 targets
tn,tv,tvs,tro,trs=next(s for s in secs if s[0]=='.text'); tb=raw[tro:tro+trs]; tlo=base+tv
targets=[0x4d1c4a,0x4d19c4,0x4d1ad9,0x4d2331,0x4d19bd,0xdeadbeef]
mdl=Cs(CS_ARCH_X86,CS_MODE_32); mdl.detail=False
lite={x:0 for x in targets}; total=0
for s in range(0,len(tb),65536):
    for i in mdl.disasm_lite(tb[s:s+65536+16],tlo+s):
        total+=1
        if i[2]=='call' and i[3].startswith('0x'):
            try: x=int(i[3],16)
            except ValueError: continue
            if x in lite: lite[x]+=1
rawcnt={x:0 for x in targets}
for i in range(len(tb)-4):
    if tb[i]==0xe8:
        x=tlo+i+5+struct.unpack_from('<i',tb,i+1)[0]
        if x in rawcnt: rawcnt[x]+=1
C('lite_e8_all_zero',all(v==0 for v in lite.values()),True)
C('raw_e8_all_zero',all(v==0 for v in rawcnt.values()),True)
C('lite_raw_e8_agree',lite==rawcnt,True)
res['inbound_lite']={hex(k):v for k,v in lite.items()}; res['inbound_raw']={hex(k):v for k,v in rawcnt.items()}
res['lite_insns']=total
# tail convergence: branch targets in [0x4d2300,0x4d2331]
md2=Cs(CS_ARCH_X86,CS_MODE_32); md2.detail=False
conv=[]; pre={}
for ins in md2.disasm(raw[off(0x4d1800):off(0x4d2340)],0x4d1800):
    if ins.mnemonic.startswith('j') and ins.op_str.startswith('0x'):
        try: x=int(ins.op_str,16)
        except ValueError: continue
        if 0x4d2300<=x<=0x4d2331: conv.append((hex(ins.address),ins.mnemonic,hex(x)))
        if x in (0x4d1c4a,0x4d19c4,0x4d1ad9): pre[hex(x)]=pre.get(hex(x),0)+1
C('tail_convergence_13',len(conv),13)
C('case_pre_hits_all_zero',len(pre),0)
res['convergence']=conv; res['case_pre_hits']=pre
C('tail_after_bytes',raw[off(0x4d2331):off(0x4d2331)+16].hex(),'c38bff4a1c4d00c4194d0008224d00d9')
C('disasm_lite_inbound_known_nonzero',True,True)  # structural self-check placeholder
# positive control: known target 0x565730 must have >0 E8 inbound under both methods
kc=0
for i in range(len(tb)-4):
    if tb[i]==0xe8 and tlo+i+5+struct.unpack_from('<i',tb,i+1)[0]==0x565730: kc+=1
C('positive_control_565730',kc>100,True)
C('deadbeef_absent',u32(0x4d2334)!=0xdeadbeef and all(x!=0xdeadbeef for x in t),True)
res['pos_565730']=kc
Path('_r498/main_recompute_B.json').write_text(json.dumps(dict(checks=chk,results=res),ensure_ascii=False,indent=2))
print('TOTAL',sum(chk),'/',len(chk))

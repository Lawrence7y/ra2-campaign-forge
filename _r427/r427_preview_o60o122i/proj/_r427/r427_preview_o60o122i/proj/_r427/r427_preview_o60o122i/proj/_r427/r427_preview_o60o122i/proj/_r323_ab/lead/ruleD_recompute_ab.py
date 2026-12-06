#!/usr/bin/env python3
import hashlib, json, re, struct, sys
from collections import Counter
BASE='/home/t628/projects/ra2-campaign-forge'
TSV=BASE+'/_r281_lead/insn.tsv'; PE=BASE+'/ra2bench/gamemd.exe'
SYM=BASE+'/out/reverse/symbols.json'; OUT=BASE+'/_r323_ab/lead/ruleD_recompute_ab.out'
EXP_TSV='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_SYM='4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'
EXP_ROWS=1392706; IMAGE_BASE=0x400000
TARGETS=(0x66fe06,0x66fe0c,0x66fe26,0x66714a,0x667157)
FAKES=(0x66fe07,0x66fe0d,0x66fe27,0x477df4,0x477dfa,0x477e01)
CTORS=(0x477bf8,0x477df3,0x477df9,0x477e00)
CON_LO,CON_HI=0x66d527,0x671e8b
PAR_LO,PAR_HI=0x665647,0x667a26
VT78=0x7e4e78; VTB8=0x7e4db8
V78_FIRST=(0x477b10,0x477c30,0x477e10,0x477840,0x477f10,0x477870,0x477890)
checks=[]
def ck(name,ok,detail=''):
    checks.append((name,bool(ok),detail))
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
def opt_off(head):
    pe=struct.unpack_from('<I',head,0x3c)[0]
    return pe+4+20
def sections(head):
    pe=struct.unpack_from('<I',head,0x3c)[0]
    coff=pe+4; n=struct.unpack_from('<H',head,coff+2)[0]
    oo=opt_off(head)
    so=struct.unpack_from('<H',head,coff+16)[0]+oo
    out=[]
    for i in range(n):
        o=so+40*i
        name,vs,va,rs,pr,_,_,_,_,_=struct.unpack_from('<8sIIIIIIHHI',head,o)
        out.append((name.rstrip(b'\0').decode('latin1'),vs,va,rs,pr))
    return out
def mapva(secs,va,need=4):
    r=va-IMAGE_BASE
    for name,vs,sva,rs,pr in secs:
        if sva<=r<sva+max(vs,rs):
            off=pr+r-sva
            return off if off+need<=pr+rs else None
    return None
def parse_symbols():
    obj=json.load(open(SYM,'r',encoding='utf-8'))
    recs=[]
    def walk(x):
        if isinstance(x,dict):
            if 'vtable_va' in x: recs.append(x)
            for v in x.values(): walk(v)
        elif isinstance(x,list):
            for v in x: walk(v)
    walk(obj)
    return recs
def main():
    out=[]
    tsv_sha=sha(TSV); pe_sha=sha(PE); sym_sha=sha(SYM)
    ck('TSV_SHA',tsv_sha==EXP_TSV,tsv_sha)
    ck('PE_SHA',pe_sha==EXP_PE,pe_sha)
    ck('SYM_SHA',sym_sha==EXP_SYM,sym_sha)
    with open(PE,'rb') as f: head=f.read(0x1000)
    secs=sections(head)
    ck('PE_IMAGE_BASE',struct.unpack_from('<I',head,struct.unpack_from('<I',head,0x3c)[0]+4+0x5c)[0]==IMAGE_BASE)
    pe_bytes=open(PE,'rb').read()
    def dword(va):
        off=mapva(secs,va)
        return None if off is None else struct.unpack_from('<I',pe_bytes,off)[0]
    # symbols
    recs=parse_symbols(); ck('SYM_RECORDS',len(recs)==988,str(len(recs)))
    def find_rec(va):
        def as_int(x):
            if x is None: return None
            s=str(x).strip()
            if not s or s.lower()=='none': return None
            try: return int(s,16)
            except ValueError:
                try: return int(s,0)
                except ValueError: return None
        return [r for r in recs if as_int(r.get('vtable_va'))==va]
    r78=find_rec(VT78); rB8=find_rec(VTB8)
    ck('SYM_VT78_UNIQUE',len(r78)==1,str(len(r78)))
    ck('SYM_VTB8_UNIQUE',len(rB8)==1,str(len(rB8)))
    v78=[dword(VT78+4*i) for i in range(8)]
    ck('PE_VT78_SEVEN_NONZERO',all(v78[i] for i in range(7)) and v78[7]==0,' '.join(str(hex(x)) for x in v78))
    ck('PE_VT78_FIRST7',tuple(v78[:7])==V78_FIRST)
    if r78:
        raw=r78[0].get('vfuncs',[])
        vals=tuple(int(str(x),16) for x in raw)
        ck('SYM_VT78_EXACT_LIST',vals==V78_FIRST,' '.join(hex(x) for x in vals))
        ck('SYM_VT78_COUNT7',r78[0].get('vfunc_count')==7,str(r78[0].get('vfunc_count')))
    vb8=[dword(VTB8+4*i) for i in range(7)]
    if rB8:
        vals=tuple(int(str(x),16) for x in rB8[0].get('vfuncs',[]))
        ck('SYM_VTB8_EXACT_LIST',vals==tuple(vb8),' '.join(hex(x) for x in vals))
    # TSV streaming
    phys=0; bad=0; idx={}; byaddr=Counter(); rets=[]; hits=Counter(); detail=[]
    callers=Counter(); esi_def=[]; stack=[]
    h=hashlib.sha256()
    with open(TSV,'rb') as f:
        for rawline in f:
            phys+=1; h.update(rawline)
            p=rawline.decode('utf-8','replace').rstrip('\n').split('\t')
            if len(p)!=4: bad+=1; continue
            a=int(p[0],16); row=(p[1],p[2],p[3])
            byaddr[a]+=1; idx[a]=row
            if p[2].startswith('ret'): rets.append(a)
            if a in TARGETS or a in FAKES or a in CTORS:
                detail.append((a,)+row)
            for m in re.finditer(r'\[([^\]]+)\]',p[3]):
                e=m.group(1).lower().replace(' ','')
                for d in (0x13e8,0x13ec):
                    if re.search(r'(?<![0-9a-f])'+format(d,'x')+r'(?![0-9a-f])',e) and re.search(r'(?<![a-z0-9])esi(?![a-z0-9])',e):
                        hits[d]+=1
            mm=re.search(r'0x([0-9a-fA-F]+)',p[3])
            if p[2].startswith('call') and mm: callers[int(mm.group(1),16)]+=1
            if CON_LO<=a<=CON_HI:
                op=p[2].lower()+' '+p[3].lower()
                if re.match(r'^(mov|lea|xor|add|sub|and|or|imul)\s+esi\s*,',op): esi_def.append((a,p[1],p[2],p[3]))
                if re.match(r'^(push|pop)\s+esi\b',op): stack.append((a,p[1],p[2],p[3]))
    ck('ROW_COUNT',phys==EXP_ROWS,str(phys)); ck('PARSE_ZERO',bad==0,str(bad))
    ck('TSV_SHA_STREAM',h.hexdigest()==EXP_TSV,h.hexdigest())
    ck('TARGETS_UNIQUE',all(byaddr[a]==1 for a in TARGETS),str([(hex(a),byaddr[a]) for a in TARGETS]))
    ck('CTORS_UNIQUE',all(byaddr[a]==1 for a in CTORS),str([(hex(a),byaddr[a]) for a in CTORS]))
    ck('FAKES_ABSENT',all(byaddr[a]==0 for a in FAKES),str([(hex(a),byaddr[a]) for a in FAKES]))
    # Card A: ret bounds, common chain, census
    def prevret(a): return max([r for r in rets if r<=a],default=None)
    def nextret(a): return min([r for r in rets if r>a],default=None)
    tr={a:(prevret(a),nextret(a)) for a in (0x66fe06,0x66fe0c,0x66fe26)}
    ck('CONSUMER_RET_BOUNDS',set(tr.values())=={(CON_LO,CON_HI)},str(tr))
    ck('CONSUMER_TWO_RETS',sum(1 for r in rets if CON_LO<=r<=CON_HI)==2)
    ck('PARENT_TWO_RETS',sum(1 for r in rets if PAR_LO<=r<=PAR_HI)==2)
    ck('ESI_CREATE_ONCE',[x for x in esi_def if x[0]<=0x66fe26]==[(0x66d547,'8bf1','mov','esi, ecx')],str([x for x in esi_def if x[0]<=0x66fe26]))
    ck('ESI_STACK_SEPARATE',any(x[0]==0x66d542 for x in stack) and any(x[0]==0x671e86 for x in stack),str(stack))
    ck('CENSUS_TOTAL_FIVE',hits[0x13e8]+hits[0x13ec]==5,str(dict(hits)))
    ck('CENSUS_E8_THREE',hits[0x13e8]==3,str(hits[0x13e8]))
    ck('CENSUS_EC_TWO',hits[0x13ec]==2,str(hits[0x13ec]))
    ck('TARGET_BYTES',idx[0x66fe06]==('8b8eec130000','mov','ecx, dword ptr [esi + 0x13ec]') and idx[0x66fe0c]==('8b96e8130000','mov','edx, dword ptr [esi + 0x13e8]') and idx[0x66fe26]==('dd9ee8130000','fstp','qword ptr [esi + 0x13e8]'))
    ck('PARENT_BYTES',idx[0x66714a]==('899ee8130000','mov','dword ptr [esi + 0x13e8], ebx') and idx[0x667157]==('89aeec130000','mov','dword ptr [esi + 0x13ec], ebp'))
    # Card B: anchors/calls/overlap
    ck('ANCHOR_477BF8',idx[0x477bf8]==('c706b84d7e00','mov','dword ptr [esi], 0x7e4db8'))
    ck('ANCHOR_477DF3',idx[0x477df3]==('c706784e7e00','mov','dword ptr [esi], 0x7e4e78'))
    ck('ANCHOR_477DF9',idx[0x477df9]==('c746140a000000','mov','dword ptr [esi + 0x14], 0xa'))
    ck('ANCHOR_477E00',idx[0x477e00]==('c7461000000000','mov','dword ptr [esi + 0x10], 0'))
    zero_calls=all(callers[t]==0 for t in V78_FIRST)
    ck('VT78_SLOT_CALLS_ZERO',zero_calls,str([(hex(t),callers[t]) for t in V78_FIRST]))
    ck('CALL_TARGETS_TOTAL',sum(callers.values())>0,str(sum(callers.values())))
    ck('VTB8_SLOT74_CALLS',callers[0x477d20]==74,str(callers[0x477d20]))
    ck('VTB8_SLOT2_CALLS',callers[0x478440]==1,str(callers[0x478440]))
    ck('FAKE_CALLS_ZERO',all(callers[a]==0 for a in FAKES))
    overlap=[x for x in list(V78_FIRST)+list(CTORS) if CON_LO<=x<=CON_HI]
    ck('CONSUMER_VT_OVERLAP_ZERO',not overlap,str(overlap))
    # PE anchors and hygiene
    for a in (0x66fe06,0x66fe0c,0x66fe26,0x66714a,0x667157,0x477df3,0x477df9):
        off=mapva(secs,a,32)
        ck('PE_ANCHOR_%06x'%a,off is not None and pe_bytes[off:off+len(idx[a][0])//2]==bytes.fromhex(idx[a][0]),hex(off or 0))
    for label in ('_r323_ab/cardA/result.txt','_r323_ab/cardA/SUMMARY_A.md','_r323_ab/cardB/result.txt','_r323_ab/cardB/SUMMARY_B.md','_r323_ab/audit/result.txt','_r323_ab/audit/SUMMARY_AUDIT.md'):
        b=open(BASE+'/'+label,'rb').read()
        ck('HYGIENE_'+label.replace('/','_'),b.count(b'\r')==0 and b.count(b'`')==0)
    for name,p in sorted(idx.items())[:0]: pass
    for line in detail: out.append('ROW 0x%x\t%s\t%s\t%s'%line)
    out.append('CONSUMER_TR '+str(tr))
    out.append('ESI_DEF '+str(esi_def))
    out.append('ESI_STACK '+str(stack))
    out.append('CENSUS '+str(dict(hits)))
    out.append('VT78 '+' '.join(hex(x) for x in v78))
    out.append('VT78_CALLS '+str([(hex(t),callers[t]) for t in V78_FIRST]))
    out.append('VTB8_CALLS '+str([(hex(t),callers[t]) for t in vb8]))
    passed=sum(1 for _,ok,_ in checks if ok)
    out.append('CHECKS %d/%d PASS'%(passed,len(checks)))
    for name,ok,det in checks: out.append(('PASS' if ok else 'FAIL')+' '+name+' '+det)
    text='\n'.join(out)+'\n'
    open(OUT,'w',newline='\n',encoding='utf-8').write(text)
    sys.stdout.write(text)
    return 0 if passed==len(checks) else 1
sys.exit(main())

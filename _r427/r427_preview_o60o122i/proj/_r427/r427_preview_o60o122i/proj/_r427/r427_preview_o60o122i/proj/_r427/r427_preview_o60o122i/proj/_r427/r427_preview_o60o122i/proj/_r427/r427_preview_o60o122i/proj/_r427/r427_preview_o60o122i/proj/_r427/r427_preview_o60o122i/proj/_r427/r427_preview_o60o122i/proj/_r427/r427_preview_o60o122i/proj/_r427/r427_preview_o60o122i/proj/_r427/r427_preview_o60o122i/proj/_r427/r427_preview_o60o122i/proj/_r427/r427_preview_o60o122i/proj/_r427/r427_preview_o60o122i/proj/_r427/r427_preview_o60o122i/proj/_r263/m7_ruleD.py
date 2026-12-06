import re,json,struct,pefile,sys
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def rdva(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs):
            o=pr+(va-rva); return data[o:o+n]
def U(va): return struct.unpack('<I',rdva(va,4))[0]
LO,HI=0xabefc0,0xabf018
linepat=re.compile(r'^\s+([0-9a-f]{5,8}):\t([0-9a-f ]+)\t(.*)$')
contpat=re.compile(r'^\s+([0-9a-f]{5,8}):\t([0-9a-f ]+)\s*$')
immre=re.compile(r'0x([0-9a-f]{4,8})\b')
regload_re=re.compile(r'^(mov|lea)\s+(e[a-z]{2}),(0x[0-9a-f]+)$')
census={}; ninsn=0; regloads=[]; ecx_this=0
VTS={0x7edf38:0,0x7e1b04:0,0x7e1b0c:0,0x7edf40:0}
vts_ment={k:[] for k in VTS}
prev=None
for ln in open('/tmp/text_r262_a.txt','r',errors='replace'):
    m=linepat.match(ln)
    if m:
        if prev is not None: txt_all=prev
        va=int(m.group(1),16); txt=m.group(3).strip(); ninsn+=1
        # slot census
        dst,src=(txt.split(',',1)+[''])[:2] if ',' in txt else (txt,'')
        for part,kind in ((dst,'W'),(src,'R')):
            for mm in immre.finditer(part):
                v=int(mm.group(1),16)
                if LO<=v<=HI:
                    e=census.setdefault('%08x'%v,{'W':set(),'R':set()})
                    e[kind].add('%08x'%va)
        mg=regload_re.match(txt)
        if mg:
            v=int(mg.group(3),16)
            if LO<=v<=HI: regloads.append(('%08x'%va,txt))
        if txt.startswith('mov ecx,0x'):
            try:
                v=int(txt.split(',')[1],16)
                if LO<=v<=HI: ecx_this+=1
            except ValueError: pass
        for k in VTS:
            if ('0x%08x'%k) in txt: vts_ment[k].append(('%08x'%va,txt))
        continue
    c=contpat.match(ln)
    if c:
        # continuation belongs to previous instruction: bytes only, no new operands
        continue
print('insns',ninsn)
out={k:{'n':len(v['W'])+len(v['R']),'W':sorted(v['W']),'R':sorted(v['R'])} for k,v in census.items()}
print('slots=%d total_refs=%d'%(len(out),sum(x['n'] for x in out.values())))
for k in sorted(out): print('  %s n=%2d W=%s R=%s'%(k,out[k]['n'],out[k]['W'],out[k]['R']))
print('regloads into window:',regloads)
print('ecx<-window(this) sites:',ecx_this)
for k in sorted(VTS): print('mention %08x x%d  first5=%s'%(k,len(vts_ment[k]),vts_ment[k][:5]))
json.dump({'slots':out,'regloads':regloads,'ecx_this':ecx_this,
           'vts_ment':{'%08x'%k:[[a,t] for a,t in v] for k,v in vts_ment.items()}},open('_r263/m7_ruleD.json','w'),indent=1)
print('WROTE')

import json, re, random, hashlib, subprocess, time
from pathlib import Path
from collections import Counter
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
SRC=ROOT/'_r260_r17/m2_abs_sites.json'; EXE=ROOT/'ra2bench/gamemd.exe'
SYM=ROOT/'out/reverse/symbols.json'
OUTD=ROOT/'_r260_r17/exec'; OUTJ=OUTD/'B_absread.json'; OUTT=OUTD/'B_absread.txt'
OUTD.mkdir(parents=True,exist_ok=True); t0=time.time()
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20), b''): h.update(b)
    return h.hexdigest()
data=json.loads(SRC.read_text())
targets=sorted(set(x[1] for x in data))
assert len(targets)==177,('dedup',len(targets))
import pefile
pe=pefile.PE(str(EXE),fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase; text=dsec=None
for s in pe.sections:
    n=s.Name.decode('latin1').rstrip('\x00').lower()
    if n=='.text': text=(IB+s.VirtualAddress,s.Misc_VirtualSize)
    if n=='.data': dsec=(IB+s.VirtualAddress,s.Misc_VirtualSize)
assert text and dsec and all(dsec[0]<=t<dsec[0]+dsec[1] for t in targets)
rnd=random.Random(20261130); rset=set(); rtargets=[]
while len(rtargets)<177:
    a=dsec[0]+4*rnd.randrange(dsec[1]//4)
    if a not in rset: rset.add(a); rtargets.append(a)
rtargets=sorted(rtargets)
sym=json.loads(SYM.read_text())
funcs=set()
for info in sym['classes'].values():
    for va in info.get('vfuncs',[]):
        a=int(va,16)
        if text[0]<=a<text[0]+text[1]: funcs.add(a)
assert len(funcs)>100,('vfunc entries',len(funcs))
ALIASES={'eax':{'eax','ax','al','ah'},'ebx':{'ebx','bx','bl','bh'},
         'ecx':{'ecx','cx','cl','ch'},'edx':{'edx','dx','dl','dh'},
         'esi':{'esi','si'},'edi':{'edi','di'},'ebp':{'ebp','bp'},'esp':{'esp','sp'}}
P={a:p for p,al in ALIASES.items() for a in al}
READONLY={'cmp','test','push','nop','ret','retn','call','jmp','int','int3','leave','ud2','hlt','clc','stc','cld','std','wait','cdq','cwde','movsx','movzx'}
def written_regs(s):
    m=re.match(r'^\s*([a-z][a-z0-9.]*)\s*(.*)$',s,re.I)
    if not m: return set()
    mn=m.group(1).lower(); rest=m.group(2)
    if mn.startswith('j') or mn in READONLY: return set()
    ops=[x.strip().lower() for x in rest.split(',')] if rest.strip() else []
    out=set()
    if ops:
        p=P.get(ops[0])
        if p: out.add(p)
    if mn in ('mul','div','idiv'): out|={'eax','edx'}
    if mn=='xchg' and len(ops)>1:
        p=P.get(ops[1])
        if p: out.add(p)
    return out
def parse_mem(inside):
    sp=inside.strip().lower().replace(' ','')
    m=re.match(r'^([a-z]{3})\+(0x[0-9a-f]+|\d+)$',sp)
    if m: return m.group(1),int(m.group(2),0)
    m=re.match(r'^([a-z]{3})-(0x[0-9a-f]+|\d+)$',sp)
    if m: return m.group(1),-int(m.group(2),0)
    m=re.match(r'^([a-z]{3})$',sp)
    if m: return m.group(1),0
    return None,None
RE_ABS=re.compile(r'\bds:(?:0x)?([0-9a-fA-F]{1,8})\b')
RE_AMOV=re.compile(r'^\s*mov\s+([^,]+?)\s*,\s*DWORD PTR\s+ds:(?:0x)?([0-9a-fA-F]{1,8})\b',re.I)
RE_B=re.compile(r'^\s*mov\s+DWORD PTR\s*\[([^\]]+)\]\s*,\s*(.+)$',re.I)
RE_C=re.compile(r'^\s*(call|jmp)\s+(?:near\s+)?DWORD PTR\s*\[([^\]]+)\]\s*$',re.I)
class Tracker:
    def __init__(self,targets,name,funcs):
        self.targets=set(targets); self.name=name
        self.counts={t:Counter() for t in targets}
        self.sites_strict=[]; self.sites_relax=[]
        self.os={}; self.ol={}; self.func=None; self.epoch=0
        self.funcs=funcs; self.boundary_hits=0
    def boundary(self,addr):
        if addr in self.funcs:
            self.func=addr; self.boundary_hits+=1; self.os.clear(); self.ol.clear()
    def instr(self,addr,text):
        for r in written_regs(text): self.os.pop(r,None); self.ol.pop(r,None)
        ma=RE_AMOV.match(text)
        amov=(ma is not None and P.get(ma.group(1).strip().lower()) is not None and int(ma.group(2),16) in self.targets)
        for h in RE_ABS.findall(text):
            a=int(h,16)
            if a not in self.targets: continue
            if amov and a==int(ma.group(2),16):
                r=P[ma.group(1).strip().lower()]
                self.counts[a]['a']+=1
                self.os[r]=(a,addr,self.epoch,self.func); self.ol[r]=(a,addr,self.epoch,self.func)
            else:
                self.counts[a]['d']+=1
        mb=RE_B.match(text)
        if mb:
            base,disp=parse_mem(mb.group(1)); src=mb.group(2).strip().lower()
            if base and base in self.ol:
                self.counts[self.ol[base][0]]['b']+=1
        mc=RE_C.match(text)
        if mc:
            base,disp=parse_mem(mc.group(2))
            if base:
                o=self.ol.get(base)
                if o:
                    self.counts[o[0]]['c']+=1
                    self.sites_relax.append((o[0],addr,disp,o[1],self.func))
                s=self.os.get(base)
                if s and s[2]==self.epoch and s[3]==self.func:
                    self.sites_strict.append((s[0],addr,disp,s[1],self.func))
        if re.match(r'^\s*call\b',text,re.I):
            self.epoch+=1; self.os.clear()
    def summary(self):
        tot=Counter()
        for c in self.counts.values(): tot.update(c)
        return {'class_counts_total':{k:tot[k] for k in 'abcd'},
                'slots_any_ref':sum(1 for c in self.counts.values() if sum(c.values())>0),
                'strict_sites':len(self.sites_strict),'relaxed_sites':len(self.sites_relax),
                'strict_slots':len(set(s[0] for s in self.sites_strict)),
                'relaxed_slots':len(set(s[0] for s in self.sites_relax))}
def mk(items,targets,funcs):
    t=Tracker(targets,'selftest',funcs)
    for item in items:
        if item[0]=='L': t.func=item[1]; t.os.clear(); t.ol.clear()
        else: t.instr(item[1],item[2])
    return t
TS={0x87f5d8,0x87f5f0,0x87f658}
TF={0x401000,0x401100,0x402000,0x402100,0x402200,0x402300,0x402400}
p1=mk([('L',0x401000),('I',0x401000,'mov eax,DWORD PTR ds:0x87f5d8'),('I',0x401004,'call DWORD PTR [eax+0x4]')],TS,TF)
assert p1.counts[0x87f5d8]['a']==1 and any(s==0x87f5d8 and d==4 for s,_,d,_,_ in p1.sites_strict),'SELFTEST POS1 FAIL'
p2=mk([('L',0x401100),('I',0x401100,'mov ecx,DWORD PTR ds:0x87f5f0'),('I',0x401104,'jmp DWORD PTR [ecx]')],TS,TF)
assert any(s==0x87f5f0 and d==0 for s,_,d,_,_ in p2.sites_strict),'SELFTEST POS2 FAIL'
p3=mk([('L',0x402200),('I',0x402200,'mov eax,DWORD PTR ds:0x87f5d8'),('I',0x402204,'call 0x403000'),('I',0x402208,'call DWORD PTR [eax+0x4]')],TS,TF)
assert not p3.sites_strict and len(p3.sites_relax)==1,'SELFTEST POS3 FAIL'
n1=mk([('L',0x402000),('I',0x402000,'mov eax,DWORD PTR ds:0x87f5d8'),('I',0x402004,'mov eax,0x1'),('I',0x402008,'call DWORD PTR [eax+0x4]')],TS,TF)
assert not n1.sites_strict and not n1.sites_relax,'SELFTEST NEG1 FAIL'
n2=mk([('L',0x402100),('I',0x402100,'mov eax,DWORD PTR ds:0xdeadbeef'),('I',0x402104,'call DWORD PTR [eax+0x4]')],TS,TF)
assert sum(sum(c.values()) for c in n2.counts.values())==0 and not n2.sites_relax,'SELFTEST NEG2 FAIL'
n4=mk([('L',0x402300),('I',0x402300,'mov eax,DWORD PTR ds:0x87f5d8'),('L',0x402400),('I',0x402400,'call DWORD PTR [eax+0x4]')],TS,TF)
assert not n4.sites_strict,'SELFTEST NEG3 FAIL'
selftest={'positives':3,'negatives':3,'status':'PASS'}
union=sorted(set(targets)|set(rtargets))
assert len(union)==len(targets)+len(rtargets),('real/random overlap',len(union))
track=Tracker(union,'union',funcs)
pr=subprocess.Popen(['i686-w64-mingw32-objdump','-d','-M','intel','--section=.text',str(EXE)],
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace')
nins=0
for raw in pr.stdout:
    line=raw.rstrip('\n')
    m=re.match(r'^\s*([0-9a-fA-F]+):\t',line)
    if not m: continue
    parts=line[m.end():].split('\t',1)
    if len(parts)<2: continue
    txt=parts[1].strip()
    if not txt: continue
    a=int(m.group(1),16)
    if a in funcs: track.boundary(a)
    # fast path: nothing in flight and no absolute address -> cannot contribute
    if 'ds:' not in txt and not track.os and not track.ol:
        nins+=1
        continue
    track.instr(a,txt); nins+=1
pr.stdout.close(); err=pr.stderr.read(); pr.stderr.close(); rc=pr.wait(timeout=60)
assert rc==0,('objdump rc',rc,err[:400])
assert nins>500000 and track.boundary_hits>100,('stream',nins,track.boundary_hits)
def partition(results,allowed):
    c={t:Counter(results.counts[t]) for t in allowed}
    ss=[x for x in results.sites_strict if x[0] in allowed]
    sr=[x for x in results.sites_relax if x[0] in allowed]
    tot=Counter()
    for v in c.values(): tot.update(v)
    return {'class_counts_total':{k:tot[k] for k in 'abcd'},
            'slots_any_ref':sum(1 for v in c.values() if sum(v.values())>0),
            'strict_sites':len(ss),'relaxed_sites':len(sr),
            'strict_slots':len(set(x[0] for x in ss)),
            'relaxed_slots':len(set(x[0] for x in sr)),
            'counts':c,'sites_strict':ss}
rs=partition(track,set(targets)); ks=partition(track,set(rtargets))
real=type('X',(),{'counts':rs['counts'],'sites_strict':rs['sites_strict'],'boundary_hits':track.boundary_hits})()
pair=Counter((s,d) for s,_,d,_,_ in real.sites_strict)
dh=Counter(d for s,d in pair.elements()); top3=dh.most_common(3); vslots=sorted(set(s for s,d in pair.elements()))
per_slot_full={hex(t):dict(rs['counts'][t]) for t in targets}
per_slot_nonzero={k:v for k,v in per_slot_full.items() if sum(v.values())>0}
hist={hex(d):n for d,n in sorted(dh.items(),key=lambda kv:(-kv[1],kv[0]))}
rand_dh=Counter(d for s,_,d,_,_ in ks['sites_strict'])
result={'task':'R260-B read-side identification of .data absolute address slots',
 'inputs':{'sites_json':str(SRC),'sites_sha256':sha(SRC),'exe':str(EXE),'exe_sha256':sha(EXE),
           'symbols_json':str(SYM),'symbols_sha256':sha(SYM),'write_site_records':len(data),'unique_target_slots':len(targets)},
 'method':{'disassembler':'i686-w64-mingw32-objdump -d -M intel --section=.text',
           'text_va':hex(text[0]),'text_size':hex(text[1]),'data_va':hex(dsec[0]),'data_size':hex(dsec[1]),
           'instructions_parsed':nins,'function_boundary_count':len(funcs),'function_boundary_hits':real.boundary_hits,
           'boundary_source':'symbols.json vfunc entrypoints (binary is stripped; no COFF symbol table)',
           'class_a':'mov <reg32/16/8>, DWORD PTR ds:T',
           'class_b':'mov DWORD PTR [base+disp], <src> where base carries slot T (else omitted)',
           'class_c':'call/jmp DWORD PTR [base+disp] where base carries slot T',
           'class_d':'any other instruction mentioning ds:T (incl. push)',
           'strict_site':'mov reg,[T] -> call/jmp [reg+disp] in same vfunc-delimited function, no intervening call, no other write to reg',
           'relaxed_site':'same but drop same-function and no-call constraints (only no other write to reg)',
           'class_bc_dataflow':'single-definition origin tracking from class-a loads (sub-register writes kill the origin)'},
 'selftest':selftest,
 'class_counts':{'real_total':rs['class_counts_total'],'real_slots_with_any_ref':rs['slots_any_ref'],
                 'random_total':ks['class_counts_total'],'random_slots_with_any_ref':ks['slots_any_ref'],
                 'per_slot_nonzero':per_slot_nonzero,'per_slot_all':per_slot_full},
 'virtual_via_slot':{'strict_sites_total':rs['strict_sites'],'slots_with_strict_site':len(vslots),
   'slots':[hex(s) for s in vslots],
   'slot_disp_pairs':[[hex(s),hex(d),n] for (s,d),n in sorted(pair.items(),key=lambda kv:(-kv[1],kv[0][0],kv[0][1]))],
   'disp_histogram':hist,'disp_top3':[[hex(d),n] for d,n in top3],
   'strict_sites_detail':[[hex(s),hex(a),hex(d),hex(f),hex(ld)] for s,a,d,f,ld in real.sites_strict]},
 'controls':{'random_targets':{'seed':20261130,'count':len(rtargets),'addresses':[hex(a) for a in rtargets],
     'slots_with_any_ref':ks['slots_any_ref'],'direct_ref_hit_rate':round(ks['slots_any_ref']/177,6),
     'slots_with_strict_virtual':ks['strict_slots'],'virtual_hit_rate':round(ks['strict_slots']/177,6),
     'strict_sites':ks['strict_sites'],
     'disp_histogram':{hex(d):n for d,n in sorted(rand_dh.items(),key=lambda kv:(-kv[1],kv[0]))}},
   'window_relaxed':{'strict_sites':rs['strict_sites'],'relaxed_sites':rs['relaxed_sites'],
     'strict_slots':rs['strict_slots'],'relaxed_slots':rs['relaxed_slots'],
     'growth':round(rs['relaxed_sites']/max(1,rs['strict_sites']),3)}},
 'elapsed_sec':round(time.time()-t0,1)}
OUTJ.write_text(json.dumps(result,indent=2,ensure_ascii=False))
L=[]; A=L.append
A('R260-B 读取侧独立取证摘要'); A('='*72)
A('输入: m2_abs_sites.json %d 写点 / %d 唯一槽 ; sha256=%s'%(len(data),len(targets),result['inputs']['sites_sha256'][:16]))
A('目标 exe sha256=%s ; .text %s+%s ; .data %s+%s'%(result['inputs']['exe_sha256'][:16],hex(text[0]),hex(text[1]),hex(dsec[0]),hex(dsec[1])))
A('流式 objdump: %d 条指令 ; 函数边界=%d (命中 %d) ; 自检=%s (3正3反)'%(nins,len(funcs),real.boundary_hits,selftest['status'])); A('')
A('[2] 四类引用计数（全库合计）')
A('  真实槽 : '+str(rs['class_counts_total'])+'  有引用槽数=%d/177'%rs['slots_any_ref'])
A('  随机槽 : '+str(ks['class_counts_total'])+'  有引用槽数=%d/177'%ks['slots_any_ref']); A('')
A('[3][4] 经由槽的虚调用（严格判据）')
A('  站点总数=%d ; 涉及槽数=%d/177'%(rs['strict_sites'],len(vslots)))
A('  disp 直方图(全): '+', '.join('%s:%d'%(hex(d),n) for d,n in sorted(dh.items(),key=lambda kv:(-kv[1],kv[0]))))
A('  disp 前三: '+', '.join('%s:%d'%(hex(d),n) for d,n in top3))
A('  (槽,disp) 对共 %d 个, 前12:'%len(pair))
for (s,d),n in sorted(pair.items(),key=lambda kv:(-kv[1],kv[0][0],kv[0][1]))[:12]:
    A('    %s %s x%d'%(hex(s),hex(d),n))
A(''); A('[5a] 反控-随机 .data 对齐地址 (seed 20261130, 177个)')
A('  有任意引用=%d/177 (命中率 %.4f) ; 有严格虚调用=%d/177 (命中率 %.4f) ; 严格站点=%d'%(
   ks['slots_any_ref'],ks['slots_any_ref']/177,ks['strict_slots'],ks['strict_slots']/177,ks['strict_sites']))
A(''); A('[5b] 反控-去掉同函数/无call窗口')
A('  严格站点=%d -> 放宽站点=%d (x%.3f) ; 涉及槽 %d -> %d'%(
   rs['strict_sites'],rs['relaxed_sites'],rs['relaxed_sites']/max(1,rs['strict_sites']),rs['strict_slots'],rs['relaxed_slots']))
A(''); A('结论要点: 读取侧是否独立确认 槽=对象vptr — 见回复正文。')
A('耗时 %.1fs'%result['elapsed_sec'])
OUTT.write_text('\n'.join(L)+'\n')
print('\n'.join(L))
print('OUTPUT',str(OUTJ),OUTJ.stat().st_size,'bytes sha256',sha(OUTJ))
print('OUTPUT',str(OUTT),OUTT.stat().st_size,'bytes',len(L),'lines sha256',sha(OUTT))
print('PROC_CHECK',subprocess.run(['ps','-o','pid=,stat=,cmd='],stdout=subprocess.PIPE,text=True).stdout.count('objdump'))

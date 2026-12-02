"""R293 shared helper (read-only over _r281_lead/insn.tsv, no disassembly)."""
import json,re,os
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSN=os.path.join(ROOT,'_r281_lead','insn.tsv')
EXE=os.path.join(ROOT,'ra2bench','gamemd.exe')

class Corpus:
    def __init__(self,path=INSN):
        self.ins=[]
        for ln in open(path,encoding='utf-8',errors='replace'):
            p=ln.rstrip('\n').split('\t')
            if len(p)<4: continue
            try: a=int(p[0],16)
            except: continue
            self.ins.append((a,p[1],p[2],p[3].strip()))
        self.N=len(self.ins)
        self.i2a=[x[0] for x in self.ins]
        self.a2i={a:i for i,(a,_,_,_) in enumerate(self.ins)}
        self.tgt={}
        for a,bs,mn,op in self.ins:
            if mn in ('call','jmp') and re.match(r'^0x[0-9a-f]+$',op):
                self.tgt.setdefault(int(op,16),[]).append(a)
    def at(self,a):
        i=self.a2i.get(a)
        return self.ins[i] if i is not None else None
    def callers(self,a):
        return self.tgt.get(a,[])
    def fstart(self,a):
        i=self.a2i.get(a)
        if i is None: return None
        s=i
        while s>0:
            pm=self.ins[s-1]
            if pm[2]=='nop': s-=1; continue
            if pm[2].startswith('ret') or pm[2] in ('int3','jmp'): break
            s-=1
        while s<i and self.ins[s][2]=='nop': s+=1
        return self.ins[s][0]
    def fend(self,s):
        i=self.a2i[s]; e=i
        while e<self.N-1:
            mn=self.ins[e][2]
            if mn.startswith('ret') or mn=='int3': return self.ins[e][0]
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',self.ins[e][3]):
                nxt=self.ins[e+1]
                if nxt[2]=='nop' or nxt[0] in self.tgt or nxt[2].startswith('ret') or nxt[2]=='int3':
                    return self.ins[e][0]
            e+=1
        return self.ins[-1][0]
    def dump(self,s,e):
        return [(a,mn,op) for a,bs,mn,op in self.ins if s<=a<=e]
    def host(self,a):
        s=self.fstart(a); return (s,self.fend(s))

class Strings:
    def __init__(self,exe=EXE):
        import pefile
        pe=pefile.PE(exe,fast_load=True)
        self.img=pe.OPTIONAL_HEADER.ImageBase
        self.secs=[dict(name=s.Name.rstrip(b'\x00').decode(),
                        va=self.img+s.VirtualAddress,
                        vs=s.Misc_VirtualSize,
                        raw=s.PointerToRawData,
                        rs=s.SizeOfRawData) for s in pe.sections]
        self.data=open(exe,'rb').read()
    def off(self,va):
        for s in self.secs:
            if s['va']<=va<s['va']+s['vs']:
                d=va-s['va']
                if d<s['rs']: return s['raw']+d
        return None
    def cstr(self,va,minlen=3,maxlen=200):
        o=self.off(va)
        if o is None: return None
        e=self.data.find(b'\x00',o,o+maxlen)
        if e<0: return None
        b=self.data[o:e]
        if len(b)<minlen: return None
        s=b.decode('latin-1')
        if sum(1 for c in s if 32<=ord(c)<127)/len(s)<0.9: return None
        return s
    def literals(self,s,e,ins):
        """may be called as literals(s,e,corpus.dump(s,e)) -> resolve push 0x8xxxxx operands"""
        out=[]
        for a,mn,op in ins:
            m=re.match(r'^0x([0-9a-f]+)$',op)
            if mn=='push' and m:
                va=int(m.group(1),16)
                t=self.cstr(va)
                if t: out.append((a,va,t))
        return out

def window(c,s,e):
    import bisect
    lo=bisect.bisect_left(c.i2a,s); hi=bisect.bisect_right(c.i2a,e)
    return [(a,mn,op) for a,bs,mn,op in c.ins[lo:hi]]

def fbody(c,entry,maxins=20000):
    """CFG-walk function body from entry: follow fallthrough, direct jcc/jmp and
    return-sites. Stops at ret/int3/nop padding or when leaving a block into padding.
    Returns sorted list of (a,mn,op)."""
    seen=set(); out={}
    work=[entry]
    while work:
        a=work.pop()
        while True:
            i=c.a2i.get(a)
            if i is None: break
            if a in seen: break
            seen.add(a)
            ins=c.ins[i]; out[a]=ins
            mn=ins[2]; op=ins[3]
            if len(out)>maxins: raise RuntimeError('too many insns at %x'%entry)
            if mn.startswith('ret') or mn=='int3': break
            if mn=='jmp':
                if re.match(r'^0x[0-9a-f]+$',op):
                    t=int(op,16)
                    # tail call vs internal: if target inside already-seen range -> continue
                    work.append(t)
                break
            if mn.startswith('j') and re.match(r'^0x[0-9a-f]+$',op):
                work.append(int(op,16))
            # advance to next instruction address
            nxt=c.ins[i+1][0] if i+1<c.N else None
            if nxt is None: break
            a=nxt
    return [out[k] for k in sorted(out)]

def fbody_tbl(c,entry,strings=None,maxins=40000):
    """CFG walk that also follows indirect jump tables of the form
    jmp dword ptr [reg*4 + IMM]. Table entries are read from the PE image and
    accepted only when they land inside [entry, entry+0x4000)."""
    import struct,re
    if strings is None: strings=Strings()
    seen=set(); out={}
    work=[entry]
    while work:
        a=work.pop()
        while True:
            i=c.a2i.get(a)
            if i is None or a in seen: break
            seen.add(a)
            ins=c.ins[i]; out[a]=ins
            mn=ins[2]; op=ins[3]
            if len(out)>maxins: raise RuntimeError('too many at %x'%entry)
            if mn.startswith('ret') or mn=='int3': break
            m=re.match(r'^dword ptr \[[a-z]+\*4 \+ 0x([0-9a-f]+)\]$',op)
            if mn=='jmp' and m:
                base=int(m.group(1),16)
                for k in range(64):
                    o=strings.off(base+4*k)
                    if o is None: break
                    t=struct.unpack_from('<I',strings.data,o)[0]
                    if not (entry<=t<entry+0x4000): break
                    work.append(t)
                break
            if mn=='jmp':
                if re.match(r'^0x[0-9a-f]+$',op): work.append(int(op,16))
                break
            if mn.startswith('j') and re.match(r'^0x[0-9a-f]+$',op):
                work.append(int(op,16))
            a=c.ins[i+1][0] if i+1<c.N else None
            if a is None: break
    return [out[k] for k in sorted(out)]

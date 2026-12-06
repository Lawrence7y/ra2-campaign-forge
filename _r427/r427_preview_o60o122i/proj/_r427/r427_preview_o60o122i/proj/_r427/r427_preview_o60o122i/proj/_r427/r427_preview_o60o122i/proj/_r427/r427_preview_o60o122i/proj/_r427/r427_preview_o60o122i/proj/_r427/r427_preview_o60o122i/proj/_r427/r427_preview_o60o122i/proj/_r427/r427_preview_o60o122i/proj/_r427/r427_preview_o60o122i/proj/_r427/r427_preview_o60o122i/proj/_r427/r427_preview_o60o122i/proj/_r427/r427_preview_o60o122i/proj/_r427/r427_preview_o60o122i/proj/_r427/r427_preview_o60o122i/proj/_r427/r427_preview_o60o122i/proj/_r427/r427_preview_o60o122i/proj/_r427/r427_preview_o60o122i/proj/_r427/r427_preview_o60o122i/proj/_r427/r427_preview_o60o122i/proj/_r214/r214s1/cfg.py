# -*- coding: utf-8 -*-
"""R214 主会话：0x7d9729 / 0x7d10c2 有界 CFG + 入参矩阵 + 全局槽 + IAT 调用。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def one(a):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+16],a): return i
    return None
def cfg(entry,maxins=6000,maxvisit=8000):
    seen={}; work=[entry]; order=[]
    while work:
        a=work.pop()
        while True:
            if len(seen)>=maxvisit: raise RuntimeError('visit overflow')
            if a in seen: break
            i=one(a)
            if i is None: break
            seen[a]=i; order.append(a)
            if len(order)>maxins: raise RuntimeError('insn overflow')
            m=i.mnemonic
            if m=='ret' or m.startswith('ret') or m=='jmp' and i.operands and i.operands[0].type!=2:
                break
            if m=='jmp':
                a=i.operands[0].imm; continue
            if m.startswith('j') or m in ('loop','loope','loopne'):
                t=i.operands[0].imm
                if lo<=t<hi: work.append(t)
                a=i.address+i.size; continue
            if m=='call':
                a=i.address+i.size; continue
            if m=='int3' or m=='hlt':
                break
            a=i.address+i.size
    ins=[seen[a] for a in sorted(seen)]
    return ins
def report(name,entry):
    ins=cfg(entry)
    bs=sum(i.size for i in ins)
    rets=[i.address for i in ins if i.mnemonic.startswith('ret')]
    e8=[(i.address,i.operands[0].imm) for i in ins if i.mnemonic=='call' and i.operands and i.operands[0].type==2]
    iat=[(i.address,i.op_str) for i in ins if i.mnemonic=='call' and 'dword ptr [' in i.op_str]
    ds=sorted({i.operands[0].imm for i in ins if i.operands and i.operands[0].type==2 and 0x800000<=i.operands[0].imm<0x900000})
    print('=== %s 0x%x : insns=%d bytesum=%d last=0x%x span=%d rets=%s'%(name,entry,len(ins),bs,ins[-1].address,ins[-1].address-entry,[hex(x) for x in rets]))
    print('  E8 sites:',[ (hex(a),hex(t)) for a,t in e8])
    print('  IAT calls:',[(hex(a),s,X.iatn(int(s.split('[')[1].split(']')[0],16))) for a,s in iat])
    print('  data ptr consts:',[hex(x) for x in ds])
    return ins
def parammatrix(ins,label):
    print('--- %s 入参读写矩阵'%label)
    hits={}
    for i in ins:
        for k in range(8,0x28,4):
            pat='[ebp + 0x%x]'%k
            if pat in i.op_str:
                kind='R' if (i.mnemonic.startswith('push') or i.mnemonic in ('cmp','test','mov','add','sub','or','and') and i.op_str.strip().endswith(']')) else 'W'
                if i.mnemonic in ('mov','lea') and i.op_str.split(',')[0].strip().endswith(']'):
                    kind='W'
                hits.setdefault(k,[]).append((i.address,kind,i.mnemonic,i.op_str))
    for k in sorted(hits):
        rd=sum(1 for h in hits[k] if h[1]=='R'); wr=sum(1 for h in hits[k] if h[1]=='W')
        print('  [ebp+0x%x] R=%d W=%d  first=%08x %s %s'%(k,rd,wr,hits[k][0][0],hits[k][0][2],hits[k][0][3]))
    return hits
def slot(ins,va,label):
    rd=[];wr=[]
    for i in ins:
        if '0x%x'%va in i.op_str:
            if i.mnemonic in ('mov','and','or','xor','add','sub') and ',' in i.op_str and i.op_str.split(',')[0].strip()=='dword ptr [0x%x]'%va:
                wr.append((i.address,i.mnemonic,i.op_str))
            elif i.mnemonic=='mov' and i.op_str.split(',')[0].strip()!='dword ptr [0x%x]'%va and 'dword ptr [0x%x]'%va in i.op_str:
                rd.append((i.address,i.mnemonic,i.op_str))
            else:
                rd.append((i.address,i.mnemonic,i.op_str))
    print('  %s [0x%x] RD=%s WR=%s'%(label,va,[(hex(a),m,s) for a,m,s in rd],[(hex(a),m,s) for a,m,s in wr]))
    return rd,wr
a=report('helperW',0x7d9729); parammatrix(a,'0x7d9729'); slot(a,0xb78568,'W'); slot(a,0xb782b0,'W'); slot(a,0xb782a0,'W')
b=report('helperA',0x7d10c2); parammatrix(b,'0x7d10c2'); slot(b,0xb782cc,'A'); slot(b,0xb782b0,'A')
def e8sites(t):
    seg=R[X.r2o(lo):X.r2o(hi)]; out=[]; i=0
    while True:
        i=seg.find(b'\xe8',i)
        if i<0: break
        if i+5<=len(seg) and lo+i+5+struct.unpack_from('<i',seg,i+1)[0]==t: out.append(lo+i)
        i+=1
    return out
def dwordhits(v):
    pat=struct.pack('<I',v); out=[]; i=0
    while True:
        i=R.find(pat,i)
        if i<0: break
        out.append(i); i+=1
    return out
for t in (0x7d9729,0x7d10c2,0x7d972b,0x7d10c4):
    es=e8sites(t); dh=dwordhits(t)
    print('SITES 0x%x E8=%s dword_fileoff=%s'%(t,[hex(x) for x in es],[hex(x) for x in dh]))

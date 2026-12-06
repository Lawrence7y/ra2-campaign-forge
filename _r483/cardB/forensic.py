#!/usr/bin/env python3
"""R483 Card B - vtable/RTTI cross-check. One pass. capstone+pefile+stdlib.
Address model: .text VirtualAddress==PointerToRawData==0x1000, so
tdat[h] (h = offset within .text) has RVA=tva+h, VA=IB+tva+h.
The four immediates are runtime VAs (VA = RVA + ImageBase), pointing into .rdata.
"""
import json, hashlib, struct, sys, os
BIN="/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR="/home/t628/projects/ra2-campaign-forge/_r483/cardB"
IMMS=[0x7E8B38,0x7E8B1C,0x7E8B14,0x7E8B0C]
CHAIN_VAS=[0x4D1010,0x4D101A]
PATS={'w0_0x7e8b38':bytes.fromhex('c707388b7e00'),
      'w1_0x7e8b1c':bytes.fromhex('c747041c8b7e00'),
      'w2_0x7e8b14':bytes.fromhex('c74708148b7e00'),
      'w3_0x7e8b0c':bytes.fromhex('c7470c0c8b7e00')}
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
u32=lambda b,o:struct.unpack_from('<I',b,o)[0] if 0<=o<=len(b)-4 else None
i32=lambda b,o:struct.unpack_from('<i',b,o)[0] if 0<=o<=len(b)-4 else None
def sec_of(pe,va):
    for s in pe.sections:
        v=s.VirtualAddress; z=max(s.Misc_VirtualSize,s.SizeOfRawData)
        if v<=va<v+z:return s.Name.decode('utf8','replace').rstrip('\x00')
    return None
def off_of(pe,va,ib):
    for s in pe.sections:
        v=s.VirtualAddress; z=max(s.Misc_VirtualSize,s.SizeOfRawData)
        if ib+v<=va<ib+v+z:return s.PointerToRawData+(va-ib-v)
    return None
def find_all(b,p):
    o=[];i=b.find(p)
    while i>=0:o.append(i);i=b.find(p,i+1)
    return o
def main():
    R={};data=open(BIN,'rb').read()
    R['file']={'path':BIN,'size':len(data),'sha256':hashlib.sha256(data).hexdigest()}
    pe=pefile.PE(data=data,fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase
    R['imagebase']=hex(IB)
    R['sections']=[{'name':s.Name.decode('utf8','replace').rstrip('\x00'),
        'va':hex(s.VirtualAddress),'vsize':s.Misc_VirtualSize,
        'raw_off':s.PointerToRawData,'raw_size':s.SizeOfRawData} for s in pe.sections]
    S=lambda n:[s for s in pe.sections if s.Name.decode('utf8','replace').rstrip('\x00')==n][0]
    t,r=S('.text'),S('.rdata')
    tr,tva,tsz=t.PointerToRawData,t.VirtualAddress,t.SizeOfRawData;tdat=data[tr:tr+tsz]
    rro,rva_,rsz=r.PointerToRawData,r.VirtualAddress,r.SizeOfRawData;rdat=data[rro:rro+rsz]
    h2va=lambda h:IB+tva+h
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=False
    mdd=Cs(CS_ARCH_X86,CS_MODE_32);mdd.detail=True
    # 2 patterns
    ph={}
    for n,p in PATS.items():
        hs=find_all(tdat,p)
        ph[n]={'count':len(hs),'rvas':[hex(tva+h) for h in hs],'vas':[hex(h2va(h)) for h in hs]}
    R['pattern_hits']=ph
    items=[]
    for n,p in PATS.items():
        for h in find_all(tdat,p):items.append((h,n))
    items.sort();clusters=[]
    for h,n in items:
        for c in clusters:
            if abs(h-c['c'])<0x100:
                c['m'].append((h,n));c['c']=sum(x[0] for x in c['m'])//len(c['m']);break
        else:clusters.append({'c':h,'m':[(h,n)]})
    R['clusters']=[{'center_va':hex(h2va(c['c'])),'members':[(hex(h2va(h)),n) for h,n in c['m']],
        'count':len(c['m'])} for c in clusters]
    prim=next((c for c in clusters if len(c['m'])>=4),None)
    if not prim:R['error']='no cluster';print(json.dumps(R));return
    wh=[h for h,_ in prim['m']];w_vas=[h2va(h) for h in wh];goal_h=min(wh);goal_va=h2va(goal_h)
    # validated function entry (innermost start reaching all writes)
    ok=[]
    for h in range(max(0,goal_h-0x600),goal_h):
        b=tdat[h:h+4]
        if not(b.startswith(b'\x55\x8b\xec') or b.startswith(b'\x83\xec') or b.startswith(b'\x81\xec')):continue
        seen=False
        for a,s,m,o in md.disasm_lite(tdat[h:goal_h+8],h2va(h)):
            if a==goal_va:seen=True;break
            if a>goal_va:break
        if seen:ok.append(h)
    fh=max(ok) if ok else max(0,goal_h-0x20);frva=tva+fh;fva=h2va(fh)
    fend=None
    for a,s,m,o in md.disasm_lite(tdat[fh:fh+0x400],fva):
        if m=='ret':fend=a;break
    R['function_containing_writes']={'start_rva':hex(frva),'start_va':hex(fva),
        'end_va':hex(fend) if fend else None,'write_vas':[hex(x) for x in w_vas],
        'validated_starts':[hex(h2va(h)) for h in ok],
        'prologue_bytes':tdat[fh:fh+10].hex()}
    # 3 edi provenance
    edi=[];insns=[]
    for a,s,m,o in md.disasm_lite(tdat[fh:goal_h+0x40],fva):
        insns.append((a,m,o))
        if a>goal_va+0x30:break
        dst=o.split(',')[0].strip() if o else ''
        if m in('mov','lea','pop','xchg') and dst=='edi':
            edi.append({'va':hex(a),'insn':f'{m} {o}','is_lea':m=='lea',
                'from_ecx':('ecx' in o.lower()),'stack_ref':'esp' in o or 'ebp' in o})
    R['edi_provenance']={'writes':edi,'count':len(edi),
        'from_ecx_this':any(x['from_ecx'] for x in edi),
        'stack_resident':any(x['is_lea'] and x['stack_ref'] for x in edi),
        'prologue':[f'{hex(a)} {m} {o}' for a,m,o in insns[:10]]}
    lea40=[{'va':hex(a),'insn':f'{m} {o}'} for a,m,o in insns if m=='lea' and 'edi + 0x40' in o]
    R['lea_edi_40']=lea40
    detail=[]
    for wv in w_vas:
        off=off_of(pe,wv,IB)
        if off is None:continue
        for ins in mdd.disasm(data[off:off+10],wv):
            detail.append({'va':hex(wv),'bytes':ins.bytes.hex(),'insn':f'{ins.mnemonic} {ins.op_str}','role':'write'});break
    for cv in CHAIN_VAS:
        off=off_of(pe,cv,IB)
        if off is None:continue
        for ins in mdd.disasm(data[off:off+16],cv):
            detail.append({'va':hex(cv),'bytes':ins.bytes.hex(),'insn':f'{ins.mnemonic} {ins.op_str}','role':'chain'});break
    R['detail']=detail
    # 4 RTTI - MSVC Complete Object Locator: dword signature 0, pTypeDescriptor
    # and pClassDescriptor are *VAs* (ImageBase-relative). Vftable VA is stored at [vftable-4].
    col=[];cset={}
    for i in range(0,max(0,len(rdat)-0x20),4):
        if u32(rdat,i)!=0:continue
        pt=u32(rdat,i+0xc);pc=u32(rdat,i+0x10)
        if pt is None or pc is None:continue
        ptr,pcr=pt-IB,pc-IB
        if not(rva_<=ptr<rva_+rsz) or not(rva_<=pcr<rva_+rsz):continue
        o=ptr-rva_+8
        if o+2>len(rdat):continue
        nb=rdat[o:o+200];z=nb.find(b'\x00')
        if z<1:continue
        nm=nb[:z].decode('utf8','replace')
        if not(nm.startswith('.?AV') or nm.startswith('.?AU') or nm.startswith('??_')):continue
        if len(nm)>=200:continue
        cv=IB+rva_+i
        col.append({'col_va':hex(cv),'pTD':hex(pt),'pCD':hex(pc),'name':nm});cset[cv]=col[-1]
    vfts=[]
    for i in range(0,max(0,len(rdat)-4),4):
        cv=u32(rdat,i)
        if cv in cset:
            vfts.append({'vftable_va':hex(IB+rva_+i+4),'vftable_rva':hex(rva_+i+4),
                         'col_va':hex(cv),'name':cset[cv]['name']})
    strict=[v for v in vfts if int(v['vftable_va'],16) in IMMS]
    entry=[]
    for v in vfts:
        vr=int(v['vftable_rva'],16);off=vr-rva_
        for k in range(0,min(0x40,max(0,len(rdat)-off)),4):
            if u32(rdat,off+k) in IMMS:
                entry.append({'vftable_va':v['vftable_va'],'entry':hex(k),'val':hex(u32(rdat,off+k))})
    v4=[]
    for imm in IMMS:
        irva=imm-IB;off=irva-rva_
        cv=u32(rdat,off-4) if off>=4 else None
        e4={'vftable_va':hex(imm),'vftable_rva':hex(irva),'col_va':hex(cv) if cv else None,
               'col_in_colset':cv in cset if cv else False}
        if cv:
            co=cv-IB-rva_
            if 0<=co+0x14<len(rdat):
                sig=u32(rdat,co);pt=u32(rdat,co+0xc);pc=u32(rdat,co+0x10)
                tdo=pt-IB-rva_
                nm=''
                if 0<=tdo+10<len(rdat):
                    nb=rdat[tdo+8:tdo+8+200];z=nb.find(b'\x00')
                    if z>0:nm=nb[:z].decode('utf8','replace')
                e4.update({'col_sig':hex(sig),'pTD':hex(pt),'pCD':hex(pc),'td_name':nm,
                    'col_structure_valid':(sig==0 and (0x400000+0x1000)<=pt<(0x400000+0x77a000) and (0x400000+0x1000)<=pc<(0x400000+0x77a000))})
        v4.append(e4)
    structural=sum(1 for x in v4 if x.get('col_structure_valid'))
    R['rtti']={'col_count':len(col),'cols':col[:20],'vftable_count':len(vfts),
        'strict_matches':strict,'entry_matches':entry,'target_vftable_minus4':v4,'structural_col_count':structural,
        'immediate_section_by_rva':{hex(x):sec_of(pe,x-IB) for x in IMMS}}
    # 5 callers
    callers=[]
    for i in range(len(tdat)-5):
        if tdat[i]==0xE8 and tva+i+5+i32(tdat,i+1)==frva:
            callers.append({'site_rva':hex(tva+i),'site_va':hex(h2va(i))})
    R['callers']={'count':len(callers),'sites':callers[:20]}
    # 6 call chain
    chain=[]
    for i in range(len(tdat)-16):
        if tdat[i]==0x8b and tdat[i+1]==0x00:
            js=find_all(tdat[i:i+16],b'\xff\x50\x08')
            if js and js[0]<=12:
                chain.append({'load_va':hex(h2va(i)),'call_va':hex(h2va(i+js[0]))})
    R['call_chain_global']={'count':len(chain),'first20':chain[:20]}
    R['call_chain_card']=[d for d in detail if d['role']=='chain']
    # 7 controls
    wrong=[{'va':hex(imm+d),'raw_hits_text':len(find_all(tdat,struct.pack('<I',imm+d)))}
           for imm in IMMS for d in(1,2)]
    txt=0
    for i in range(0,max(0,len(tdat)-0x20),4):
        if u32(tdat,i)!=0:continue
        pt=u32(tdat,i+0xc)
        if pt is None or not(tva<=pt-IB<tva+tsz):continue
        noff=pt-IB-tva+8
        if noff+2>len(tdat):continue
        nb=tdat[noff:noff+100];z=nb.find(b'\x00')
        if z>0 and nb[:z].startswith((b'.?AV',b'.?AU')):txt+=1
    R['controls']={'wrong_anchors':wrong,'deadbeef_text':len(find_all(tdat,b'\xef\xbe\xad\xde')),
        'text_rtti':txt,'iat_thunks':sum(1 for i in range(len(tdat)-2) if tdat[i]==0xff and tdat[i+1]==0x25),
        'other_rtti':len(col)-len(strict)}
    # 8 assertions/verdict
    A=[{'name':'four_patterns_present','pass':all(ph[k]['count']>0 for k in ph)},
       {'name':'cooccurrence_clusters','pass':len([c for c in clusters if len(c['m'])>=4])},
       {'name':'validated_function_entry','pass':len(ok)>0},
       {'name':'edi_from_ecx_this','pass':R['edi_provenance']['from_ecx_this']},
       {'name':'lea_edi_40_present','pass':len(lea40)>0},
       {'name':'rtti_matches','pass':len(strict)+len(entry)+structural>0},
       {'name':'callers_found','pass':len(callers)>0},
       {'name':'negative_controls_zero','pass':R['controls']['deadbeef_text']==0 and txt==0}]
    R['assertions']=A
    rtti_match=len(strict)+len(entry)+structural>0
    V={'hypothesis':'undetermined','notes':[]}
    if rtti_match:
        V['hypothesis']='C++ compiler RTTI vtable (COL/vftable linkage confirmed)'
        V['notes'].append(f'{len(strict)} vftable-addr matches, {len(entry)} table-entry matches, {structural} structural COLs at [vftable-4]')
    elif R['edi_provenance']['from_ecx_this'] and lea40 and len(w_vas)==4:
        V['hypothesis']='C++ compiler vptr/vtable initialization (RTTI COL linkage not confirmed)'
        V['notes'].append('edi=ecx(this) at entry; 4 consecutive [edi+0/4/8/0xc] vptr writes; lea [edi+0x40] seed; call [eax+8] slot2')
        V['notes'].append(f'vftable immediates map to RVA in .rdata; structural COL count={structural}')
    else:
        V['hypothesis']='hand-written indirect-call table or plain data (insufficient evidence)'
    R['verdict']=V
    print(json.dumps(R,indent=2))
    os.makedirs(OUTDIR,exist_ok=True)
    json.dump(R,open(OUTDIR+'/evidence.json','w'),indent=2)
    L=['# R483 Card B - measured summary','',f'sha256={R["file"]["sha256"]}',f'imagebase={hex(IB)}','','## patterns']
    for k,v in ph.items():L.append(f'{k}: count={v["count"]} vas={v["vas"]}')
    L+=['','## function']
    for k,v in R['function_containing_writes'].items():L.append(f'{k}={v}')
    L+=['','## edi']
    for x in R['edi_provenance']['prologue']:L.append('  '+x)
    for w in edi:L.append(f'  edi {w}')
    L.append(f'lea_edi_40={lea40}')
    L+=['','## detail']
    for x in detail:L.append(f'  {x["va"]} [{x["role"]}] {x["bytes"]} {x["insn"]}')
    L+=['','## rtti',f'col={len(col)} vftables={len(vfts)} strict={len(strict)} entry={len(entry)} structural_col={structural}']
    for x in v4:L.append(f'  {x}')
    L+=['','## callers',f'count={len(callers)}']
    for c in callers[:20]:L.append(f'  {c["site_va"]}')
    L+=['','## chain',f'global={len(chain)}','card='+str(R['call_chain_card'])]
    L+=['','## controls',str(R['controls'])]
    L+=['','## assertions']
    for a in A:L.append(f'  {"PASS" if a["pass"] else "FAIL"} {a["name"]}')
    L+=['','## verdict',V['hypothesis']]
    for n in V['notes']:L.append('  '+n)
    open(OUTDIR+'/summary.md','w').write('\n'.join(L)+'\n')
    print('[artifacts] written',file=sys.stderr)
if __name__=='__main__':main()

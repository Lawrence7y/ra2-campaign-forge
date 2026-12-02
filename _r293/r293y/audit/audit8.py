import re,os,subprocess
TSV='_r281_lead/insn.tsv'
rows=[]
for line in open(TSV,encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: va=int(p[0],16)
    except: continue
    rows.append((va,p[1].strip(),p[2].strip(),'\t'.join(p[3:]).strip()))
win=[r for r in rows if 0x59e533<=r[0]<=0x59e62f]
print('window_insn',len(win))
mem=[r for r in win if 'ptr [' in r[3]]
print('window_mem_operand_records(all,incl esp)',len(mem))
for r in mem: print('  %08x %s %s'%(r[0],r[2],r[3]))
print('non_esp_field',sum(1 for r in mem if 'ptr [esp' not in r[3]))
print('ecx_chain',[(hex(r[0]),r[3]) for r in mem if 'ptr [ecx' in r[3]])
print('eax_chain',[(hex(r[0]),r[3]) for r in mem if 'ptr [eax' in r[3]])
print('ebx_chain',[(hex(r[0]),r[3]) for r in mem if 'ptr [ebx' in r[3]])

print('\n=== C18 / C11b FAIL MECHANISMS (code) ===')
src=open('lead/next_re_20261117_r14/check_disc.py',encoding='utf-8',errors='replace').read().splitlines()
for k,l in enumerate(src):
    if re.search(r'C18|C11B_PIN_GAP|C16_FLOORS|C16b',l):
        print('%4d|%s'%(k+1,l))

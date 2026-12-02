import re,subprocess,struct,pefile
DIS='/tmp/r268_text.dis'; EXE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
pat=re.compile(r'^\s*([0-9a-f]+):\t(\S+)\s*(.*)$')
L=[];n=0
for line in open(DIS,'r',errors='replace'):
    n+=1
    m=pat.match(line)
    if m: L.append((int(m.group(1),16),m.group(2),m.group(3)))
print("### provenance")
for f in (EXE,DIS):
    print("  %s size=%d sha256=%s"%(f,__import__('os').path.getsize(f),
        subprocess.check_output(['sha256sum',f]).decode().split()[0]))
print("  dis_lines=%d insn_lines=%d"%(n,len(L)))
print("\n### the 3 non-boundary table targets: neighbourhood")
for t in (0x42ff80,0x4cb990,0x723e40):
    print("  target 0x%x"%t)
    for a,m,o in L:
        if t-24<=a<t+16: print("     %x:\t%s\t%s"%(a,m,o))

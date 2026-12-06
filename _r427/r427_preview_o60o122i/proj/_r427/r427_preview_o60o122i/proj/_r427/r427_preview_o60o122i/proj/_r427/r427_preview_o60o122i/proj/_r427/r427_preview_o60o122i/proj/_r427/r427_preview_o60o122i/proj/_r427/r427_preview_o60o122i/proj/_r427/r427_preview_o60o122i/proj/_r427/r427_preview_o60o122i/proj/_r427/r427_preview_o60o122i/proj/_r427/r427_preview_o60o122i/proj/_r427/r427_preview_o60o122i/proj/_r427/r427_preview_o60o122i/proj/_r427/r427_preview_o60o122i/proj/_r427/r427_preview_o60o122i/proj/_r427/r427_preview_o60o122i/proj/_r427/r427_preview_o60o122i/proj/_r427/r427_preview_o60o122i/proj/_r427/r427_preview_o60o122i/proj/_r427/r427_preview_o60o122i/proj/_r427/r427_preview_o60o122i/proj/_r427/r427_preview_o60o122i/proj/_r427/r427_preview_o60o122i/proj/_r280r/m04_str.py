from common import *
print("== strings referenced in 0x52f620 body ==")
for a,b,m,o in rows:
    if 0x52f620<=a<=0x52fb40 and m=='push':
        mm=re.match(r'^0x([0-9a-f]+)$',o)
        if mm:
            va=int(mm.group(1),16)
            if 0x810000<=va<0x880000:
                s=cstr(va)
                print("   %#x push %#x -> %r"%(a,va,s))
print()
print("== function start of caller 0x6bc08c ==")
st=find_start(0x6bc08c)
print("   start=%#x callers=%s"%(st,[hex(x) for x in sorted(CALL.get(st,[]))]))
prev=st
for d in range(6):
    cs=sorted(CALL.get(prev,[]))
    if not cs: break
    print("   up%d %#x callers=%s"%(d+1,prev,[hex(x) for x in cs[:12]]))
    prev=find_start(cs[0])

import os, hashlib, re
BASE = "R17_LEAD_BASELINE"
p = "lead/next_re_20261117_r14/check_disc.py"
def sha(x): return hashlib.sha256(open(x, "rb").read()).hexdigest()
src = open(p, "rb").read()
old = sha(p)
assert src.count(b"\r") == 0
b = os.path.join(BASE, "check_disc.py.r291d_c16.bak")
with open(b, "xb") as f:
    f.write(src)
assert sha(b) == old
t = src.decode("utf-8")

# Measure all sections' body bytes from R14_COMMON using the same convention as C16 table.
rc = open("lead/next_re_20261117_r14/R14_COMMON.md", encoding="utf-8", errors="replace").read()
cur = None; buf = []; out = []
for l in rc.split("\n"):
    m = re.match(r"^##\s+2\.(\d+)\b", l)
    if m:
        if cur is not None: out.append((cur, len("\n".join(buf).encode("utf-8"))))
        cur = int(m.group(1)); buf = [l]
    elif cur is not None: buf.append(l)
if cur is not None: out.append((cur, len("\n".join(buf).encode("utf-8"))))
size = dict(out)
NEW = {370: size[370] // 2, 371: size[371] // 2}
print("measured", {k: size[k] for k in NEW}, "-> floors half:", NEW)

# Insert entries after 369.
anchor = re.search(r"(\n    369: \d+,\n)", t)
assert anchor, "anchor 369 not found"
ins = "".join("\n    %d: %d,\n" % (k, NEW[k]) for k in sorted(NEW))
t = t[:anchor.end()] + ins + t[anchor.end():]

# Recompute floor-table pin.
i = t.find("C16_FLOORS = {"); j = t.find("\n}", i)
body = t[i + len("C16_FLOORS = {"):j]
pairs = {int(k): int(v) for k, v in re.findall(r"(\d+)\s*:\s*(\d+)", body)}
norm = "\n".join("%d:%d" % (k, pairs[k]) for k in sorted(pairs))
newsha = hashlib.sha256(norm.encode()).hexdigest()
oldsha = re.search(r"C16_FLOORS_SHA256 = '(\w{64})'", t).group(1)
assert t.count(oldsha) == 1
t = t.replace(oldsha, newsha)
open(p, "wb").write(t.encode("utf-8"))
back = open(p, "rb").read()
assert back.count(b"\r") == 0
print("check_disc.py %s -> %s ; entries now %d ; floor pin %s -> %s" % (
    old[:8], sha(p)[:8], len(pairs), oldsha[:8], newsha[:8]))

R305 CARD B SUMMARY

VERDICT: H1
ebx is a descriptor-table cursor derived from the global at 0xb78b98 (via edx, mov ebx,edx) and advanced in 0x14-byte strides; both [ebx+8] compares test field +8 of that same descriptor to retain only descriptors whose +8 field is nonzero before the gate

last-ebx-write source: 0x7cfbd6 83c314 ebx, 0x14 ; full slice reaches global dword ptr [0xb78b98]
[ebx+8] compare branch targets: 0x7cfbb4 -> 0x7cfbc2, 0x7cfbd0 -> 0x7cfbdb; neither skips the 0x7cfbdf call
both compares in same function as gate: YES; entry 0x7cfb13, no ret between 0x7cfbb4 and 0x7cfbdf
positive controls: 3bd8 at 0x7cfbdb found=True ; e838020000 at 0x7cfbdf found=True
negative control: 0x7cfbda has no ebx-write attribution=True

TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
TSV row count: 1392706
result.txt sha256: 953dca5831804d4dac07cf1ee7cca49ee6390945dede2e567c964d4380cc9106


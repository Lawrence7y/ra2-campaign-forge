# R323X Card A Summary

Verdict: H2

The two 0x477db0-preceded stores at 0x66713f and 0x667162 are high-offset fields of the same ESI parent object. They do not show a distinct base register, a distinct allocation pattern, or a displacement band outside the same stride family as the 0x477be0-preceded slots. The only observed difference is the constructor target.

## Decisive evidence

All four key sites use the same pattern:

- 0x665fe8: lea ecx, [esi + 0x6cc]; call 0x477be0; store [esi + 0x6cc], 0x7e4dd8 at 0x665ff9
- 0x66607d: lea ecx, [esi + 0x734]; call 0x477be0; store [esi + 0x734], 0x7e4dd8 at 0x66608e
- 0x66713a: lea ecx, [esi + 0x13c8]; call 0x477db0; store [esi + 0x13c8], 0x7e4dd8 at 0x66713f
- 0x66715d: lea ecx, [esi + 0x13f0]; call 0x477db0; store [esi + 0x13f0], 0x7e4dd8 at 0x667162

ESI provenance is identical for all four sites. The function starts at 0x665650, and the only write to ESI before any of the four sites is 0x66565c: mov esi, ecx. There are zero ESI reassignments between 0x66565c and any of the four sites, and zero writes to ESI from the declared body start 0x665647 to any site. The constructor argument is formed identically by lea ecx, [esi + disp] at each site; there is no separate base register and no separate allocation pattern.

Displacement analysis supports the same conclusion. The 53 0x477be0-preceded slots span 0x0 to 0x13ac; the final peer slot is 0x13ac. The 0x477db0 slot 0x13c8 is 0x1c above 0x13ac, which is the dominant ESI-base slot stride. 0x13f0 is 0x28 above 0x13c8, but the intervening bytes 0x13e8 and 0x13ec are ordinary ESI-relative scalar stores before the second constructor call, so 0x13f0 is contiguous with the same object tail rather than a distinct band. The observed ESI-base slot deltas are 1c:36, 20:3, 24:2, 28:1, 38:3, 3c:1, 58:1, 68:1, 84:1, b8:1. The control peer stride 0x6cc to 0x734 is 0x68, but those two slots are separated by many other fields; it is not a constructor-slot stride.

H1 is rejected: no different base register provenance, no separate allocation pattern, and no distinct displacement cluster. H3 is rejected: provenance is unambiguous from the single prologue move and identical lea patterns. No runtime execution-order claim is made, and no object identity beyond the symbols mapping is claimed.

## Exact counts

- Parent body: 0x665647 to 0x667a26
- Immediate 0x7e4dd8 stores in body: 55
- 0x477be0-preceded group: 53 stores, min address 0x665b53, max address 0x67130, bases esi and ebp. One store at 0x663388 uses [ebp] with displacement 0; the other 52 use [esi + disp].
- 0x477db0-preceded group: 2 stores, min address 0x66713f, max address 0x667162, both base esi, displacements 13c8 and 13f0.
- 0x477be0 sorted displacements: 0, 358, 374, 390, 3ac, 3c8, 3e4, 43c, 458, 474, 648, 6cc, 734, c20, c58, c90, cc8, d80, d9c, db8, dd4, e10, e2c, e4c, e68, e84, ea0, ec4, ee8, f04, f20, 1158, 1174, 1194, 11b0, 11cc, 11e8, 1204, 1220, 123c, 1258, 1274, 1290, 12ac, 12c8, 12e4, 1304, 1320, 133c, 1358, 1374, 1390, 13ac
- 0x477db0 sorted displacements: 13c8, 13f0

## PE anchors

Image base is 0x400000. File offsets are VA minus 0x400000 plus the .text raw delta; for .text the observed offset equals VA minus 0x400000.

ANCHOR CALL 00665fe8 fileoff 00265fe8 bytes64 e8f31be1ff89bee0060000899edc060000c786cc060000d84d7e0089aee806000089aeec06000089aef006000089aef406000089aef806000089aefc06000089

ANCHOR STORE 00665ff9 fileoff 00265ff9 bytes64 c786cc060000d84d7e0089aee806000089aeec06000089aef006000089aef406000089aef806000089ae0007000089ae0407000089ae08070000

ANCHOR CALL 0066607d fileoff 0026607d bytes64 e85e1be1ff89be48070000899e44070000c78634070000d84d7e0089ae50070000899e58070000c7865c0700000000e03f899e60070000c78664070000000008

ANCHOR STORE 0066608e fileoff 0026608e bytes64 c78634070000d84d7e0089ae50070000899e58070000c7865c0700000000e03f899e60070000c7866407000000000840b80000f03f899e6807000089866c0700

ANCHOR CALL 0066713a fileoff 0026713a bytes64 e8710ce1ffc786c8130000d84d7e0053899ee81300008d8ef01300005389aeec130000e84e0ce1ffc786f0130000d84d7e00899e10140000899e14140000899e

ANCHOR STORE 0066713f fileoff 0026713f bytes64 c786c8130000d84d7e0053899ee81300008d8ef01300005389aeec130000e84e0ce1ffc786f0130000d84d7e00899e10140000899e14140000899e1814000089

ANCHOR CALL 0066715d fileoff 0026715d bytes64 e84e0ce1ffc786f0130000d84d7e00899e10140000899e14140000899e1814000089ae1c140000899e20140000899e24140000b90000e03f899e28140000898e

ANCHOR STORE 00667162 fileoff 00267162 bytes64 c786f0130000d84d7e00899e10140000899e14140000899e1814000089ae1c140000899e20140000899e24140000b90000e03f899e28140000898e2c140000ba

These anchors directly confirm the call bytes, the immediate dword d84d7e00, and the following ESI-relative stores.

## Symbols findings

Exactly 24 classes matched a reference to 007e4dd8, 6cc, 734, 13c8 or 13f0. Names and vfunc counts only, with no runtime identity claim:

?$BlitPlainXlat@E 5
?$TClassFactory@VParasiteClass@@ 5
?$TypeList@H 7
CheckListClass 51
ColorListClass 53
ControlClass 34
Dial8Class 34
DropListClass 46
EditClass 39
GadgetClass 33
GaugeClass 42
INIEntry@INIClass 1
ListClass 51
RTacticalClass@RadarClass 33
SBGadgetClass@SidebarClass 33
SelectClass@StripClass@SidebarClass 34
ShapeButtonClass 35
SliderClass 45
StaticButtonClass 36
TacticalClass@DisplayClass 33
TextButtonClass 38
TextLabelClass 34
ToggleClass 34
TriColorGaugeClass 44

## Controls

Positive controls:

- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e matches expected.
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 matches expected.
- symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 matches expected.
- TSV row count 1392706 matches expected.
- All four real sites present with expected call mnemonics and targets.
- All eight PE anchors produced nonempty 64-byte reads with file offsets.

Negative controls:

- Fake site 0x665fe9 absent.
- Fake site 0x66607e absent.
- Fake site 0x66713b absent.
- Fake immediate 0x7e4dd9 yields zero stores in the body.
- result.txt CR count 0 and backtick byte count 0. Reported result stats: 325 lines, 26214 bytes.
- evidence.py CR count 0 and backtick byte count 0. Reported script bytes: 11022.
- SUMMARY_X_A.md CR count 0 and backtick byte count 0.

## Turn count

Requested budget: 80 rounds. Actual tool rounds in this transcript: 45, including script writes, result regeneration, and iterative validation of the collector's self-report. Evidence was finalized before the budget was exhausted.

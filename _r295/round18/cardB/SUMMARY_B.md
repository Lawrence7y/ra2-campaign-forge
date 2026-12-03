# SUMMARY_B — S295-R18-B (hy4/exec)

## Answer

**YES** — re-pinning to measured current body bytes is a complete and minimal fix: it clears exactly the three reported FAIL groups, no other gate check changes, and FREEZE_SHA256 / GATE_VER are untouched. The positive control proves the new table still detects a below-pin section, so this is a genuine re-pin, not an artificial padding/relaxation fix.

## Gate exits

| run | exit | FAIL count |
|---|---:|---:|
| baseline (original) | 1 | 2 |
| simulated (new floor table) | 0 | 0 |
| positive control (348 pin restored to 13708) | 1 | 1 |
| negative control (original, re-run) | 1 | 2 |

## All FAIL lines

### baseline

- `FAIL  C16 section(s) hollowed out (body below per-section floor): [(348, 13706, 13708), (350, 12664, 12676)] (a section must not lose more than half its pinned body; if a section legitimately shrank, re-pin C16_FLOORS deliberately)`
- `FAIL  C16b unpinned sections 48 > 2 (ids [416, 417, 418, 419, 420, 421, 422, 423]): new sections must be pinned into C16_FLOORS deliberately, otherwise each new section silently acquires a permanent no-check ticket (same shape as claims-none)`

### simulated

- (none)

### positive control

- `FAIL  C16 section(s) hollowed out (body below per-section floor): [(348, 13706, 13708)] (a section must not lose more than half its pinned body; if a section legitimately shrank, re-pin C16_FLOORS deliberately)`

### negative control

- `FAIL  C16 section(s) hollowed out (body below per-section floor): [(348, 13706, 13708), (350, 12664, 12676)] (a section must not lose more than half its pinned body; if a section legitimately shrank, re-pin C16_FLOORS deliberately)`
- `FAIL  C16b unpinned sections 48 > 2 (ids [416, 417, 418, 419, 420, 421, 422, 423]): new sections must be pinned into C16_FLOORS deliberately, otherwise each new section silently acquires a permanent no-check ticket (same shape as claims-none)`

## Floor table

- new normalized sha256: `855db998d42e03ac8bf2ffab3ee289c4856b0f7b9da394289cce911fe93e8754`
- original normalized sha256 (verified == pinned constant): `73e67ae6616d9bb864081268b8227342316a7a84f1da7ce9cfb50fca6291b56d`
- pinned floor count: 403 -> 451 ; unpinned: 48 -> 0
- 348: measured 13706 B, old floor 13708 -> new floor 13706
- 350: measured 12664 B, old floor 12676 -> new floor 12664

### Newly pinned ids 416..463 (measured body bytes)

| id | bytes | id | bytes | id | bytes |
|---:|---:|---:|---:|---:|---:|
| 416 | 1140 | 417 | 1035 | 418 | 1012 |
| 419 | 786 | 420 | 1187 | 421 | 1837 |
| 422 | 1758 | 423 | 2144 | 424 | 2230 |
| 425 | 1329 | 426 | 2017 | 427 | 1889 |
| 428 | 1322 | 429 | 1933 | 430 | 1587 |
| 431 | 1984 | 432 | 1416 | 433 | 1323 |
| 434 | 1023 | 435 | 1141 | 436 | 1283 |
| 437 | 2660 | 438 | 2524 | 439 | 2162 |
| 440 | 773 | 441 | 683 | 442 | 1519 |
| 443 | 1141 | 444 | 1100 | 445 | 1479 |
| 446 | 1516 | 447 | 1410 | 448 | 1392 |
| 449 | 1448 | 450 | 1674 | 451 | 835 |
| 452 | 1239 | 453 | 1139 | 454 | 1274 |
| 455 | 1508 | 456 | 1396 | 457 | 1878 |
| 458 | 1228 | 459 | 1707 | 460 | 1448 |
| 461 | 2013 | 462 | 1742 | 463 | 2143 |

## Controls

- positive control: floor 348 restored to original 13708 while body stays 13706; sha recomputed; gate exit 1 with C16 hollowed FAIL present=True, C16d TAMPERED absent=True.
- negative control: original unmodified gate re-run exit 1, FAIL set identical to baseline=True.
- reverse-restore control (only intended lines changed): sim=True, pos=True.
- GATE_VER byte-identical in both variants: sim=True, pos=True (value `R166`).
- FREEZE_SHA256 byte-identical in both variants: sim=True, pos=True (value `5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61`).
- real files unchanged: R14_COMMON.md before==after=True, check_disc.py before==after=True.

## File integrity (before == after)

| file | bytes | sha256 | CR | CRLF |
|---|---:|---|---:|---:|
| R14_COMMON.md | 3382821 | `96393a7b0f525d74718d67ee53ffc1d23ba56a6eb2fe09cebf99fccff4ca150a` | 1081 | 1081 |
| check_disc.py | 78648 | `5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153` | 0 | 0 |

Live check_disc.py sha256: `5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153`


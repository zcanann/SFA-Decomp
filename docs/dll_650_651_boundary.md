# DLL 650 / 651 boundary and constant ownership

The eight `dll_28B_*Handler*` functions formerly appended to DLL 650 belong
with DLL 651's state machine. They now precede that unit's existing callbacks,
in retail function order. Both numbered slots and generated source paths are
preserved; no new TU or compiler override is introduced.

## Evidence

DLL 650's last callback ends at EN `802239A4`, where the first 651 substate
handler begins. Only DLL 651 installs these eight functions into its state and
substate tables. Their accesses describe 651's larger state, not the
EarthWalker's `0x660`-byte state.

Retail small data independently separates the units:

- `803E6CD8..803E6CEC` holds the EarthWalker's two joint pitch limits and four
  scalar parameters. Only its ten callbacks consume them.
- After natural alignment, `803E6CF0..803E6D20` holds the follower's distance
  thresholds, timer threshold, conversion double, and subsequent literals.
  The handlers and existing 651 callbacks consume this complete pool.

Compiling the corrected units naturally emits these two eight-byte-aligned
pools: 20 and 48 bytes. The old 650 split had claimed the middle 24 bytes of
651's pool while leaving both prefixes unowned. No artificial padding or
extra constant definition is needed. The nine pre-existing 651 callbacks
follow its eight handlers, with its own descriptor retained at the end.

The EarthWalker descriptor retains its already exact earlier position before
the update function's jump tables. Its `.data` extent is 124 bytes; the four
following zeros are linker alignment before the 651 descriptor. Both
descriptors and all neighboring data keep their retail addresses.

## Source reconstruction

The first four bytes in 650 are the big-endian halfwords `{0, 8}`.
[MoveLib](../src/dlls/engine/46/46.c) copies two values into the pitch
limits and defaults both yaw limits to 35 degrees.
[`objJointTracksAimAtTarget`](../src/main/objexpr.c) converts these limits
from degrees, applies them to each joint and passes the remaining rotation
to the next joint. The rest of the pool comes from ordinary float literals.
DLL 651 retains its named constants.

### EarthWalker encounters

The EN romlists contain 15 placements of [DLL 650](../src/dlls/objects/650/650.c),
each 36 bytes long. Byte `+0x19` selects the encounter. The numbers below
are local to each object definition. To check a line, follow the definition's
`sequenceMap` through the map's `OBJSEQ2C.tab` to the actor track in
`ANIMCURV.bin` and look up the text ID from command `0x0E` in
[gametext.h](../include/main/gametext.h).

| Definition | Encounter | First visit sequences | Return visit sequences |
| --- | --- | --- | --- |
| `WCKingEarth` | 1 | 0, 5–7 | 8–9 until Tricky leaves |
| `WCEarthWalk` | 0 | 0–5 | 20–21 |
| `WCEarthWalk` | 9 | 6–10 | 22–23 |
| `WCEarthWalk` | 10 | 11–15 | 24–27 by the Moon Temple |
| `WCEarthWalk` | 11 | 16–19 | 28–31 by the Sun Temple |
| `WM_deaddino` | 4–7 | 0–3 in Krazoa Palace | — |
| `WM_deaddino` | 8 | 4 at the shrine door, then 0 | — |

The Moon guide at `0x49B0D` starts with text 1343 about fading walls.
The Sun guide at `0x49B0C` starts with text 1344 about a nearby goal.
Both continue with texts 1345–1347 about blocks, the entrance and time of day.
No EN placement uses encounter 2 or 3.

`WCSeqObject` placements `0x41928` and `0x4929C` run the King's introduction
and the post-boss scene. Each sets its own latch as the sequence starts.
The earlier change in dialogue follows `SpiritDoorL` placement `0x49930`,
which sets `0xC36` when all four RedEye spirits have gone.

### Why EarthWalker uses both compare instructions

One `u32 mainGetBit(int)` declaration reproduces both forms. In EN,
`earthwalker_update` tests 21 quest results with `cmpwi` and the shrine
result at `0x802237DC` with `cmplwi`. The King check in `earthwalker_init`
adds one more `cmpwi`. All 23 read one-bit entries and test equality with
zero. Even the same bit can use either instruction. EarthWalker tests
Super Quake (`0xC55`) with `cmpwi` at `0x80223404`, while
`playerCanCastQuakeSpell` uses `cmplwi` at `0x802A9A38` (call addresses).

The Walled City dialogue uses six inline predicates, one per story flag.
For example, all five speakers ask `earthwalker_hasSuperQuake()`. The flag
is one bit wide in `BITTABLE.bin`, so returning its value as `BOOL` gives
exactly 0 or 1. On GameCube `BOOL` is `int`. MWCC GC/1.3 keeps the signed
test after inlining and leaves the result in r3. The palace guard reads
the shrine latch directly before setting it, giving the unsigned test.
The binary cannot establish the original helper boundaries. A signed
local also produces this instruction pattern, as in
[WM_Galleon_update](../src/dlls/objects/504_WM_Galleon/WM_Galleon.c).

Retail checks the map act first and stops reading flags once it picks a
line. The city soldier skips all four reads on the return visit. Three
speakers give the same line for Super Quake and finding the King, but
retail assigns the line separately in each branch. Combining the tests
with `||` removed 24 bytes from the EN update.

Run `python3 tools/orig/gamebit_compare_audit.py GSAE01 --csv build/gamebit-calls.csv`
to inspect the instruction immediately following each direct call.
Of 1,638 EN calls, 1,317 have `cmplwi r3`, 28 have `cmpwi r3`, and 293
have another instruction. All seven units with signed tests also have
unsigned ones. The same 28 signed tests across all five versions branch
only on equality or inequality.

Changing the declaration and definition to return `int` broke 492 functions
in 281 of the 324 EN calling units in an isolated MWCC rebuild. Stronger
evidence for `u32` comes from the logical right shifts of the phase counter
in [DLL 593](../src/dlls/objects/593_KT_RexFloor/KT_RexFloor.c) and the
unsigned conversion to float for the speed cap in
[DLL 529](../src/dlls/objects/529/529.c).

### DLL 651 handlers

Moving the handlers exposes their actual compiler context: 651 retains its
existing optimization profile. The velocity-magnitude expression explicitly
rounds both squared components to `f32` before addition, preserving retail's
two multiplies and separate add. Without those casts, its profile contracts
one product into a fused multiply-add. No compiler settings change.

The handlers now use `Dll28BState` from their owning header. Its previously
opaque word at `0xABC` is the random idle timer. The unrelated EarthWalker
header loses the redundant `Dll28BAiState` overlay and the handler declarations.
The retained state size is the allocation-backed `0xAC4`, rather than the old
overlay's unevidenced `0xAC8`; assertions cover the timer and route offsets.

| Version | Text boundary | 650 `.sdata2` | 651 `.sdata2` |
| --- | --- | --- | --- |
| GSAE01 | `802239A4` | `803E6CD8..803E6CEC` | `803E6CF0..803E6D20` |
| GSAE01_rev1 | `80223FF4` | `803E7970..803E7984` | `803E7988..803E79B8` |
| GSAJ01 | `80223A94` | `803E6DF8..803E6E0C` | `803E6E10..803E6E40` |
| GSAP01 | `80224104` | `803E8508..803E851C` | `803E8520..803E8550` |
| GSAP01_rev1 | `8022423C` | `803E86D0..803E86E4` | `803E86E8..803E8718` |

## Verification

All five versions preserve all 27 exact functions and all data in both units:
650 has ten functions and 144 data bytes; 651 has seventeen functions and
168 data bytes. `ninja all_source` and the native strict retail checksum pass.
The 44-byte autogenerated pool gap disappears, leaving 268 unscored data bytes
per version. The generated-path audit confirms that slots 650 and 651 retain
their existing folders and filenames.
Regional projection reproduces both complete split blocks in all four
secondary versions. The retail operand audit confirms the twelve named
constants and literals in these pools, their bytes, and fifteen paired
r2-relative references per secondary version.

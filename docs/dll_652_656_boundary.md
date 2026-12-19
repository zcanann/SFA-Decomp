# DLL 652 / 656 boundary and constant ownership

`wcpushblock_isStartCellClear` is the first function in WCPushBlock (656),
following WCBouncyCra (652). Its only caller is `wcpushblock_update`.
Both numbered slots and generated source paths remain unchanged.

The retail constant pools independently establish the boundary. Bouncy-crate
code consumes nine floats, followed by natural alignment and its conversion
double: 48 bytes at EN `803E6D20..803E6D50`. The cell test's 56-unit margin
starts the next eight-byte-aligned pool at `803E6D50`. Seventeen push-block
parameters, a conversion double, and the final `5.0f` literal complete that
84-byte pool at `803E6DA4`. The previous split put the cell test in 652,
claimed its margin there, and left the push-block parameters unowned.

Both units emit their constant pools from ordinary float literals. The
helper uses `WCLevelContInterface` to look up the block's starting cell
and checks whether the player is clear of it before the block reappears.

The 84 bytes of push-block `.data` consist of a 56-byte descriptor at
`8032AFB0` followed by the seven-entry jump table for `wcpushblock_update`
at `8032AFE8`. The four zeros at `8032B004` align WCLevelCont (653), which
owns the initial and solved tile grids starting at `8032B008`.

| Version | Text boundary | Constant-pool boundary |
| --- | --- | --- |
| GSAE01 | `802242A8` | `803E6D50` |
| GSAE01_rev1 | `802248F8` | `803E79E8` |
| GSAJ01 | `80224398` | `803E6E70` |
| GSAP01 | `80224A08` | `803E8580` |
| GSAP01_rev1 | `80224B40` | `803E8748` |

All five versions preserve all 19 exact functions and all data in both units:
652 has nine functions and 104 data bytes; 656 has ten functions and 168 data
bytes. WCLevelCont also remains exact. `ninja all_source` and the native
strict retail checksum pass. This removes 68 unscored data bytes per version,
leaving 200. Regional projection reproduces both full split blocks in all
four secondary versions. The retail operand audit confirms all 27 named
constants, their initialized bytes, and 47 paired r2-relative references per
secondary version. The generated-path audit passes for both slots.

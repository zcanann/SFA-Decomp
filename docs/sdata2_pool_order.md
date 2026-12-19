# How GC/1.3 orders a TU's `.sdata2`, and what the orphan pool ranges were

Traced 2026-09-27 against the stock GC/1.3 `mwcceppc.exe`
(`4e502c38465500d4fda8d966b268151a6c74c730508e3d9b7efd23d1a6083715`) under LLDB in the
`../mwcc` offline Docker/QEMU sandbox; every traced object was byte-identical to an untraced
compile. Addresses below are compiler virtual addresses.

## Section choice for a named `const`

`GC13_Storage_Prepare(object, size, alternate)` (`0x4b31d0`, recovered in
`../mwcc/src/versions/GC_1_3/StoragePrepare.c`) picks the read-only small section
(`.sdata2`) only when `alternate` is 1, and it returns early once `object->section > 0`, so
the first caller wins. The definition path (`0x4b2f7b`) passes 1. The code-reference path
in the storage classifier (`0x4b4030`) always pushes 0. A named constant that code
references before its definition is processed is therefore placed in `.sdata`.

## Folding

The front end folds every read of a `const` scalar whose initializer it has already seen.
`-opt off` does not change this; neither does a braced initializer, an integer
initializer, taking the address, or `static`. A const aggregate is not folded, but under
CSE its second field is reached through a base register rather than `sym+4`.

## Creation order

A literal's slot follows its creation: float literals are interned by the expression
preparation pass (call at `0x433739`, return `0x43373e`); int-to-float conversion doubles
are created later in lowering (call at `0x433936`, via `0x44f631` -> `0x4e007d` ->
`0x4e0192`). Within one function, floats always precede that function's conversion
doubles. Named definitions enter the section when they are processed.

## Deferred TUs

`-inline ...,deferred` generates code only after the whole TU is parsed, emitting
functions in reverse source order. That reconciles everything retail shows for several
DLLs:

- The source runs top-down (descriptor callbacks first, helpers last). Retail `.text`
  order is the reverse.
- Named constants are declared `extern const` at the top and defined just before the
  `ObjectDescriptor`. Reads are parsed before the initializer is known, so they stay
  unfolded, and the definition runs before any code reference, so they land in `.sdata2`
  **ahead of** every literal.
- With `auto` inlining, a small `static` helper is inlined at every call site, but its
  out-of-line copy is still generated, and generated first when it is last in the file.
  mwld strips the copy (class A in `dead_strip_census.md`); its pool entries remain. That
  is why a retail pool can open with conversion doubles that no live function creates
  first. Such a helper must create only what the pool shows first: a bare
  `(f32)value` helper for a leading conversion double.

Recovered this way: `MagicPlant` (two stripped event helpers), `284` (the shared
`gStaffReaction*` constants that `283` reads), `LanternFire`, `SpiritDoorL`,
`BombPlantSp`, `75`. `InvisibleHi` and `SpiritDoorL` also needed `x / 64.0f`: MWCC turns a
power-of-two division into a multiply by the reciprocal, which retail's `0.015625` came
from, and a `* 0.015625f` literal is hoisted differently.

## Unresolved external constant declarations

C rejects `extern f32 x;` followed by `const f32 x = ...;` in one TU. For
`WCBouncyCra`, plain `extern f32` declarations reproduced retail's code, while
changing them to `extern const` changed register allocation. This was previously
interpreted as evidence that the definitions belonged to another TU. That
conclusion was too strong. A launch-speed helper reproduces both code and
data using ordinary float literals.

Neither an external declaration in reconstructed source nor a qualifier-induced
register change establishes an original boundary. The remaining asteroid pair
is now recovered in its complete initialization pool below.
The former `650` gap is resolved by the independently aligned pools and handler
ownership at the [650 / 651 boundary](dll_650_651_boundary.md).
The push-block pool is resolved by the [652 / 656 boundary](dll_652_656_boundary.md).
Arwing's tuning values belong to its existing TU, as recovered below.

## Bouncy-crate constant ownership

`WCBouncyCra_getLaunchSpeed` is a small `static` function before the callbacks.
GC/1.3 emits its seven float literals in order (10000, 0, 200, 2, 500, 300, 1)
and inlines the call in `WCBouncyCra_update`. The renderer reuses the 1.0f
slot. The linker discards the standalone 140-byte helper body, leaving the
nine retail callbacks. Explicit `static inline` puts the renderer's 1.0f first
instead. The `gBouncyCrate*` labels in the retail symbol configs identify
literal slots. The source no longer needs nine globals or address casts.

Gravity and restitution follow the launch literals. Four bytes of alignment
precede the cooldown conversion double, bringing the pool to 48 bytes.
The [boundary audit](dll_652_656_boundary.md) places the next float and
cell test in WCPushBlock.

| Version | Complete `.sdata2` range |
| --- | --- |
| GSAE01 | `803E6D20..803E6D50` |
| GSAE01_rev1 | `803E79B8..803E79E8` |
| GSAJ01 | `803E6E40..803E6E70` |
| GSAP01 | `803E8550..803E8580` |
| GSAP01_rev1 | `803E8718..803E8748` |

After the boundary correction, all five versions retain nine exact functions
and own 104 exact data bytes. Both `ninja all_source` and the native strict
retail checksum pass with the complete pool linked from source. Regional
projection and the combined retail operand audit are recorded in the boundary
report.

## Asteroid render-scale recovery (2026-09-29)

The renderer's separate `gWorldAsteroidsRenderScale` reference does not need an
external definition. Replacing it with the `1.0f` render argument preserves all
nine functions and emits the exact eight-byte prefix at EN
`0x803E65D0..0x803E65D8`: the scale literal followed by natural alignment for the
existing conversion double. The claimed pool now spans
`0x803E65D0..0x803E65EC` (28 bytes), and the complete unit owns 84 exact data bytes.
The preceding word at `0x803E65CC` remains outside this unit.

The two trailing orbit constants are a different case. Replacing both with
`80.0f` and `145.0f` moves the radius multiplication and integer conversion past
the random-number calls, requires saving an additional floating-point register,
and changes their pool order. That probe is not retained; the complete named
initialization pool below resolves the pair. No artificial data definitions or
compiler changes are used for the render scale.

All five versions pass `ninja all_source` and the native strict retail checksum
with the expanded pool linked from source. Each has nine exact functions and
84 exact data bytes. Regional projection reproduces the expanded ranges, and
the small-data operand audit confirms the scale's retail address and bytes in
each secondary version. The source and canonical header pass clang-format.

## Arwing tuning pool (2026-09-29)

Arwing's 38 named tuning floats follow its 164-byte anonymous literal pool.
Defining them immediately before `arwarwing_initAttachments`, their first
consumer in source order, reproduces that layout. Earlier functions have
already emitted all anonymous literals needed by the later functions. Address
reads preserve the named constants without folding them into duplicate literals.
Definitions at the head of the file put the named pool too early; definitions
after their consumers let those references select writable small data first.
Neither failed placement establishes a separate source file.

The constants retain external linkage to preserve definition order, but no
other TU consumes them. The old public `extern f32` declarations are removed.
No code boundary, descriptor position, compiler setting, or generated path
changes. The resulting `.sdata2` is 316 bytes; the following four zeros are
natural alignment before DLL 667.

| Version | Complete `.sdata2` range |
| --- | --- |
| GSAE01 | `803E6EC8..803E7004` |
| GSAE01_rev1 | `803E7B60..803E7C9C` |
| GSAJ01 | `803E6FE8..803E7124` |
| GSAP01 | `803E86F8..803E8834` |
| GSAP01_rev1 | `803E88C0..803E89FC` |

All five versions retain 54 exact functions and now own 852 exact data bytes.
Both `ninja all_source` and the native strict retail checksum pass. Regional
projection reproduces the complete unit's ranges. The former 156-byte gap
disappears, leaving 44 unscored data bytes per version: the asteroid pair and
alignment, render/graphics small BSS, and the existing 24-byte metadata report
limitations.
The independent retail operand audit confirms all 38 constants, their bytes,
and 62 paired r2-relative references in each secondary version.

## Asteroid initialization pool (2026-09-29)

The five initialization values are now private `static const f32` definitions:
zero, the discarded random call's limit scale and base (33 and 7), and the
orbit-radius variation and base (80 and 145). Each read goes through its address.
This preserves retail scheduling and avoids additional anonymous literals.
The random call's result is deliberately discarded, as in retail; the call
still advances the RNG.

Static emission follows use processing: the pool stores 0, 7, 33, 80, 145 after
the renderer's scale and the update function's conversion double. Non-static
definitions in declaration order swap 7 and 33; defining only the last pair
puts them ahead of the initialization literals. The complete private pool
reproduces all bytes without changing the TU or forcing sections.

| Version | Complete `.sdata2` range |
| --- | --- |
| GSAE01 | `803E65D0..803E65F4` |
| GSAE01_rev1 | `803E7268..803E728C` |
| GSAJ01 | `803E66F0..803E6714` |
| GSAP01 | `803E7DF0..803E7E14` |
| GSAP01_rev1 | `803E7FB8..803E7FDC` |

All five versions retain nine exact functions and now own 92 exact data bytes.
`ninja all_source` and the native strict retail checksum pass. The four zeros
after the 36-byte pool are linker alignment before the following unit. This
removes the last unassigned floating-point pool, leaving 32 unscored data bytes
per version: eight bytes of render/graphics BSS and 24 bytes of metadata.
Regional projection reproduces the complete unit. The retail operand audit
confirms all five constants, their bytes, and six paired r2-relative references
per secondary version. The generated source-path audit also passes.

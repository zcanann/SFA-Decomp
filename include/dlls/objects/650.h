#ifndef DLLS_OBJECTS_650_H_
#define DLLS_OBJECTS_650_H_

#include "dlls/object_descriptor.h"
#include "game/objects/object.h"
#include "game/objects/object_setup.h"
#include "main/dll/dll_002E_moveLib.h"
#include "main/objHitReact.h"
#include "main/objprint_character_api.h"
#include "main/objseq.h"

typedef struct EarthWalkerPitchLimits {
    s16 degrees[2];
} EarthWalkerPitchLimits;

STATIC_ASSERT(sizeof(EarthWalkerPitchLimits) == 4);

typedef struct EarthWalkerPlacement {
    ObjPlacement base;
    s8 yaw;
    u8 encounterType;
    u8 unk1A[0xA];
} EarthWalkerPlacement;

STATIC_ASSERT(sizeof(EarthWalkerPlacement) == 0x24);
STATIC_ASSERT(offsetof(EarthWalkerPlacement, base) == 0x00);
STATIC_ASSERT(offsetof(EarthWalkerPlacement, yaw) == 0x18);
STATIC_ASSERT(offsetof(EarthWalkerPlacement, encounterType) == 0x19);

typedef struct EarthWalkerState {
    MoveLibState moveLib;
    CharacterEyeAnimState eyeAnimState;
    u8 unk64C[0x8];
    f32 hitReactStepScale;
    u8 interactionState;
    u8 flags;
    u8 hitReactState;
    u8 encounterType;
    s8 lastSequence;
    u8 pad65D[3];
} EarthWalkerState;

STATIC_ASSERT(sizeof(EarthWalkerState) == 0x660);
STATIC_ASSERT(offsetof(EarthWalkerState, moveLib) == 0x00);
STATIC_ASSERT(offsetof(EarthWalkerState, moveLib.phase) == 0x600);
STATIC_ASSERT(offsetof(EarthWalkerState, moveLib.pointCount) == 0x610);
STATIC_ASSERT(offsetof(EarthWalkerState, moveLib.modeBits) == 0x611);
STATIC_ASSERT(offsetof(EarthWalkerState, eyeAnimState) == 0x624);
STATIC_ASSERT(offsetof(EarthWalkerState, hitReactStepScale) == 0x654);
STATIC_ASSERT(offsetof(EarthWalkerState, interactionState) == 0x658);
STATIC_ASSERT(offsetof(EarthWalkerState, flags) == 0x659);
STATIC_ASSERT(offsetof(EarthWalkerState, hitReactState) == 0x65A);
STATIC_ASSERT(offsetof(EarthWalkerState, encounterType) == 0x65B);
STATIC_ASSERT(offsetof(EarthWalkerState, lastSequence) == 0x65C);

extern ObjHitReactEntry gEarthWalkerHitReactEntries[1];
extern ObjectDescriptor gEarthWalkerObjDescriptor;

int earthwalker_seqFn(GameObject* obj, GameObject* sourceObj, ObjSeqState* animUpdate, int shouldAdvanceMove);
int earthwalker_getExtraSize(void);
int earthwalker_getObjectTypeId(void);
void earthwalker_free(void);
void earthwalker_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible);
void earthwalker_hitDetect(GameObject* obj);
void earthwalker_update(GameObject* obj);
void earthwalker_init(GameObject* obj, EarthWalkerPlacement* setup);
void earthwalker_release(void);
void earthwalker_initialise(void);

#endif /* DLLS_OBJECTS_650_H_ */

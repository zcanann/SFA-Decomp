#ifndef DLLS_OBJECTS_659_H_
#define DLLS_OBJECTS_659_H_

#include "dlls/object_descriptor.h"
#include "game/objects/object_fwd.h"
#include "game/objects/object_setup.h"

typedef struct ObjSeqState ObjSeqState;

typedef struct SunTempleSetup {
    ObjPlacement base;
    u8 rotXByte;
    u8 rotYByte;
    u8 rotZByte;
    u8 flags;
    s16 activationGameBit;
    s16 requiredItemId;
    s8 sequenceSlot;
    s8 modelIndex;
    s16 gateGameBit;
    s16 restartFrame;
    u8 pad26[2];
} SunTempleSetup;

typedef struct SunTempleState {
    u8 active;
    u8 mapAct;
} SunTempleState;

STATIC_ASSERT(offsetof(SunTempleSetup, base) == 0x00);
STATIC_ASSERT(offsetof(SunTempleSetup, rotXByte) == 0x18);
STATIC_ASSERT(offsetof(SunTempleSetup, rotYByte) == 0x19);
STATIC_ASSERT(offsetof(SunTempleSetup, rotZByte) == 0x1A);
STATIC_ASSERT(offsetof(SunTempleSetup, flags) == 0x1B);
STATIC_ASSERT(offsetof(SunTempleSetup, activationGameBit) == 0x1C);
STATIC_ASSERT(offsetof(SunTempleSetup, requiredItemId) == 0x1E);
STATIC_ASSERT(offsetof(SunTempleSetup, sequenceSlot) == 0x20);
STATIC_ASSERT(offsetof(SunTempleSetup, modelIndex) == 0x21);
STATIC_ASSERT(offsetof(SunTempleSetup, gateGameBit) == 0x22);
STATIC_ASSERT(offsetof(SunTempleSetup, restartFrame) == 0x24);
STATIC_ASSERT(sizeof(SunTempleSetup) == 0x28);

STATIC_ASSERT(sizeof(SunTempleState) == 0x02);
STATIC_ASSERT(offsetof(SunTempleState, active) == 0x00);
STATIC_ASSERT(offsetof(SunTempleState, mapAct) == 0x01);

extern ObjectDescriptor gSunTempleObjDescriptor;

int suntemple_animEventCallback(GameObject* obj, int unused, ObjSeqState* seq);
int suntemple_getExtraSize(void);
int suntemple_getObjectTypeId(void);
void suntemple_free(void);
void suntemple_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible);
void suntemple_hitDetect(GameObject* obj);
void suntemple_update(GameObject* obj);
void suntemple_init(GameObject* obj, SunTempleSetup* setup);
void suntemple_release(void);
void suntemple_initialise(void);

#endif /* DLLS_OBJECTS_659_H_ */

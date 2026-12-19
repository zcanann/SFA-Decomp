#ifndef DLLS_OBJECTS_655_WCPRESSURES_H_
#define DLLS_OBJECTS_655_WCPRESSURES_H_

#include "dlls/object_descriptor.h"
#include "game/objects/object_fwd.h"
#include "game/objects/object_setup.h"

typedef struct ObjSeqState ObjSeqState;

#define WCPRESSURES_TRACKED_COUNT 10

/* Only the accessed prefix is known. No EN placement establishes the full size. */
typedef struct WCPressureSwitchSetup {
    ObjPlacement base;
    u8 rotXByte;
    u8 modelIndex;
    s16 pressedBit;
    u8 pressDepth;
    u8 triggerHeight;
    u8 pad1E[2];
    s16 enableBit;
} WCPressureSwitchSetup;

typedef struct WCPressureSwitchSavedPos {
    f32 x;
    f32 z;
} WCPressureSwitchSavedPos;

typedef struct WCPressureSwitchState {
    s8 contactTimer;
    s8 mode;
    u8 pad02[2];
    GameObject* trackedObjects[WCPRESSURES_TRACKED_COUNT];
    WCPressureSwitchSavedPos savedPos[WCPRESSURES_TRACKED_COUNT];
} WCPressureSwitchState;

STATIC_ASSERT(sizeof(WCPressureSwitchSavedPos) == 0x08);
STATIC_ASSERT(sizeof(WCPressureSwitchState) == 0x7C);
STATIC_ASSERT(offsetof(WCPressureSwitchState, contactTimer) == 0x00);
STATIC_ASSERT(offsetof(WCPressureSwitchState, mode) == 0x01);
STATIC_ASSERT(offsetof(WCPressureSwitchState, trackedObjects) == 0x04);
STATIC_ASSERT(offsetof(WCPressureSwitchState, savedPos[0].x) == 0x2C);
STATIC_ASSERT(offsetof(WCPressureSwitchState, savedPos[0].z) == 0x30);

STATIC_ASSERT(offsetof(WCPressureSwitchSetup, base) == 0x00);
STATIC_ASSERT(offsetof(WCPressureSwitchSetup, base.posX) == 0x08);
STATIC_ASSERT(offsetof(WCPressureSwitchSetup, base.posY) == 0x0C);
STATIC_ASSERT(offsetof(WCPressureSwitchSetup, base.posZ) == 0x10);
STATIC_ASSERT(offsetof(WCPressureSwitchSetup, rotXByte) == 0x18);
STATIC_ASSERT(offsetof(WCPressureSwitchSetup, modelIndex) == 0x19);
STATIC_ASSERT(offsetof(WCPressureSwitchSetup, pressedBit) == 0x1A);
STATIC_ASSERT(offsetof(WCPressureSwitchSetup, pressDepth) == 0x1C);
STATIC_ASSERT(offsetof(WCPressureSwitchSetup, triggerHeight) == 0x1D);
STATIC_ASSERT(offsetof(WCPressureSwitchSetup, enableBit) == 0x20);

extern ObjectDescriptor gWCPressureSObjDescriptor;

int wcpressures_getExtraSize(void);
int wcpressures_SeqFn(GameObject* obj, int unused, ObjSeqState* animUpdate);
int wcpressures_getObjectTypeId(GameObject* obj);
void wcpressures_free(GameObject* obj);
void wcpressures_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible);
void wcpressures_hitDetect(void);
void wcpressures_update(GameObject* obj);
void wcpressures_init(GameObject* obj, WCPressureSwitchSetup* setup);
void wcpressures_release(void);
void wcpressures_initialise(void);

#endif /* DLLS_OBJECTS_655_WCPRESSURES_H_ */

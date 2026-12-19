#ifndef DLLS_OBJECTS_656_WCPUSHBLOCK_H_
#define DLLS_OBJECTS_656_WCPUSHBLOCK_H_

#include "dlls/object_descriptor.h"
#include "game/objects/object_fwd.h"
#include "game/objects/object_setup.h"

typedef struct WCPushBlockSetup {
    ObjPlacement base;
    u8 pad18;
    s8 modelIndex;
    s16 blockId;
    u8 pad1C[8];
} WCPushBlockSetup;

typedef struct WCPushBlockFlags {
    u8 phase : 3;
    u8 slideSoundActive : 1;
    u8 pad : 4;
} WCPushBlockFlags;

typedef struct WCPushBlockState {
    u8 pad00[0x268];
    GameObject* controller;
    f32 targetX;
    f32 targetZ;
    f32 baseY;
    f32 bobY;
    u16 bobAngle;
    s16 cellX;
    s16 cellZ;
    u8 pushDir;
    u8 blockId;
    u8 moveResult;
    WCPushBlockFlags flags;
    u8 pad286[2];
} WCPushBlockState;

STATIC_ASSERT(sizeof(WCPushBlockSetup) == 0x24);
STATIC_ASSERT(offsetof(WCPushBlockSetup, base) == 0x00);
STATIC_ASSERT(offsetof(WCPushBlockSetup, base.posY) == 0x0C);
STATIC_ASSERT(offsetof(WCPushBlockSetup, modelIndex) == 0x19);
STATIC_ASSERT(offsetof(WCPushBlockSetup, blockId) == 0x1A);

STATIC_ASSERT(sizeof(WCPushBlockFlags) == 1);
STATIC_ASSERT(sizeof(WCPushBlockState) == 0x288);
STATIC_ASSERT(offsetof(WCPushBlockState, controller) == 0x268);
STATIC_ASSERT(offsetof(WCPushBlockState, targetX) == 0x26C);
STATIC_ASSERT(offsetof(WCPushBlockState, targetZ) == 0x270);
STATIC_ASSERT(offsetof(WCPushBlockState, baseY) == 0x274);
STATIC_ASSERT(offsetof(WCPushBlockState, bobY) == 0x278);
STATIC_ASSERT(offsetof(WCPushBlockState, bobAngle) == 0x27C);
STATIC_ASSERT(offsetof(WCPushBlockState, cellX) == 0x27E);
STATIC_ASSERT(offsetof(WCPushBlockState, cellZ) == 0x280);
STATIC_ASSERT(offsetof(WCPushBlockState, pushDir) == 0x282);
STATIC_ASSERT(offsetof(WCPushBlockState, blockId) == 0x283);
STATIC_ASSERT(offsetof(WCPushBlockState, moveResult) == 0x284);
STATIC_ASSERT(offsetof(WCPushBlockState, flags) == 0x285);

extern ObjectDescriptor gWCPushBlockObjDescriptor;

int wcpushblock_isStartCellClear(GameObject* obj, WCPushBlockState* state, GameObject* player);
int wcpushblock_getExtraSize(void);
int wcpushblock_getObjectTypeId(GameObject* obj);
void wcpushblock_free(void);
void wcpushblock_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible);
void wcpushblock_hitDetect(void);
void wcpushblock_update(GameObject* obj);
void wcpushblock_init(GameObject* obj, WCPushBlockSetup* setup);
void wcpushblock_release(void);
void wcpushblock_initialise(void);

#endif /* DLLS_OBJECTS_656_WCPUSHBLOCK_H_ */

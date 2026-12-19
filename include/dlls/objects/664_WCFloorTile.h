#ifndef DLLS_OBJECTS_664_WCFLOORTILE_H_
#define DLLS_OBJECTS_664_WCFLOORTILE_H_

#include "dlls/object_descriptor.h"
#include "game/objects/object_fwd.h"
#include "game/objects/object_setup.h"

typedef struct WcFloorTileSetup {
    ObjPlacement base;
    u8 pad18[2];
    s16 lineParam;
    u8 pad1C[8];
} WcFloorTileSetup;

typedef struct WcFloorTileState {
    f32 shakeTime;
    s16 shakeAmplitude;
    u8 phase;
    u8 flags;
} WcFloorTileState;

STATIC_ASSERT(sizeof(WcFloorTileSetup) == 0x24);
STATIC_ASSERT(offsetof(WcFloorTileSetup, base) == 0x00);
STATIC_ASSERT(offsetof(WcFloorTileSetup, base.posY) == 0x0C);
STATIC_ASSERT(offsetof(WcFloorTileSetup, lineParam) == 0x1A);

STATIC_ASSERT(sizeof(WcFloorTileState) == 0x08);
STATIC_ASSERT(offsetof(WcFloorTileState, shakeTime) == 0x00);
STATIC_ASSERT(offsetof(WcFloorTileState, shakeAmplitude) == 0x04);
STATIC_ASSERT(offsetof(WcFloorTileState, phase) == 0x06);
STATIC_ASSERT(offsetof(WcFloorTileState, flags) == 0x07);

extern ObjectDescriptor gWCFloorTileObjDescriptor;

int wcfloortile_getExtraSize(void);
int wcfloortile_getObjectTypeId(void);
void wcfloortile_free(void);
void wcfloortile_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible);
void wcfloortile_hitDetect(void);
void wcfloortile_update(GameObject* obj);
void wcfloortile_init(GameObject* obj);
void wcfloortile_release(void);
void wcfloortile_initialise(void);

#endif /* DLLS_OBJECTS_664_WCFLOORTILE_H_ */

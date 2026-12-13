#ifndef DLLS_OBJECTS_657_WCTILE_H_
#define DLLS_OBJECTS_657_WCTILE_H_

#include "dlls/object_descriptor.h"
#include "game/objects/object_fwd.h"
#include "game/objects/object_setup.h"

typedef struct WCTileSetup {
    ObjPlacement base;
    u8 pad18;
    s8 modelIndex;
    s16 markerId;
    u8 pad1C[8];
} WCTileSetup;

typedef struct WCTileState {
    GameObject* controller;
    s16 cellX;
    s16 cellZ;
    s16 markerId;
    s16 mode;
} WCTileState;

STATIC_ASSERT(sizeof(WCTileSetup) == 0x24);
STATIC_ASSERT(offsetof(WCTileSetup, base) == 0x00);
STATIC_ASSERT(offsetof(WCTileSetup, base.posY) == 0x0C);
STATIC_ASSERT(offsetof(WCTileSetup, modelIndex) == 0x19);
STATIC_ASSERT(offsetof(WCTileSetup, markerId) == 0x1A);

STATIC_ASSERT(sizeof(WCTileState) == 0x0C);
STATIC_ASSERT(offsetof(WCTileState, controller) == 0x00);
STATIC_ASSERT(offsetof(WCTileState, cellX) == 0x04);
STATIC_ASSERT(offsetof(WCTileState, cellZ) == 0x06);
STATIC_ASSERT(offsetof(WCTileState, markerId) == 0x08);
STATIC_ASSERT(offsetof(WCTileState, mode) == 0x0A);

extern ObjectDescriptor gWCTileObjDescriptor;

int wctile_getExtraSize(void);
int wctile_getObjectTypeId(GameObject* obj);
void wctile_free(void);
void wctile_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible);
void wctile_hitDetect(void);
void wctile_update(GameObject* obj);
void wctile_init(GameObject* obj, WCTileSetup* setup);
void wctile_release(void);
void wctile_initialise(void);

#endif /* DLLS_OBJECTS_657_WCTILE_H_ */

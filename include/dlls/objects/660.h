#ifndef DLLS_OBJECTS_660_H_
#define DLLS_OBJECTS_660_H_

#include "dlls/object_descriptor.h"
#include "game/objects/object_fwd.h"
#include "game/objects/object_setup.h"

typedef struct WCTempleLiftSetup {
    ObjPlacement base;
    s8 rotXByte;
    u8 pad19[0xB];
} WCTempleLiftSetup;

typedef struct WCTempleLiftState {
    f32 timer;
    u8 nextSequence;
    u8 pad05[3];
} WCTempleLiftState;

STATIC_ASSERT(sizeof(WCTempleLiftSetup) == 0x24);
STATIC_ASSERT(offsetof(WCTempleLiftSetup, base) == 0x00);
STATIC_ASSERT(offsetof(WCTempleLiftSetup, rotXByte) == 0x18);

STATIC_ASSERT(sizeof(WCTempleLiftState) == 0x08);
STATIC_ASSERT(offsetof(WCTempleLiftState, timer) == 0x00);
STATIC_ASSERT(offsetof(WCTempleLiftState, nextSequence) == 0x04);

extern ObjectDescriptor gWCTempleLiftObjDescriptor;

int wctemplelift_getExtraSize(void);
int wctemplelift_getObjectTypeId(void);
void wctemplelift_free(void);
void wctemplelift_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible);
void wctemplelift_hitDetect(void);
void wctemplelift_update(GameObject* obj);
void wctemplelift_init(GameObject* obj, WCTempleLiftSetup* setup);
void wctemplelift_release(void);
void wctemplelift_initialise(void);

#endif /* DLLS_OBJECTS_660_H_ */

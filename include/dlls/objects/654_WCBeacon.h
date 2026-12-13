#ifndef DLLS_OBJECTS_654_WCBEACON_H_
#define DLLS_OBJECTS_654_WCBEACON_H_

#include "dlls/object_descriptor.h"
#include "game/objects/object_fwd.h"
#include "game/objects/object_setup.h"

typedef struct WCBeaconSetup {
    ObjPlacement base;
    s8 rotXByte;
    s8 modelIndex;
    u8 pad1A[4];
    s16 puzzleSolvedBit;
    s16 puzzleActiveBit;
    u8 pad22[2];
} WCBeaconSetup;

typedef struct WCBeaconState {
    f32 ignitionTimer;
    u8 phase;
    u8 flameReceived;
    u8 pad06[2];
} WCBeaconState;

STATIC_ASSERT(sizeof(WCBeaconSetup) == 0x24);
STATIC_ASSERT(offsetof(WCBeaconSetup, base) == 0x00);
STATIC_ASSERT(offsetof(WCBeaconSetup, rotXByte) == 0x18);
STATIC_ASSERT(offsetof(WCBeaconSetup, modelIndex) == 0x19);
STATIC_ASSERT(offsetof(WCBeaconSetup, puzzleSolvedBit) == 0x1E);
STATIC_ASSERT(offsetof(WCBeaconSetup, puzzleActiveBit) == 0x20);

STATIC_ASSERT(sizeof(WCBeaconState) == 0x08);
STATIC_ASSERT(offsetof(WCBeaconState, ignitionTimer) == 0x00);
STATIC_ASSERT(offsetof(WCBeaconState, phase) == 0x04);
STATIC_ASSERT(offsetof(WCBeaconState, flameReceived) == 0x05);

extern ObjectDescriptor gWCBeaconObjDescriptor;

int wcbeacon_flameTargetCallback(GameObject* obj, int unusedAmount);
int wcbeacon_getExtraSize(void);
int wcbeacon_getObjectTypeId(GameObject* obj);
void wcbeacon_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible);
void wcbeacon_update(GameObject* obj);
void wcbeacon_init(GameObject* obj, WCBeaconSetup* setup);

#endif /* DLLS_OBJECTS_654_WCBEACON_H_ */

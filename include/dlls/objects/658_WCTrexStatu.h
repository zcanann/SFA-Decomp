#ifndef DLLS_OBJECTS_658_WCTREXSTATU_H_
#define DLLS_OBJECTS_658_WCTREXSTATU_H_

#include "dlls/object_descriptor.h"
#include "game/objects/object_fwd.h"
#include "game/objects/object_setup.h"

typedef struct ObjSeqState ObjSeqState;

typedef struct WCTrexStatueSetup {
    ObjPlacement base;
    s8 rotXByte;
    s8 modelIndex;
    u8 pad1A[4];
    s16 toothUsedBit;
    u8 pad20[4];
} WCTrexStatueSetup;

STATIC_ASSERT(sizeof(WCTrexStatueSetup) == 0x24);
STATIC_ASSERT(offsetof(WCTrexStatueSetup, base) == 0x00);
STATIC_ASSERT(offsetof(WCTrexStatueSetup, rotXByte) == 0x18);
STATIC_ASSERT(offsetof(WCTrexStatueSetup, modelIndex) == 0x19);
STATIC_ASSERT(offsetof(WCTrexStatueSetup, toothUsedBit) == 0x1E);

extern ObjectDescriptor gWCTrexStatuObjDescriptor;

int wctrexstatu_animEventCallback(GameObject* obj, int unused, ObjSeqState* seq);
int wctrexstatu_getExtraSize(void);
int wctrexstatu_getObjectTypeId(GameObject* obj);
void wctrexstatu_free(void);
void wctrexstatu_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible);
void wctrexstatu_hitDetect(GameObject* obj);
void wctrexstatu_update(void);
void wctrexstatu_init(GameObject* obj, WCTrexStatueSetup* setup, int initFlags);
void wctrexstatu_release(void);
void wctrexstatu_initialise(void);

#endif /* DLLS_OBJECTS_658_WCTREXSTATU_H_ */

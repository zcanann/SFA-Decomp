#ifndef DLLS_OBJECTS_661_WCAPERTURES_H_
#define DLLS_OBJECTS_661_WCAPERTURES_H_

#include "dlls/object_descriptor.h"
#include "game/objects/object_fwd.h"
#include "game/objects/object_setup.h"
#include "main/model_light.h"

typedef struct ObjSeqState ObjSeqState;

typedef struct WCApertureSetup {
    ObjPlacement base;
    s8 rotXByte;
    s8 modelIndex;
    u8 pad1A[4];
    s16 solvedBit;
    s16 armedBit;
    u8 pad22[2];
} WCApertureSetup;

typedef struct WCApertureState {
    ModelLight* light;
    s16 targetAlpha;
    u8 mode;
    u8 flags;
} WCApertureState;

STATIC_ASSERT(sizeof(WCApertureSetup) == 0x24);
STATIC_ASSERT(offsetof(WCApertureSetup, base) == 0x00);
STATIC_ASSERT(offsetof(WCApertureSetup, rotXByte) == 0x18);
STATIC_ASSERT(offsetof(WCApertureSetup, modelIndex) == 0x19);
STATIC_ASSERT(offsetof(WCApertureSetup, solvedBit) == 0x1E);
STATIC_ASSERT(offsetof(WCApertureSetup, armedBit) == 0x20);

STATIC_ASSERT(sizeof(WCApertureState) == 0x08);
STATIC_ASSERT(offsetof(WCApertureState, light) == 0x00);
STATIC_ASSERT(offsetof(WCApertureState, targetAlpha) == 0x04);
STATIC_ASSERT(offsetof(WCApertureState, mode) == 0x06);
STATIC_ASSERT(offsetof(WCApertureState, flags) == 0x07);

extern ObjectDescriptor gWCApertureSObjDescriptor;

int wcapertures_animEventCallback(GameObject* obj, int unused, ObjSeqState* seq);
int wcapertures_getExtraSize(void);
int wcapertures_getObjectTypeId(GameObject* obj);
void wcapertures_free(GameObject* obj);
void wcapertures_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible);
void wcapertures_hitDetect(GameObject* obj);
void wcapertures_update(GameObject* obj);
void wcapertures_init(GameObject* obj, WCApertureSetup* setup);
void wcapertures_release(void);
void wcapertures_initialise(void);

#endif /* DLLS_OBJECTS_661_WCAPERTURES_H_ */

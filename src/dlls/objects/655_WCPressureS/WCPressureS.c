/*
 * WCPressureS (DLL 655). A contact above the switch starts the descent.
 * Once down, the switch stays latched until its pressed bit is cleared.
 */
#include "dlls/objects/655_WCPressureS.h"

#include "game/objects/object.h"
#include "main/audio/sfx_play_api.h"
#include "main/audio/sfx_trigger_ids.h"
#include "main/debug.h"
#include "main/frame_timing.h"
#include "main/gamebits.h"
#include "main/object_render.h"
#include "main/objseq.h"
#include "main/objtexture.h"
#include "main/objtype.h"
#include "sys/objects.h"

#define WCPRESSURES_OBJECT_GROUP  0x31
#define WCPRESSURES_TEXTURE_SHIFT 8

enum WCPressureSwitchMode {
    WCPRESSURES_MODE_RAISED = 0,
    WCPRESSURES_MODE_RISING = 1,
    WCPRESSURES_MODE_PRESSED = 2,
    WCPRESSURES_MODE_LOWERING = 3,
};

enum WCPressureSwitchEvent {
    WCPRESSURES_CALLBACK_NONE = 0,
    WCPRESSURES_CALLBACK_SNAPSHOT_POSITIONS = 1,
    WCPRESSURES_CALLBACK_RESET = 2,
};

enum WCPressureSwitchTexture {
    WCPRESSURES_TEXTURE_DEFAULT = 0,
    WCPRESSURES_TEXTURE_PRESSED = 1,
};

ObjectDescriptor gWCPressureSObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_10_SLOTS,
    wcpressures_initialise,
    wcpressures_release,
    0,
    (ObjectDescriptorCallback)wcpressures_init,
    (ObjectDescriptorCallback)wcpressures_update,
    wcpressures_hitDetect,
    (ObjectDescriptorCallback)wcpressures_render,
    (ObjectDescriptorCallback)wcpressures_free,
    (ObjectDescriptorCallback)wcpressures_getObjectTypeId,
    wcpressures_getExtraSize,
};

int wcpressures_SeqFn(GameObject* obj, int unused, ObjSeqState* animUpdate) {
    WCPressureSwitchState* state = obj->extra;
    WCPressureSwitchSetup* setup = (WCPressureSwitchSetup*)obj->anim.placementData;
    u8 i;

    if (animUpdate->curEventId == WCPRESSURES_CALLBACK_SNAPSHOT_POSITIONS) {
        for (i = 0; i < WCPRESSURES_TRACKED_COUNT; i++) {
            if (state->trackedObjects[i] != NULL) {
                state->savedPos[i].x = state->trackedObjects[i]->anim.localPosX;
                state->savedPos[i].z = state->trackedObjects[i]->anim.localPosZ;
            }
        }

        animUpdate->curEventId = WCPRESSURES_CALLBACK_NONE;
    } else if (animUpdate->curEventId == WCPRESSURES_CALLBACK_RESET) {
        for (i = 0; i < WCPRESSURES_TRACKED_COUNT; i++) {
            state->trackedObjects[i] = NULL;
        }

        /* Retail writes Z twice and leaves X unchanged. */
        obj->anim.localPosZ = setup->base.posX;
        obj->anim.localPosY = setup->base.posY;
        obj->anim.localPosZ = setup->base.posZ;
        mainSetBits(setup->pressedBit, 0);
        animUpdate->curEventId = WCPRESSURES_CALLBACK_NONE;
    }

    return 0;
}

int wcpressures_getExtraSize(void) {
    return sizeof(WCPressureSwitchState);
}

int wcpressures_getObjectTypeId(GameObject* obj) {
    WCPressureSwitchSetup* setup = (WCPressureSwitchSetup*)obj->anim.placementData;

    int modelIndex = setup->modelIndex;
    if (modelIndex >= obj->anim.modelInstance->modelCount) {
        modelIndex = 0;
    }

    return (modelIndex << 11) | 0x0400;
}

void wcpressures_free(GameObject* obj) {
    objFreeObjectType(obj, WCPRESSURES_OBJECT_GROUP);
}

void wcpressures_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible) {
    if (visible == 0) {
        return;
    }

    objRenderModelAndHitVolumes(obj, p2, p3, p4, p5, 1.0f);
}

void wcpressures_hitDetect(void) {
}

static inline void wcpressures_addTrackedObject(GameObject* obj, GameObject* trackedObject) {
    WCPressureSwitchState* state = obj->extra;
    WCPressureSwitchSavedPos* positions;
    u8 trackedIndex = 0;

    /*
     * Retail skips slot 9 even when empty. If the first nine slots are
     * full, the search continues into savedPos. At index 10 the pointer
     * aliases savedPos[0].x and the position falls past the 0x7C state.
     */
    while (state->trackedObjects[trackedIndex] != NULL || trackedIndex == WCPRESSURES_TRACKED_COUNT - 1) {
        trackedIndex++;
    }
    state->trackedObjects[trackedIndex] = trackedObject;
    positions = state->savedPos;
    positions[trackedIndex].x = trackedObject->anim.localPosX;
    positions[trackedIndex].z = trackedObject->anim.localPosZ;
}

static inline u8 wcpressures_scanTrackedObjects(WCPressureSwitchState* state) {
    GameObject* trackedObject;
    u8 slotIndex;
    BOOL foundStationaryObject = FALSE;

    for (slotIndex = 0; slotIndex < WCPRESSURES_TRACKED_COUNT; slotIndex++) {
        trackedObject = state->trackedObjects[slotIndex];
        if (trackedObject != NULL) {
            if (state->savedPos[slotIndex].x == trackedObject->anim.localPosX &&
                state->savedPos[slotIndex].z == trackedObject->anim.localPosZ) {
                foundStationaryObject = TRUE;
            } else {
                state->trackedObjects[slotIndex] = NULL;
            }
        }
    }

    return foundStationaryObject;
}

void wcpressures_update(GameObject* obj) {
    WCPressureSwitchSetup* setup = (WCPressureSwitchSetup*)obj->anim.placementData;
    WCPressureSwitchState* state = obj->extra;
    ObjTextureRuntimeSlot* texture;
    GameObject* contact;
    int contactIndex;
    f32 pressedY;

    if (setup->enableBit > 0 && mainGetBit(setup->enableBit) == 0) {
        logPrintf(" Avitvate %i ", setup->enableBit);
        return;
    }
    if (--state->contactTimer < 0) {
        state->contactTimer = 0;
    }
    if (obj->anim.hitboxTransformState->contactObjectCount > 0) {
        for (contactIndex = 0; contactIndex < obj->anim.hitboxTransformState->contactObjectCount; contactIndex++) {
            contact = obj->anim.hitboxTransformState->contactObjects[contactIndex];
            if (contact->anim.localPosY - obj->anim.localPosY > setup->triggerHeight) {
                wcpressures_addTrackedObject(obj, contact);
            }
        }
    }
    if ((int)wcpressures_scanTrackedObjects(obj->extra) != 0) {
        state->contactTimer = 5;
    }

    pressedY = setup->base.posY - setup->pressDepth;
    switch (state->mode) {
    case WCPRESSURES_MODE_RAISED:
        if (state->contactTimer != 0 && obj->anim.localPosY >= pressedY) {
            Sfx_PlayFromObject(obj, SFXTRIG_dn_boar1_c_c7);
            state->mode = WCPRESSURES_MODE_LOWERING;
        }
        break;
    case WCPRESSURES_MODE_LOWERING:
        obj->anim.localPosY -= 0.05f * timeDelta;
        if (obj->anim.localPosY < pressedY) {
            mainSetBits(setup->pressedBit, 1);
            state->mode = WCPRESSURES_MODE_PRESSED;
            obj->anim.localPosY = pressedY;
        }
        break;
    case WCPRESSURES_MODE_PRESSED:
        if (mainGetBit(setup->pressedBit) == 0) {
            Sfx_PlayFromObject(obj, SFXTRIG_dn_boar1_c_c7);
            state->mode = WCPRESSURES_MODE_RISING;
        }
        break;
    case WCPRESSURES_MODE_RISING:
        obj->anim.localPosY = 0.05f * timeDelta + obj->anim.localPosY;
        if (obj->anim.localPosY > setup->base.posY) {
            obj->anim.localPosY = setup->base.posY;
            state->mode = WCPRESSURES_MODE_RAISED;
        }
        break;
    }

    texture = objFindTexture(obj, 0, 0);
    if (texture != NULL) {
        texture->frameFixed =
            state->mode == WCPRESSURES_MODE_PRESSED ? WCPRESSURES_TEXTURE_PRESSED : WCPRESSURES_TEXTURE_DEFAULT;
        texture->frameFixed <<= WCPRESSURES_TEXTURE_SHIFT;
    }
}

void wcpressures_init(GameObject* obj, WCPressureSwitchSetup* setup) {
    WCPressureSwitchState* state = obj->extra;
    int i;

    obj->anim.rotX = setup->rotXByte << 8;
    obj->objectFlags |= OBJECT_OBJFLAG_HIDDEN | OBJECT_OBJFLAG_HITDETECT_DISABLED;
    obj->anim.bankIndex = setup->modelIndex;
    if (obj->anim.bankIndex >= obj->anim.modelInstance->modelCount) {
        obj->anim.bankIndex = 0;
    }

    if (mainGetBit(setup->pressedBit) != 0) {
        obj->anim.localPosY = setup->base.posY - setup->pressDepth;
        state->contactTimer = 30;
        state->mode = WCPRESSURES_MODE_PRESSED;
    }

    objAddObjectType(obj, WCPRESSURES_OBJECT_GROUP);
    for (i = 0; i < WCPRESSURES_TRACKED_COUNT; i++) {
        state->trackedObjects[i] = NULL;
    }

    obj->animEventCallback = wcpressures_SeqFn;
}

void wcpressures_release(void) {
}

void wcpressures_initialise(void) {
}

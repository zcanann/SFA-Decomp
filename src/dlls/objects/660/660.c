/*
 * DLL 660 controls the lifts in Walled City's Sun and Moon Temples.
 * Each lift carries the player up to the aperture puzzle (DLL 661).
 * The next activation returns the lift to the temple entrance.
 */
#include "dlls/objects/660.h"

#include "game/objects/object.h"
#include "main/frame_timing.h"
#include "main/object_render.h"
#include "main/objseq.h"

enum WCTempleLiftSequence {
    WCTEMPLELIFT_ASCEND = 0,
    WCTEMPLELIFT_DESCEND = 1,
};

int wctemplelift_getExtraSize(void) {
    return sizeof(WCTempleLiftState);
}

int wctemplelift_getObjectTypeId(void) {
    return 0;
}

void wctemplelift_free(void) {
}

void wctemplelift_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible) {
    if (visible != 0) {
        objRenderModelAndHitVolumes(obj, p2, p3, p4, p5, 1.0f);
    }
}

void wctemplelift_hitDetect(void) {
}

void wctemplelift_update(GameObject* obj) {
    WCTempleLiftState* state = obj->extra;

    state->timer -= timeDelta;
    if (state->timer < 0.0f) {
        state->timer = 0.0f;
    }

    if (state->nextSequence == WCTEMPLELIFT_ASCEND) {
        if ((obj->anim.resetHitboxFlags & INTERACT_FLAG_ACTIVATED) != 0) {
            (*gObjectTriggerInterface)->runSequence(WCTEMPLELIFT_ASCEND, obj, -1);
            state->nextSequence = WCTEMPLELIFT_DESCEND;
        }
    } else if ((obj->anim.resetHitboxFlags & INTERACT_FLAG_ACTIVATED) != 0) {
        (*gObjectTriggerInterface)->runSequence(WCTEMPLELIFT_DESCEND, obj, -1);
        state->nextSequence = WCTEMPLELIFT_ASCEND;
    }
}

void wctemplelift_init(GameObject* obj, WCTempleLiftSetup* setup) {
    obj->anim.rotX = setup->rotXByte << 8;
}

void wctemplelift_release(void) {
}

void wctemplelift_initialise(void) {
}

ObjectDescriptor gWCTempleLiftObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_10_SLOTS,
    wctemplelift_initialise,
    wctemplelift_release,
    0,
    (ObjectDescriptorCallback)wctemplelift_init,
    (ObjectDescriptorCallback)wctemplelift_update,
    wctemplelift_hitDetect,
    (ObjectDescriptorCallback)wctemplelift_render,
    wctemplelift_free,
    (ObjectDescriptorCallback)wctemplelift_getObjectTypeId,
    wctemplelift_getExtraSize,
};

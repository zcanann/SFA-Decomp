/*
 * WCBouncyCra (DLL 652). The crate checks for nearby objects after each
 * cooldown. Its launch speed falls off linearly between 200 and 500 units.
 */
#include "dlls/objects/652_WCBouncyCra.h"

#include "game/objects/object.h"
#include "main/frame_timing.h"
#include "main/object_render.h"
#include "main/objtype.h"

enum {
    WCBOUNCYCRA_FLAG_BOUNCING = 1,
    WCBOUNCYCRA_TRIGGER_GROUP = 3,
    WCBOUNCYCRA_COOLDOWN = 40,
    WCBOUNCYCRA_MAX_BOUNCES = 10,
};

static f32 WCBouncyCra_getLaunchSpeed(GameObject* obj) {
    f32 distance = 10000.0f;
    f32 speed;

    if (objGetNearestTypeTo(WCBOUNCYCRA_TRIGGER_GROUP, obj, &distance) == NULL) {
        return 0.0f;
    }
    if (distance < 200.0f) {
        return 2.0f;
    }
    if (distance > 500.0f) {
        return 0.0f;
    }

    speed = (distance - 200.0f) / 300.0f;
    speed = 1.0f - speed;
    speed *= 2.0f;
    return speed;
}

int WCBouncyCra_getExtraSize(void) {
    return sizeof(WCBouncyCrateState);
}

int WCBouncyCra_getObjectTypeId(void) {
    return 0;
}

void WCBouncyCra_free(void) {
}

void WCBouncyCra_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible) {
    if (visible != 0) {
        objRenderModelAndHitVolumes(obj, p2, p3, p4, p5, 1.0f);
    }
}

void WCBouncyCra_hitDetect(void) {
}

void WCBouncyCra_update(GameObject* obj) {
    WCBouncyCrateState* state = obj->extra;

    if ((state->flags & WCBOUNCYCRA_FLAG_BOUNCING) == 0) {
        s16 cooldown = state->cooldown - timeDelta;

        state->cooldown = cooldown;
        if (cooldown <= 0) {
            obj->anim.velocityY = WCBouncyCra_getLaunchSpeed(obj);
            state->flags |= WCBOUNCYCRA_FLAG_BOUNCING;
            state->bounceCount = 0;
        }
    } else {
        obj->anim.velocityY += -0.14f * timeDelta;
        obj->anim.localPosY += obj->anim.velocityY * timeDelta;
        if (obj->anim.localPosY <= state->homeY) {
            // lol what? could just be localPosY = homeY
            obj->anim.localPosY += state->homeY - obj->anim.localPosY;
            obj->anim.velocityY = 0.8f * -obj->anim.velocityY;
            state->bounceCount++;
            if (state->bounceCount > WCBOUNCYCRA_MAX_BOUNCES) {
                state->flags &= ~WCBOUNCYCRA_FLAG_BOUNCING;
                state->cooldown = WCBOUNCYCRA_COOLDOWN;
                obj->anim.localPosY = state->homeY;
                obj->anim.velocityY = 0.0f;
            }
        }
    }
}

void WCBouncyCra_init(GameObject* obj, ObjPlacement* setup) {
    WCBouncyCrateState* state = obj->extra;

    state->homeY = setup->posY;
    state->cooldown = WCBOUNCYCRA_COOLDOWN;
}

void WCBouncyCra_release(void) {
}

void WCBouncyCra_initialise(void) {
}

ObjectDescriptor gWCBouncyCraObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_10_SLOTS,
    WCBouncyCra_initialise,
    WCBouncyCra_release,
    0,
    (ObjectDescriptorCallback)WCBouncyCra_init,
    (ObjectDescriptorCallback)WCBouncyCra_update,
    WCBouncyCra_hitDetect,
    (ObjectDescriptorCallback)WCBouncyCra_render,
    WCBouncyCra_free,
    (ObjectDescriptorCallback)WCBouncyCra_getObjectTypeId,
    WCBouncyCra_getExtraSize,
};

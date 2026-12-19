/*
 * WCFloorTile (DLL 664). The Moon Temple's 24 tiles shake and fall on contact once armed.
 * The tile's hitbox ignores the shake. A separate set of intersection lines
 * becomes active when the tile drops.
 */
#include "dlls/objects/664_WCFloorTile.h"

#include "game/objects/object.h"
#include "main/audio/sfx_play_api.h"
#include "main/audio/sfx_trigger_ids.h"
#include "main/frame_timing.h"
#include "main/gamebit_ids.h"
#include "main/gamebits.h"
#include "main/object_render.h"
#include "main/objhits.h"
#include "main/track_dolphin_api.h"
#include "main/vecmath.h"

enum WcFloorTilePhase {
    WCFLOORTILE_PHASE_IDLE = 0,
    WCFLOORTILE_PHASE_FALLING = 1,
    WCFLOORTILE_PHASE_FALLEN = 2,
    WCFLOORTILE_PHASE_RESTORE = 3,
};

enum WcFloorTileFlags {
    WCFLOORTILE_LINES_ENABLED = 1,
    WCFLOORTILE_LINES_DIRTY = 2,
    WCFLOORTILE_ARMED = 4,
};

int wcfloortile_getExtraSize(void) {
    return sizeof(WcFloorTileState);
}

int wcfloortile_getObjectTypeId(void) {
    return 0;
}

void wcfloortile_free(void) {
}

void wcfloortile_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible) {
    if (visible == 0) {
        return;
    }

    objRenderModelAndHitVolumes(obj, p2, p3, p4, p5, 1.0f);
}

void wcfloortile_hitDetect(void) {
}

static inline void wcfloortile_updateLines(GameObject* obj, WcFloorTileState* state) {
    WcFloorTileSetup* setup = (WcFloorTileSetup*)obj->anim.placementData;

    /* Reapply the tile's line settings once the intersection table is ready. */
    if (trackIntersectRebuildPending() != 0) {
        state->flags |= WCFLOORTILE_LINES_DIRTY;
    }

    if ((state->flags & WCFLOORTILE_LINES_DIRTY) && trackIntersectRebuildPending() == 0) {
        trackSetLinesEnabledByParam(setup->lineParam, obj->anim.parent, state->flags & WCFLOORTILE_LINES_ENABLED);
        state->flags &= ~WCFLOORTILE_LINES_DIRTY;
    }
}

void wcfloortile_update(GameObject* obj) {
    WcFloorTileState* state = obj->extra;
    int i;
    WcFloorTileSetup* setup = (WcFloorTileSetup*)obj->anim.placementData;

    if (mainGetBit(GAMEBIT_WC_MoonFloorTilesReset) != 0) {
        obj->anim.localPosY = setup->base.posY;
        state->phase = WCFLOORTILE_PHASE_RESTORE;
    }

    switch (state->phase) {
    case WCFLOORTILE_PHASE_IDLE:
    default:
        if (state->flags & WCFLOORTILE_ARMED) {
            if (obj->anim.hitboxTransformState->contactObjectCount <= 0) {
                break;
            }
            for (i = 0; i < obj->anim.hitboxTransformState->contactObjectCount; i++) {
                GameObject* contact = obj->anim.hitboxTransformState->contactObjects[i];

                if (contact->anim.classId == OBJECT_CLASS_PLAYER) {
                    Sfx_PlayFromObject(obj, SFXTRIG_dn_boar1_c_c6);
                    state->phase = WCFLOORTILE_PHASE_FALLING;
                    state->shakeTime = 0.0f;
                    obj->anim.velocityY = 0.0f;
                }
            }
        } else if (mainGetBit(GAMEBIT_WC_MoonFloorTilesArmed) != 0) {
            state->flags |= WCFLOORTILE_ARMED;
        }
        break;
    case WCFLOORTILE_PHASE_FALLING: {
        f32 dropDistance;
        f32 alpha;

        state->shakeTime += timeDelta;
        if (state->shakeTime > 120.0f) {
            state->flags |= WCFLOORTILE_LINES_ENABLED | WCFLOORTILE_LINES_DIRTY;
            state->shakeTime = 120.0f;
            obj->anim.velocityY = -0.1f * timeDelta + obj->anim.velocityY;
        }

        state->shakeAmplitude = 256.0f * (state->shakeTime / 120.0f);
        obj->anim.rotY = randomGetRange(-state->shakeAmplitude, state->shakeAmplitude);
        obj->anim.rotZ = randomGetRange(-state->shakeAmplitude, state->shakeAmplitude);
        obj->anim.localPosY = obj->anim.velocityY * timeDelta + obj->anim.localPosY;

        dropDistance = setup->base.posY - obj->anim.localPosY;
        if (dropDistance < 50.0f) {
            alpha = 255.0f;
        } else if (dropDistance > 150.0f) {
            alpha = 0.0f;
        } else {
            alpha = (dropDistance - 50.0f) / 100.0f;
            alpha = 1.0f - alpha;
            if (alpha > 1.0f) {
                alpha = 1.0f;
            } else if (alpha < 0.0f) {
                alpha = 0.0f;
            }
            alpha *= 255.0f;
        }

        obj->anim.alpha = (int)alpha;
        if (obj->anim.alpha == 0) {
            state->phase = WCFLOORTILE_PHASE_FALLEN;
        }
        break;
    }
    case WCFLOORTILE_PHASE_FALLEN:
        obj->anim.alpha = 0;
        ObjHits_DisableObject(obj);
        state->flags |= WCFLOORTILE_LINES_ENABLED | WCFLOORTILE_LINES_DIRTY;
        break;
    case WCFLOORTILE_PHASE_RESTORE: {
        f32 alpha = obj->anim.alpha;
        alpha += 8.0f * timeDelta;
        if (alpha > 255.0f) {
            alpha = 255.0f;
        }
        obj->anim.alpha = alpha;
        ObjHits_EnableObject(obj);
        break;
    }
    }

    wcfloortile_updateLines(obj, state);
}

void wcfloortile_init(GameObject* obj) {
    WcFloorTileState* state = obj->extra;

    obj->anim.rotX = -0x4000;
    ObjAnim_GetPriorityHitState(&obj->anim)->flags |= OBJHITBOX_DEF_CLAMP_Y | OBJHITBOX_DEF_CLAMP_Z;
    state->flags |= WCFLOORTILE_LINES_DIRTY;
}

void wcfloortile_release(void) {
}

void wcfloortile_initialise(void) {
}

ObjectDescriptor gWCFloorTileObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_10_SLOTS,
    wcfloortile_initialise,
    wcfloortile_release,
    0,
    (ObjectDescriptorCallback)wcfloortile_init,
    (ObjectDescriptorCallback)wcfloortile_update,
    wcfloortile_hitDetect,
    (ObjectDescriptorCallback)wcfloortile_render,
    wcfloortile_free,
    (ObjectDescriptorCallback)wcfloortile_getObjectTypeId,
    wcfloortile_getExtraSize,
};

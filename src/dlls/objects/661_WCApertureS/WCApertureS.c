/*
 * WCApertureS (DLL 661) controls the distant Sun and Moon Temple targets.
 * From the viewing spot just ahead of the upper lift landing, the player
 * looks through the aperture and zooms in on the glowing target to solve it.
 */
#include "dlls/objects/661_WCApertureS.h"

#include "game/objects/object.h"
#include "main/camera.h"
#include "main/camera_interface.h"
#include "main/dll/dll_0044_cameramodeviewfinder.h"
#include "main/dll/partfx_interface.h"
#include "main/dll/player_api.h"
#include "main/frame_timing.h"
#include "main/gamebits.h"
#include "main/model.h"
#include "main/object_render.h"
#include "main/objseq.h"
#include "sys/objects.h"

enum WCApertureMode {
    WCAPERTURES_MODE_INACTIVE = 0,
    WCAPERTURES_MODE_ARMED = 1,
    WCAPERTURES_MODE_SOLVED = 2,
};

enum WCApertureModel {
    WCAPERTURES_MODEL_SUN = 0,
    WCAPERTURES_MODEL_MOON = 1,
};

enum WCApertureFlags {
    WCAPERTURES_FLAG_VISIBLE = 1,
};

/* A 47-by-47 patch of floor in each temple. */
enum WCApertureSurface {
    WCAPERTURES_SURFACE_VIEWING_SPOT = 0x21,
};

static void wcapertures_spawnParticles(GameObject* obj, f32 velocityX, f32 velocityY) {
    PartFxSpawnParams params;
    Vec3f velocity;

    /* Effect 0x805 uses gold particles for the sun and blue for the moon. */
    if (obj->anim.bankIndex == WCAPERTURES_MODEL_SUN) {
        params.arg1 = 1;
    } else {
        params.arg1 = 0;
    }
    velocity.x = velocityX;
    velocity.y = velocityY;
    velocity.z = 0.0f;
    (*gPartfxInterface)->spawnEffect(obj, 0x805, &params, PARTFXFLAG_2, -1, &velocity);
}

int wcapertures_animEventCallback(GameObject* obj, int unused, ObjSeqState* seq) {
    int i;
    WCApertureState* state = obj->extra;

    for (i = 0; i < seq->eventCount; i++) {
        if (seq->eventIds[i] == 1) {
            state->mode = WCAPERTURES_MODE_ARMED;
        }
    }
    return 0;
}

int wcapertures_getExtraSize(void) {
    return sizeof(WCApertureState);
}

int wcapertures_getObjectTypeId(GameObject* obj) {
    WCApertureSetup* setup = (WCApertureSetup*)obj->anim.placementData;
    int modelIndex = setup->modelIndex;

    if (modelIndex >= obj->anim.modelInstance->modelCount) {
        modelIndex = 0;
    }

    return (modelIndex << 11) | 0x0400;
}

void wcapertures_free(GameObject* obj) {
    WCApertureState* state = obj->extra;

    if (state->light != NULL) {
        ModelLightStruct_free(state->light);
    }
}

void wcapertures_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible) {
    WCApertureState* state = obj->extra;
    ModelLight* light;

    if (visible != 0) {
        state->flags |= WCAPERTURES_FLAG_VISIBLE;
    } else {
        state->flags &= ~WCAPERTURES_FLAG_VISIBLE;
    }

    light = state->light;
    if (light != NULL && light->glowType != 0 && light->enabled != 0) {
        queueGlowRender(light);
    }

    if (visible != 0) {
        objRenderModelAndHitVolumes(obj, p2, p3, p4, p5, 1.0f);
    }
}

void wcapertures_hitDetect(GameObject* obj) {
    WCApertureState* state = obj->extra;

    if (state->mode == WCAPERTURES_MODE_SOLVED) {
        wcapertures_spawnParticles(obj, 5.0f, -0.788130045f);
    }

    if (state->light != NULL) {
        modelLightStruct_updateGlowAlpha(state->light);
    }
}

void wcapertures_update(GameObject* obj) {
    WCApertureSetup* setup = (WCApertureSetup*)obj->anim.placementData;
    WCApertureState* state = obj->extra;
    GameObject* player = Obj_GetPlayerObject();
    int alpha;
    int target;

    state->targetAlpha = 0;
    switch (state->mode) {
    case WCAPERTURES_MODE_SOLVED:
        state->targetAlpha = 0;
        break;
    case WCAPERTURES_MODE_INACTIVE:
        if (mainGetBit(setup->armedBit) != 0) {
            state->mode = WCAPERTURES_MODE_ARMED;
        }
        break;
    case WCAPERTURES_MODE_ARMED:
        if ((*gCameraInterface)->getMode() == CAMERA_MODE_VIEWFINDER_RESOURCE_ID &&
            playerGetSurfaceType(player) == WCAPERTURES_SURFACE_VIEWING_SPOT) {
            state->targetAlpha = 255;
            if (Camera_GetFovY() <= 6.0f && (obj->objectFlags & OBJECT_OBJFLAG_RENDERED)) {
                mainSetBits(setup->solvedBit, 1);
                state->mode = WCAPERTURES_MODE_SOLVED;
            }
        }
        break;
    }

    alpha = obj->anim.alpha;
    target = state->targetAlpha;
    if (alpha < target) {
        int nextAlpha = alpha + (framesThisStep << 2);
        obj->anim.alpha = nextAlpha > target ? target : nextAlpha;
    } else if (alpha > target) {
        int nextAlpha = alpha - (framesThisStep << 2);
        obj->anim.alpha = nextAlpha < target ? target : nextAlpha;
    }

    if (state->light != NULL) {
        if (obj->anim.alpha > 128) {
            modelLightStruct_setEnabled(state->light, 1, 1.0f);
        } else {
            modelLightStruct_setEnabled(state->light, 0, 1.0f);
        }
    }
}

void wcapertures_init(GameObject* obj, WCApertureSetup* setup) {
    WCApertureState* state = obj->extra;

    obj->anim.rotX = setup->rotXByte << 8;
    obj->animEventCallback = wcapertures_animEventCallback;
    obj->anim.bankIndex = setup->modelIndex;
    if (obj->anim.bankIndex >= obj->anim.modelInstance->modelCount) {
        obj->anim.bankIndex = 0;
    }

    if (mainGetBit(setup->armedBit) != 0) {
        if (mainGetBit(setup->solvedBit) != 0) {
            state->mode = WCAPERTURES_MODE_SOLVED;
        } else {
            state->mode = WCAPERTURES_MODE_ARMED;
        }
    }

    obj->anim.alpha = 1;
    state->targetAlpha = 255;
    ObjModel_SetPostRenderCallback(Obj_GetActiveModel(obj), postRenderSetAlphaBlendState);

    state->light = objCreateLight(obj, 1);
    if (state->light == NULL) {
        return;
    }

    modelLightStruct_setLightKind(state->light, MODEL_LIGHT_KIND_POINT);
    if (obj->anim.bankIndex == WCAPERTURES_MODEL_SUN) {
        modelLightStruct_setupGlow(state->light, 0, 255, 255, 77, 150, 30.0f);
    } else {
        modelLightStruct_setupGlow(state->light, 0, 77, 77, 255, 255, 30.0f);
    }
    modelLightStruct_setGlowProjectionRadius(state->light, 20.0f);
}

void wcapertures_release(void) {
}

void wcapertures_initialise(void) {
}

ObjectDescriptor gWCApertureSObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_10_SLOTS,
    wcapertures_initialise,
    wcapertures_release,
    0,
    (ObjectDescriptorCallback)wcapertures_init,
    (ObjectDescriptorCallback)wcapertures_update,
    (ObjectDescriptorCallback)wcapertures_hitDetect,
    (ObjectDescriptorCallback)wcapertures_render,
    (ObjectDescriptorCallback)wcapertures_free,
    (ObjectDescriptorCallback)wcapertures_getObjectTypeId,
    wcapertures_getExtraSize,
};

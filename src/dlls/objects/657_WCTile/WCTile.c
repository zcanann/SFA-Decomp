/*
 * WCTile (DLL 657). The Sun and Moon grids each start with four target markers
 * (IDs 5 through 8). A marker disappears when a block replaces its ID in the grid.
 */
#include "dlls/objects/657_WCTile.h"

#include "game/objects/object.h"
#include "main/dll/WC/dll_028D_wclevelcont.h"
#include "main/frame_timing.h"
#include "main/gamebit_ids.h"
#include "main/gamebits.h"
#include "main/model.h"
#include "main/object_render.h"
#include "main/objtype.h"
#include "sys/objects.h"

enum WCTileMode {
    WCTILE_MODE_PLACE = 0,
    WCTILE_MODE_VISIBLE = 1,
    WCTILE_MODE_COVERED = 2,
    WCTILE_MODE_FADE_OUT = 3,
    WCTILE_MODE_FADE_IN = 4,
    WCTILE_MODE_SOLVED = 5,
};

int wctile_getExtraSize(void) {
    return sizeof(WCTileState);
}

int wctile_getObjectTypeId(GameObject* obj) {
    WCTileSetup* setup = (WCTileSetup*)obj->anim.placementData;
    int modelIndex = setup->modelIndex;

    if (modelIndex >= obj->anim.modelInstance->modelCount) {
        modelIndex = WC_GRID_MODEL_MOON;
    }

    return (modelIndex << 11) | 0x0400;
}

void wctile_free(void) {
}

void wctile_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible) {
    if (visible == 0) {
        return;
    }

    objRenderModelAndHitVolumes(obj, p2, p3, p4, p5, 1.0f);
}

void wctile_hitDetect(void) {
}

static inline void wctile_placeSunMarker(GameObject* obj, WCTileState* state) {
    WC_LEVEL_CONT_INTERFACE(state->controller)->getInitialSunTileXY(state->markerId, &state->cellX, &state->cellZ);
    WC_LEVEL_CONT_INTERFACE(state->controller)
        ->sunTileToWorldPos(obj, state->cellX, state->cellZ, &obj->anim.localPosX, &obj->anim.localPosZ);
}

static inline void wctile_placeMoonMarker(GameObject* obj, WCTileState* state) {
    WC_LEVEL_CONT_INTERFACE(state->controller)->getInitialMoonTileXY(state->markerId, &state->cellX, &state->cellZ);
    WC_LEVEL_CONT_INTERFACE(state->controller)
        ->moonTileToWorldPos(obj, state->cellX, state->cellZ, &obj->anim.localPosX, &obj->anim.localPosZ);
}

static inline void wctile_fadeIn(GameObject* obj) {
    int alpha = obj->anim.alpha + (framesThisStep << 3);
    obj->anim.alpha = alpha > 255 ? 255 : alpha;
}

void wctile_update(GameObject* obj) {
    f32 distance = 100000.0f;
    WCTileState* state = obj->extra;

    if (state->controller == NULL) {
        state->controller = objGetNearestTypeTo(WCLEVELCONT_OBJGROUP, obj, &distance);
        obj->anim.alpha = 0;
        return;
    }

    obj->anim.rotX += (s16)(180.0f * timeDelta);
    if (state->mode != WCTILE_MODE_SOLVED) {
        if (obj->anim.bankIndex == WC_GRID_MODEL_SUN) {
            if (mainGetBit(GAMEBIT_WC_SunPushBlockSolved) != 0) {
                state->mode = WCTILE_MODE_SOLVED;
            } else if (mainGetBit(GAMEBIT_WC_SunPushBlockFade) != 0) {
                state->mode = WCTILE_MODE_FADE_OUT;
            }
        } else {
            if (mainGetBit(GAMEBIT_WC_MoonPushBlockSolved) != 0) {
                state->mode = WCTILE_MODE_SOLVED;
            } else if (mainGetBit(GAMEBIT_WC_MoonPushBlockFade) != 0) {
                state->mode = WCTILE_MODE_FADE_OUT;
            }
        }
    }

    switch (state->mode) {
    case WCTILE_MODE_PLACE:
        if (obj->anim.bankIndex == WC_GRID_MODEL_SUN) {
            wctile_placeSunMarker(obj, state);
        } else {
            wctile_placeMoonMarker(obj, state);
        }
        obj->anim.alpha = 255;
        state->mode = WCTILE_MODE_VISIBLE;
        break;
    case WCTILE_MODE_COVERED:
        obj->anim.alpha = 0;
        break;
    case WCTILE_MODE_SOLVED:
        obj->anim.alpha = 0;
        break;
    case WCTILE_MODE_FADE_OUT: {
        int alpha = obj->anim.alpha - (framesThisStep << 3);
        obj->anim.alpha = alpha < 0 ? 0 : alpha;
        if (obj->anim.alpha == 0) {
            if (obj->anim.bankIndex == WC_GRID_MODEL_SUN) {
                wctile_placeSunMarker(obj, state);
                state->mode = WCTILE_MODE_FADE_IN;
            } else {
                wctile_placeMoonMarker(obj, state);
                state->mode = WCTILE_MODE_FADE_IN;
            }
        }
        break;
    }
    case WCTILE_MODE_FADE_IN:
        wctile_fadeIn(obj);
        if (obj->anim.alpha >= 255) {
            state->mode = WCTILE_MODE_VISIBLE;
        }
        break;
    case WCTILE_MODE_VISIBLE:
    default:
        wctile_fadeIn(obj);
        if (obj->anim.bankIndex == WC_GRID_MODEL_SUN) {
            if (state->markerId != WC_LEVEL_CONT_INTERFACE(state->controller)->getSunTile(state->cellX, state->cellZ)) {
                state->mode = WCTILE_MODE_COVERED;
            }
        } else {
            if (state->markerId !=
                WC_LEVEL_CONT_INTERFACE(state->controller)->getMoonTile(state->cellX, state->cellZ)) {
                state->mode = WCTILE_MODE_COVERED;
            }
        }
        break;
    }
}

void wctile_init(GameObject* obj, WCTileSetup* setup) {
    WCTileState* state = obj->extra;

    obj->anim.localPosY = 25.0f + setup->base.posY;
    obj->anim.bankIndex = setup->modelIndex;
    if (obj->anim.bankIndex >= obj->anim.modelInstance->modelCount) {
        obj->anim.bankIndex = WC_GRID_MODEL_MOON;
    }
    state->markerId = setup->markerId;
    ObjModel_SetPostRenderCallback(Obj_GetActiveModel(obj), postRenderSetAlphaBlendState);
    obj->anim.alpha = 0;
}

void wctile_release(void) {
}

void wctile_initialise(void) {
}

ObjectDescriptor gWCTileObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_10_SLOTS,
    wctile_initialise,
    wctile_release,
    0,
    (ObjectDescriptorCallback)wctile_init,
    (ObjectDescriptorCallback)wctile_update,
    wctile_hitDetect,
    (ObjectDescriptorCallback)wctile_render,
    wctile_free,
    (ObjectDescriptorCallback)wctile_getObjectTypeId,
    wctile_getExtraSize,
};

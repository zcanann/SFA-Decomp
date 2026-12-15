/*
 * WCTempleDia (DLL 662). The dials guarding the Sun and Moon Stones spin
 * in opposite directions. Shoot through the opening as it passes over each
 * projectile switch (DLL 249). From the bridge, the order in both temples
 * is left, top, then right.
 *
 * The first two hits each double the target speed. Hitting a switch out
 * of order clears all three switches and resets the target speed.
 */
#include "dlls/objects/662_WCTempleDia.h"

#include "main/audio/sfx.h"
#include "main/frame_timing.h"
#include "main/gamebits.h"
#include "main/lightmap_api.h"
#include "main/audio/sfx_trigger_ids.h"
#include "main/object_render.h"
#include "main/shader_api.h"
#include "main/audio/sfx_keep_alive_api.h"
#include "main/audio/sfx_play_api.h"
#include "main/model.h"
#include "main/objseq.h"

s16 gWcSunTempleDialStageBits[4] = {
    GAMEBIT_WC_SunDialLeftSwitch,
    GAMEBIT_WC_SunDialTopSwitch,
    GAMEBIT_WC_SunDialRightSwitch,
    0,
};
s16 gWcMoonTempleDialStageBits[4] = {
    GAMEBIT_WC_MoonDialLeftSwitch,
    GAMEBIT_WC_MoonDialTopSwitch,
    GAMEBIT_WC_MoonDialRightSwitch,
    0,
};

#define WCTEMPLE_DIA_EXTRA_SIZE       0x14
#define WCTEMPLE_DIA_STAGE_COUNT      3
#define WCTEMPLE_DIA_ALL_STAGES_MASK  7
#define WCTEMPLE_DIA_VISIBLE_OVERRIDE 0x100

#define WCTEMPLE_DIA_FLAG_SOLVED 1

#define WCTEMPLE_DIA_PAYLOAD_BLOCK_FLAG 2

#define WCTEMPLE_DIA_RESET_SFX 0x487
#define WCTEMPLE_DIA_STAGE_SFX 0x409

void wctempledia_syncPartVisibility(GameObject* obj, u8 mask) {
    int bit;
    int part;
    MapBlockData* block;
    int slot;

    block = mapGetBlock(objPosToMapBlockIdx(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ));
    if (block != NULL) {
        for (part = 1; part < WCTEMPLE_DIA_STAGE_COUNT + 1; part++) {
            for (slot = 0, bit = mask & (1 << (part - 1)); slot < block->shaderCount; slot++) {
                Shader* entry = mapBlockGetShader(block, slot);
                if (entry->layers[0].materialId == part) {
                    bit = mask & (1 << (part - 1));
                    if (bit != 0) {
                        mapTextureOverrideSetValue(part, entry->layers[0].texture, WCTEMPLE_DIA_VISIBLE_OVERRIDE);
                    } else {
                        mapTextureOverrideSetValue(part, entry->layers[0].texture, 0);
                    }
                }
            }
        }
    }
}

int wctempledia_interactCallback(GameObject* obj, int unused, ObjSeqState* animUpdate) {
    WCTempleDiaState* state = obj->extra;

    {
        f32 scaled = 0.01f;
        f32 cs = state->currentSpeed;
        scaled *= -cs;
        state->currentSpeed = scaled * timeDelta + cs;
    }
    obj->anim.rotZ = (s16)(timeDelta * state->currentSpeed + (f32)obj->anim.rotZ);
    animUpdate->movementState = 0;
    animUpdate->savedFlags &= ~WCTEMPLE_DIA_PAYLOAD_BLOCK_FLAG;
    animUpdate->flags &= ~WCTEMPLE_DIA_PAYLOAD_BLOCK_FLAG;
    return 0;
}

int wctempledia_getExtraSize(void) {
    return sizeof(WCTempleDiaState);
}

int wctempledia_getObjectTypeId(void) {
    return 0;
}

void wctempledia_free(void) {
}

void wctempledia_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible) {
    if (visible != 0) {
        objRenderModelAndHitVolumes(obj, p2, p3, p4, p5, 1.0f);
    }
}

void wctempledia_hitDetect(void) {
}

void wctempledia_update(GameObject* obj) {
    int i;
    WCTempleDiaState* state;
    WCTempleDiaSetup* setup;
    GameObject* go = obj;
    int j;
    int k;

    state = go->extra;
    k = (u32)obj;
    setup = (WCTempleDiaSetup*)go->anim.placementData;

    if (state->flags & WCTEMPLE_DIA_FLAG_SOLVED) {
        wctempledia_syncPartVisibility(go, state->acceptedSwitchMask);
        return;
    }
    state->currentSpeed += timeDelta * (0.01f * (state->targetSpeed - state->currentSpeed));
    go->anim.rotZ = (s16)(timeDelta * state->currentSpeed + (f32)go->anim.rotZ);
    Sfx_KeepAliveLoopedObjectSound((GameObject*)k, SFXTRIG_en_treedrum16);
    {
        f32 ratio = state->currentSpeed / state->targetTable[2];
        Sfx_SetObjectSfxVolume(go, SFXTRIG_en_treedrum16, ((s32)(18.0f * ratio + 109.0f) & 0xff),
                               0.75f * ratio + 0.25f);
    }
    for (i = 0; i < WCTEMPLE_DIA_STAGE_COUNT; i++) {
        if ((state->acceptedSwitchMask & (1 << i)) == 0 && mainGetBit(state->switchBits[i]) != 0) {
            int skippedSwitch = 0;
            for (j = 0; j < i; j++) {
                if ((state->acceptedSwitchMask & (1 << j)) == 0) {
                    skippedSwitch = 1;
                    break;
                }
            }
            if (skippedSwitch) {
                for (k = 0; k < WCTEMPLE_DIA_STAGE_COUNT; k++) {
                    mainSetBits(state->switchBits[k], 0);
                }
                Sfx_PlayFromObject(0, WCTEMPLE_DIA_RESET_SFX);
                state->acceptedSwitchMask = 0;
                state->targetSpeed = state->targetTable[0];
                break;
            }
            state->acceptedSwitchMask |= (1 << i);
            if (i == 0) {
                state->targetSpeed = state->targetTable[1];
                Sfx_PlayFromObject(0, WCTEMPLE_DIA_STAGE_SFX);
            } else if (i == 1) {
                state->targetSpeed = state->targetTable[2];
                Sfx_PlayFromObject(0, WCTEMPLE_DIA_STAGE_SFX);
            }
        }
    }
    wctempledia_syncPartVisibility(go, state->acceptedSwitchMask);
    if (state->acceptedSwitchMask == WCTEMPLE_DIA_ALL_STAGES_MASK) {
        mainSetBits(setup->solvedBit, 1);
        Sfx_PlayFromObject(0, SFXTRIG_mpick1_b);
        state->flags |= WCTEMPLE_DIA_FLAG_SOLVED;
    }
}

void wctempledia_init(GameObject* obj, WCTempleDiaSetup* setup) {
    ObjAnimComponent* objAnim = &obj->anim;
    WCTempleDiaState* state = obj->extra;
    int i;

    obj->anim.rotX = (s16)(setup->type << 8);
    *(u8*)&objAnim->bankIndex = setup->modelIndex;
    if (objAnim->bankIndex >= objAnim->modelInstance->modelCount) {
        objAnim->bankIndex = 0;
    }
    if (objAnim->bankIndex == 0) {
        state->switchBits = gWcSunTempleDialStageBits;
        state->targetTable = gWcSunTempleDialTargetSpeeds;
    } else {
        state->switchBits = gWcMoonTempleDialStageBits;
        state->targetTable = gWcMoonTempleDialTargetSpeeds;
    }
    for (i = 0; i < WCTEMPLE_DIA_STAGE_COUNT; i++) {
        if (mainGetBit(state->switchBits[i]) != 0) {
            state->acceptedSwitchMask |= (1 << i);
        }
    }
    if (mainGetBit(setup->solvedBit) != 0) {
        state->acceptedSwitchMask = WCTEMPLE_DIA_ALL_STAGES_MASK;
        state->flags |= WCTEMPLE_DIA_FLAG_SOLVED;
    }
    if (state->acceptedSwitchMask & 2) {
        state->currentSpeed = state->targetTable[2];
    } else if (state->acceptedSwitchMask & 1) {
        state->currentSpeed = state->targetTable[1];
    } else {
        state->currentSpeed = state->targetTable[0];
    }
    state->targetSpeed = state->currentSpeed;
    obj->animEventCallback = wctempledia_interactCallback;
    wctempledia_syncPartVisibility(obj, state->acceptedSwitchMask);
}

void wctempledia_release(void) {
}

void wctempledia_initialise(void) {
}

f32 gWcSunTempleDialTargetSpeeds[] = {64.0f, 128.0f, 256.0f};
f32 gWcMoonTempleDialTargetSpeeds[] = {-64.0f, -128.0f, -256.0f};

ObjectDescriptor gWCTempleDiaObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_10_SLOTS,
    (ObjectDescriptorCallback)wctempledia_initialise,
    (ObjectDescriptorCallback)wctempledia_release,
    0,
    (ObjectDescriptorCallback)wctempledia_init,
    (ObjectDescriptorCallback)wctempledia_update,
    (ObjectDescriptorCallback)wctempledia_hitDetect,
    (ObjectDescriptorCallback)wctempledia_render,
    (ObjectDescriptorCallback)wctempledia_free,
    (ObjectDescriptorCallback)wctempledia_getObjectTypeId,
    wctempledia_getExtraSize,
};

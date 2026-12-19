/*
 * DLL 659 handles the three CFSunTemple switches that start the timed
 * Power Crystal challenges in CloudRunner Fortress. Each switch sets
 * the bit shared by its shrine door and countdown timer.
 *
 * In Walled City, WCInvUseObj checks which item the player is using at
 * the sockets for the Gold and Silver Teeth and the Sun and Moon Stones.
 */
#include "dlls/objects/659.h"

#include "dolphin/pad.h"
#include "game/objects/object.h"
#include "main/dll/tricky_api.h"
#include "main/game_timer.h"
#include "main/game_ui_interface.h"
#include "main/gamebits.h"
#include "main/mapEventTypes.h"
#include "main/object_render.h"
#include "main/objprint_render_api.h"
#include "main/objseq.h"
#include "main/objtexture.h"
#include "main/pad_api.h"
#include "main/shader_api.h"
#include "main/vec_types.h"

enum SunTempleObject {
    SUNTEMPLE_WC_ITEM_SOCKET = 0x526,
    SUNTEMPLE_CF_CRYSTAL_SWITCH = 0x830,
};

enum SunTempleFlags {
    SUNTEMPLE_FLAG_HIDE_WHEN_ACTIVE = 0x01,
    SUNTEMPLE_FLAG_ACTIVATE_ON_EVENT = 0x04,
    SUNTEMPLE_FLAG_CLEAR_GATE_BIT = 0x08,
    SUNTEMPLE_FLAG_DISABLE_WHEN_GATED = 0x10,
    SUNTEMPLE_FLAG_RESUME_CAST_1 = 0x20,
    SUNTEMPLE_FLAG_RESUME_CAST_0_AND_1 = 0x40,
    SUNTEMPLE_FLAG_RESUME_CAST_2 = 0x80,
};

enum SunTempleEvent {
    SUNTEMPLE_EVENT_ACTIVATE = 1,
    SUNTEMPLE_EVENT_RESTART_SEQUENCE = 2,
    SUNTEMPLE_EVENT_SET_RESTART_POINT = 3,
};

static inline void suntemple_setTextureFrame(GameObject* obj, int frame) {
    ObjTextureRuntimeSlot* texture = objFindTexture(obj, 0, 0);

    if (texture != NULL) {
        texture->frameFixed = frame << 8;
    }
}

static inline void suntemple_activate(GameObject* obj, SunTempleSetup* setup) {
    mainSetBits(setup->activationGameBit, 1);
    suntemple_setTextureFrame(obj, 1);
}

int suntemple_animEventCallback(GameObject* obj, int unused, ObjSeqState* seq) {
    SunTempleSetup* setup = (SunTempleSetup*)obj->anim.placementData;
    int i;
    Vec3f restartPos = {-6318.1f, -1232.0f, -5884.0f};

    obj->anim.resetHitboxFlags |= INTERACT_FLAG_DISABLED;
    for (i = 0; i < seq->eventCount; i++) {
        switch (seq->eventIds[i]) {
        case SUNTEMPLE_EVENT_ACTIVATE:
        default:
            if ((setup->flags & SUNTEMPLE_FLAG_ACTIVATE_ON_EVENT) != 0) {
                suntemple_activate(obj, setup);
            }
            break;
        case SUNTEMPLE_EVENT_RESTART_SEQUENCE:
            if (setup->restartFrame != 0) {
                (*gObjectTriggerInterface)->yield(seq, setup->restartFrame);
            }
            break;
        case SUNTEMPLE_EVENT_SET_RESTART_POINT:
            if (obj->anim.bankIndex == 1) {
                (*gMapEventInterface)->restartPoint(&restartPos, -0x4000, getCurMapLayer(), 0);
            }
            break;
        }
    }
    return 0;
}

int suntemple_getExtraSize(void) {
    return sizeof(SunTempleState);
}

int suntemple_getObjectTypeId(void) {
    return 0;
}

void suntemple_free(void) {
}

void suntemple_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible) {
    if (visible != 0) {
        objRenderModelAndHitVolumes(obj, p2, p3, p4, p5, 1.0f);
    }
}

void suntemple_hitDetect(GameObject* obj) {
    if ((obj->anim.modelInstance->flags & OBJDEF_FLAG_HAS_MODELS) != 0 && obj->anim.hitVolumeTransforms != NULL) {
        objUpdateHitVolumeTransforms(obj);
    }
}

static inline void suntemple_runActivationSequence(GameObject* obj, SunTempleSetup* setup, SunTempleState* state) {
    if (setup->sequenceSlot == -1) {
        return;
    }

    /* The second item in either pair uses the sequence two slots higher. */
    if (obj->anim.romDefNo == SUNTEMPLE_WC_ITEM_SOCKET) {
        if (state->mapAct == 1 &&
            (mainGetBit(GAMEBIT_ITEM_WCGoldTooth_Used) != 0 || mainGetBit(GAMEBIT_ITEM_WCSilverTooth_Used) != 0)) {
            (*gObjectTriggerInterface)->runSequence(setup->sequenceSlot + 2, obj, -1);
        } else if (state->mapAct == 2 &&
                   (mainGetBit(GAMEBIT_ITEM_WCSunStone_Used) != 0 || mainGetBit(GAMEBIT_ITEM_WCMoonStone_Used) != 0)) {
            (*gObjectTriggerInterface)->runSequence(setup->sequenceSlot + 2, obj, -1);
        } else {
            (*gObjectTriggerInterface)->runSequence(setup->sequenceSlot, obj, -1);
        }
    } else {
        (*gObjectTriggerInterface)->runSequence(setup->sequenceSlot, obj, -1);
    }
}

static inline void suntemple_updatePrompt(GameObject* obj, SunTempleSetup* setup) {
    obj->anim.resetHitboxFlags &= ~INTERACT_FLAG_DISABLED;

    if (setup->gateGameBit != -1) {
        if (mainGetBit(setup->gateGameBit) != 0) {
            obj->anim.resetHitboxFlags &= ~INTERACT_FLAG_PROMPT_SUPPRESSED;
        } else {
            obj->anim.resetHitboxFlags |= INTERACT_FLAG_PROMPT_SUPPRESSED;
            if ((setup->flags & SUNTEMPLE_FLAG_DISABLE_WHEN_GATED) != 0) {
                obj->anim.resetHitboxFlags |= INTERACT_FLAG_DISABLED;
            }
        }
    } else {
        obj->anim.resetHitboxFlags &= ~INTERACT_FLAG_PROMPT_SUPPRESSED;
    }

    if (obj->anim.romDefNo == SUNTEMPLE_CF_CRYSTAL_SWITCH) {
        if (gameTimerIsRunning() != 0) {
            obj->anim.resetHitboxFlags |= INTERACT_FLAG_PROMPT_SUPPRESSED;
#if !defined(VERSION_GSAE01) && !defined(VERSION_GSAJ01)
        } else if ((obj->anim.resetHitboxFlags & INTERACT_FLAG_IN_RANGE) != 0) {
            setAButtonIcon(A_BUTTON_ICON_CONTEXT_B);
#endif
        }
    }
}

void suntemple_update(GameObject* obj) {
    SunTempleState* state = obj->extra;
    SunTempleSetup* setup = (SunTempleSetup*)obj->anim.placementData;

    state->active = mainGetBit(setup->activationGameBit);
    if (state->active == 0) {
        suntemple_setTextureFrame(obj, 0);
        obj->anim.localPosX = setup->base.posX;
        obj->anim.localPosY = setup->base.posY;
        obj->anim.localPosZ = setup->base.posZ;
        suntemple_updatePrompt(obj, setup);

        if ((obj->anim.resetHitboxFlags & INTERACT_FLAG_ACTIVATED) != 0 &&
            (setup->requiredItemId == -1 || (*gGameUIInterface)->isItemBeingUsed(setup->requiredItemId) != 0)) {
            suntemple_runActivationSequence(obj, setup, state);
            if ((setup->flags & SUNTEMPLE_FLAG_ACTIVATE_ON_EVENT) == 0) {
                suntemple_activate(obj, setup);
            }
            if ((setup->flags & SUNTEMPLE_FLAG_CLEAR_GATE_BIT) != 0) {
                mainSetBits(setup->gateGameBit, 0);
            } else {
                state->active = 1;
                obj->userData1 = 1;
            }
            buttonDisable(0, PAD_BUTTON_A);
        }
    } else {
        /* Restore the active sequence on the first update after loading. */
        if (obj->userData1 == 0 && setup->sequenceSlot != -1 && setup->restartFrame != 0) {
            int castMask;

            (*gObjectTriggerInterface)->preempt(obj, setup->restartFrame);
            castMask = 1;
            if ((setup->flags & SUNTEMPLE_FLAG_RESUME_CAST_1) != 0) {
                castMask |= 0x2;
            }
            if ((setup->flags & SUNTEMPLE_FLAG_RESUME_CAST_0_AND_1) != 0) {
                castMask |= 0x3;
            }
            if ((setup->flags & SUNTEMPLE_FLAG_RESUME_CAST_2) != 0) {
                castMask |= 0x4;
            }
            (*gObjectTriggerInterface)->runSequence(setup->sequenceSlot, obj, castMask);
        }
        obj->anim.resetHitboxFlags |= INTERACT_FLAG_DISABLED;
    }
    obj->userData1 = 1;
}

void suntemple_init(GameObject* obj, SunTempleSetup* setup) {
    SunTempleState* state;

    obj->anim.rotX = setup->rotXByte << 8;
    obj->anim.rotY = setup->rotYByte << 8;
    obj->anim.rotZ = setup->rotZByte << 8;
    obj->animEventCallback = suntemple_animEventCallback;
    obj->anim.bankIndex = setup->modelIndex;
    if (obj->anim.bankIndex >= obj->anim.modelInstance->modelCount) {
        obj->anim.bankIndex = 0;
    }
    state = obj->extra;
    state->active = mainGetBit(setup->activationGameBit);
    state->mapAct = (*gMapEventInterface)->getMapAct(obj->anim.mapEventSlot);
    if ((setup->flags & SUNTEMPLE_FLAG_HIDE_WHEN_ACTIVE) != 0 && state->active != 0) {
        obj->anim.alpha = 0;
    }
    if (state->active != 0) {
        suntemple_setTextureFrame(obj, 1);
    }
}

void suntemple_release(void) {
}

void suntemple_initialise(void) {
}

ObjectDescriptor gSunTempleObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_10_SLOTS,
    suntemple_initialise,
    suntemple_release,
    0,
    (ObjectDescriptorCallback)suntemple_init,
    (ObjectDescriptorCallback)suntemple_update,
    (ObjectDescriptorCallback)suntemple_hitDetect,
    (ObjectDescriptorCallback)suntemple_render,
    suntemple_free,
    (ObjectDescriptorCallback)suntemple_getObjectTypeId,
    suntemple_getExtraSize,
};

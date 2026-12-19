/*
 * WCBeacon (DLL 654). The Sun pad gives Fox 60 seconds to reach its
 * beacon and the Moon pad gives him 80. Tricky's Flame command stops
 * the countdown before the beacon finishes igniting.
 */
#include "dlls/objects/654_WCBeacon.h"

#include "dlls/objects/196_Tricky.h"
#include "game/objects/object.h"
#include "main/audio/sfx_play_api.h"
#include "main/audio/sfx_trigger_ids.h"
#include "main/dll/partfx_interface.h"
#include "main/frame_timing.h"
#include "main/game_timer_control_api.h"
#include "main/gamebits.h"
#include "main/mapEventTypes.h"
#include "main/object_render.h"
#include "main/objseq.h"
#include "sys/objects/lifecycle.h"

enum WCBeaconPhase {
    WCBEACON_PHASE_IDLE = 0,
    WCBEACON_PHASE_WAITING_FOR_FLAME = 1,
    WCBEACON_PHASE_IGNITING = 2,
    WCBEACON_PHASE_LIT = 3,
};

enum WCBeaconSequence {
    WCBEACON_SEQ_ARM = 0,
    WCBEACON_SEQ_RELEASE = 1,
};

int wcbeacon_flameTargetCallback(GameObject* obj, int unusedAmount) {
    WCBeaconState* state = obj->extra;
    WCBeaconSetup* setup = (WCBeaconSetup*)obj->anim.placementData;

    if (isGameTimerDisabled() == 0) {
        state->flameReceived = 1;
        mainSetBits(setup->puzzleSolvedBit, 1);
    }

    return 1;
}

int wcbeacon_getExtraSize(void) {
    return sizeof(WCBeaconState);
}

int wcbeacon_getObjectTypeId(GameObject* obj) {
    WCBeaconSetup* setup = (WCBeaconSetup*)obj->anim.placementData;
    int modelIndex = setup->modelIndex;

    if (modelIndex >= obj->anim.modelInstance->modelCount) {
        modelIndex = 0;
    }

    return (modelIndex << 11) | 0x0400;
}

void wcbeacon_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible) {
    if (visible == 0) {
        return;
    }

    objRenderModelAndHitVolumes(obj, p2, p3, p4, p5, 1.0f);
}

void wcbeacon_update(GameObject* obj) {
    WCBeaconSetup* setup = (WCBeaconSetup*)obj->anim.placementData;
    WCBeaconState* state = obj->extra;

    obj->anim.resetHitboxFlags |= INTERACT_FLAG_DISABLED;
    if (state->phase == WCBEACON_PHASE_WAITING_FOR_FLAME) {
        GameObject* tricky = getTrickyObject();

        if (mainGetBit(setup->puzzleActiveBit) == 0) {
            GameObject* stayPoint = trickyGetStayPoint(tricky);
            if (stayPoint != obj || Tricky_requestRecallAndCheckBusy(tricky) != 0) {
                (*gObjectTriggerInterface)->runSequence(WCBEACON_SEQ_RELEASE, obj, -1);
                state->phase = WCBEACON_PHASE_IDLE;
            }
        } else {
            obj->anim.resetHitboxFlags &= ~INTERACT_FLAG_DISABLED;
            if (tricky != NULL && (obj->anim.resetHitboxFlags & INTERACT_FLAG_IN_RANGE)) {
                TRICKY_INTERFACE(tricky)->sideCommandEnable(tricky, obj, TRICKY_COMMAND_KIND_PRIORITY,
                                                            TRICKY_COMMAND_TYPE_FLAME);
            }
        }

        if (state->flameReceived != 0) {
            Sfx_PlayFromObject(obj, SFXTRIG_en_trpopn_c_9f);
            Sfx_PlayFromObject(obj, SFXTRIG_forcecryslp11);
            state->phase = WCBEACON_PHASE_IGNITING;
            state->ignitionTimer = 0.0f;
        }
    } else if (state->phase == WCBEACON_PHASE_IDLE) {
        if (mainGetBit(setup->puzzleActiveBit) != 0) {
            (*gObjectTriggerInterface)->runSequence(WCBEACON_SEQ_ARM, obj, -1);
            state->phase = WCBEACON_PHASE_WAITING_FOR_FLAME;
        }
    } else if (state->phase == WCBEACON_PHASE_IGNITING) {
        f32 elapsed = state->ignitionTimer + timeDelta;
        state->ignitionTimer = elapsed;
        if (elapsed >= 90.0f) {
            state->phase = WCBEACON_PHASE_LIT;
        }
    } else if (state->phase == WCBEACON_PHASE_LIT) {
        if (obj->objectFlags & OBJECT_OBJFLAG_RENDERED) {
            (*gPartfxInterface)->spawnEffect(obj, 0x73A, NULL, PARTFXFLAG_2, -1, NULL);
        }

        /* Only a beacon that starts lit takes this path on its first update. */
        if (obj->userData1 == 0) {
            (*gObjectTriggerInterface)->preempt(obj, 105);
            (*gObjectTriggerInterface)->runSequence(WCBEACON_SEQ_ARM, obj, 1);
        }
    }

    obj->userData1 = 1;
}

void wcbeacon_init(GameObject* obj, WCBeaconSetup* setup) {
    WCBeaconState* state = obj->extra;

    (*gMapEventInterface)->getMapAct(obj->anim.mapEventSlot);
    obj->anim.rotX = setup->rotXByte << 8;
    obj->anim.bankIndex = setup->modelIndex;
    if (obj->anim.bankIndex >= obj->anim.modelInstance->modelCount) {
        obj->anim.bankIndex = 0;
    }

    if (mainGetBit(setup->puzzleActiveBit) != 0) {
        if (mainGetBit(setup->puzzleSolvedBit) != 0) {
            state->phase = WCBEACON_PHASE_LIT;
        } else {
            state->phase = WCBEACON_PHASE_WAITING_FOR_FLAME;
        }
    }
}

ObjectDescriptor gWCBeaconObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_10_SLOTS,
    0,
    0,
    0,
    (ObjectDescriptorCallback)wcbeacon_init,
    (ObjectDescriptorCallback)wcbeacon_update,
    0,
    (ObjectDescriptorCallback)wcbeacon_render,
    0,
    (ObjectDescriptorCallback)wcbeacon_getObjectTypeId,
    wcbeacon_getExtraSize,
};

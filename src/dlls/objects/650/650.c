/*
 * DLL 650 controls the King and four soldiers in Walled City, plus the
 * five wounded EarthWalkers Krystal meets in Krazoa Palace (WM_deaddino).
 * The King's first conversation starts a separate WCSeqObject cutscene.
 * On the return visit, the two soldiers by the temple bridges each
 * cycle through four hints for their side of the city.
 */
#include "dlls/objects/650.h"

#include "dolphin/pad.h"
#include "main/audio/sfx_play_api.h"
#include "main/audio/sfx_trigger_ids.h"
#include "main/frame_timing.h"
#include "main/gamebit_ids.h"
#include "main/gamebits.h"
#include "main/mapEventTypes.h"
#include "main/objanim.h"
#include "main/object_render.h"
#include "main/objprint_api.h"
#include "main/pad_api.h"
#include "main/render_envfx_api.h"

enum EarthWalkerEncounter {
    EW_CITY_SOLDIER = 0,
    EW_KING = 1,
    EW_UNPLACED_2 = 2,
    EW_UNPLACED_3 = 3,
    EW_GUARD_ROLL = 4,
    EW_GUARD_HEAD_VIEW = 5,
    EW_GUARD_SIDESTEP = 6,
    EW_GUARD_SPIRITS = 7,
    EW_GUARD_SHRINE = 8,
    EW_BEACON_SOLDIER = 9,
    EW_MOON_GUIDE = 10,
    EW_SUN_GUIDE = 11,
};

#define EW_NO_SEQUENCE (-1)

/* Each object definition has its own local sequence map. */
enum EarthWalkerSoldierSequence {
    EW_LINE_KING_CAPTIVE = 0,
    EW_LINE_SCALES_ARMY = 1,
    EW_LINE_TRIBE_FLED = 2,
    EW_LINE_BANISH_REDEYE = 3,
    EW_LINE_GREAT_WARRIOR = 4,
    EW_LINE_PEACE_RESTORED = 5,
    EW_LINE_LIGHT_BEACONS = 6,
    EW_LINE_ENTER_TEMPLE = 7,
    EW_LINE_LIFE_FORCE_DOOR = 8,
    EW_LINE_TEMPLE_TASK = 9,
    EW_LINE_RETURN_CITY = 10,
    EW_LINE_ASK_SOLDIERS = 11,
    EW_LINE_STAFF_TOO_WEAK = 12,
    EW_LINE_DEFEAT_REDEYE = 13,
    EW_LINE_POWERFUL_STAFF = 14,
    EW_LINE_FIGHT_SCALES = 15,
    EW_LINE_RIVER_SECRET = 16,
    EW_LINE_SPELLSTONE = 17,
    EW_LINE_RETURN_TEETH = 18,
    EW_LINE_NO_MORE_FEAR = 19,
    EW_LINE_SAVED_FRIEND = 20,
    EW_LINE_RECLAIM_PLANET = 21,
    EW_LINE_TRIBE_RETURNS = 22,
    EW_LINE_PROUD_OF_TRICKY = 23,
    EW_LINE_MOON_FADING_WALLS = 24,
    EW_LINE_MOON_BLOCKS = 25,
    EW_LINE_MOON_ENTRANCE = 26,
    EW_LINE_MOON_TIME_OF_DAY = 27,
    EW_LINE_SUN_GOAL = 28,
    EW_LINE_SUN_BLOCKS = 29,
    EW_LINE_SUN_ENTRANCE = 30,
    EW_LINE_SUN_TIME_OF_DAY = 31,
};

enum EarthWalkerKingSequence {
    EW_KING_MAGIC_CAVE = 0,
    EW_KING_DEFEAT_REDEYE = 5,
    EW_KING_RETURN_TEETH = 6,
    EW_KING_RETURN_SPELLSTONE = 7,
    EW_KING_SUN_MOON_STONES = 8,
    EW_KING_FINAL_TEST = 9,
};

enum EarthWalkerPalaceSequence {
    EW_HINT_ROLL = 0,
    EW_HINT_HEAD_VIEW = 1,
    EW_HINT_SIDESTEP = 2,
    EW_HINT_SPIRITS = 3,
    EW_HINT_SHRINE = 4,
};

enum EarthWalkerInteraction {
    EW_WAIT_FOR_KING_INTRO = 0,
    EW_TALK = 2,
};

enum EarthWalkerFlags {
    EW_WAIT_FOR_SEQUENCE = 1,
};

enum EarthWalkerMove {
    EW_MOVE_IDLE = 2,
    EW_MOVE_WOUNDED = 0x203,
};

enum EarthWalkerEvent {
    EW_EVENT_RESTORE_SKY = 1,
    EW_EVENT_CHANGE_SKY = 2,
};

enum EarthWalkerSky {
    EW_SKY_WALLED_CITY = 509,
    EW_SKY_ALTERNATE = 512,
};

static const EarthWalkerPitchLimits sEarthWalkerPitchLimits = {{0, 8}};

int earthwalker_seqFn(GameObject* obj, GameObject* sourceObj, ObjSeqState* animUpdate, int shouldAdvanceMove) {
    EarthWalkerState* state = obj->extra;
    int i;

    state->flags &= ~EW_WAIT_FOR_SEQUENCE;
    characterDoEyeAnims(obj, &state->eyeAnimState);
    if (dll_2E_updateSequenceTurn(obj, animUpdate, &state->moveLib, 0, 0) != 0) {
        return 0;
    }
    if ((s8)shouldAdvanceMove != 0) {
        ObjAnim_AdvanceCurrentMove(obj, 0.005f, timeDelta, NULL);
    }
    for (i = 0; i < animUpdate->eventCount; i++) {
        switch (animUpdate->eventIds[i]) {
        case EW_EVENT_RESTORE_SKY:
            getEnvfxActImmediately(obj, obj, EW_SKY_WALLED_CITY, 0);
            break;
        case EW_EVENT_CHANGE_SKY:
            getEnvfxActImmediately(obj, obj, EW_SKY_ALTERNATE, 0);
            break;
        }
    }
    return 0;
}

int earthwalker_getExtraSize(void) {
    return sizeof(EarthWalkerState);
}

int earthwalker_getObjectTypeId(void) {
    return 0;
}

void earthwalker_free(void) {
}

void earthwalker_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible) {
    EarthWalkerState* state = obj->extra;

    if (visible != 0) {
        objRenderModelAndHitVolumes(obj, p2, p3, p4, p5, 1.0f);
        dll_2E_setTargetFromPathPoint(obj, &state->moveLib, 0);
    }
}

void earthwalker_hitDetect(GameObject* obj) {
    EarthWalkerState* state = obj->extra;

    if (obj->anim.currentMove == EW_MOVE_WOUNDED) {
        characterClampJointVecs(obj, objGetLookAtJointKeys(), state->moveLib.pointCount, 0, 100000);
    }
}

ObjHitReactEntry gEarthWalkerHitReactEntries[1] = {
    {SFXTRIG_stftest_var, SFXTRIG_foot_splash_bump, OBJHITREACT_NO_REACTION_ANIM, -1, 0, {0}, 0.01f, {0}},
};

ObjectDescriptor gEarthWalkerObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_10_SLOTS,
    earthwalker_initialise,
    earthwalker_release,
    0,
    (ObjectDescriptorCallback)earthwalker_init,
    (ObjectDescriptorCallback)earthwalker_update,
    (ObjectDescriptorCallback)earthwalker_hitDetect,
    (ObjectDescriptorCallback)earthwalker_render,
    earthwalker_free,
    (ObjectDescriptorCallback)earthwalker_getObjectTypeId,
    earthwalker_getExtraSize,
};

static inline BOOL earthwalker_isReturnVisit(const GameObject* obj) {
    return (*gMapEventInterface)->getMapAct(obj->anim.mapEventSlot) == 2;
}

/* These Walled City milestones each occupy one bit in BITTABLE. */
static inline BOOL earthwalker_hasPostBossSceneStarted(void) {
    return mainGetBit(GAMEBIT_WC_PostBossSequenceStarted);
}

static inline BOOL earthwalker_isSpiritDoorUnlocked(void) {
    return mainGetBit(GAMEBIT_WC_RedEyeSpiritDoorUnlocked);
}

static inline BOOL earthwalker_hasSuperQuake(void) {
    return mainGetBit(GAMEBIT_ITEM_SuperQuake_Got);
}

static inline BOOL earthwalker_hasFoundKing(void) {
    return mainGetBit(GAMEBIT_WC_FoundKing);
}

static inline BOOL earthwalker_hasTrickySaidGoodbye(void) {
    return mainGetBit(GAMEBIT_Tricky_SaidGoodBye);
}

static inline BOOL earthwalker_hasPlacedSunMoonStones(void) {
    return mainGetBit(GAMEBIT_WC_PlacedSunMoonStones);
}

static inline void earthwalker_chooseCitySoldierSequence(GameObject* obj, const EarthWalkerState* state,
                                                         int* sequence) {
    if (earthwalker_isReturnVisit(obj)) {
        *sequence = state->lastSequence == EW_LINE_SAVED_FRIEND ? EW_LINE_RECLAIM_PLANET : EW_LINE_SAVED_FRIEND;
    } else if (earthwalker_hasPostBossSceneStarted()) {
        *sequence = EW_LINE_PEACE_RESTORED;
    } else if (earthwalker_isSpiritDoorUnlocked()) {
        *sequence = EW_LINE_GREAT_WARRIOR;
    } else if (earthwalker_hasSuperQuake()) {
        *sequence = EW_LINE_BANISH_REDEYE;
    } else if (earthwalker_hasFoundKing()) {
        *sequence = EW_LINE_BANISH_REDEYE;
    } else if (state->lastSequence == EW_LINE_KING_CAPTIVE) {
        *sequence = EW_LINE_SCALES_ARMY;
    } else if (state->lastSequence == EW_LINE_SCALES_ARMY) {
        *sequence = EW_LINE_TRIBE_FLED;
    } else {
        *sequence = EW_LINE_KING_CAPTIVE;
    }
}

static inline void earthwalker_chooseBeaconSoldierSequence(GameObject* obj, const EarthWalkerState* state,
                                                           int* sequence) {
    if (earthwalker_isReturnVisit(obj)) {
        *sequence = state->lastSequence == EW_LINE_TRIBE_RETURNS ? EW_LINE_PROUD_OF_TRICKY : EW_LINE_TRIBE_RETURNS;
    } else if (earthwalker_hasPostBossSceneStarted()) {
        *sequence = EW_LINE_RETURN_CITY;
    } else if (earthwalker_isSpiritDoorUnlocked()) {
        *sequence = EW_LINE_TEMPLE_TASK;
    } else if (earthwalker_hasSuperQuake()) {
        *sequence = EW_LINE_LIFE_FORCE_DOOR;
    } else if (earthwalker_hasFoundKing()) {
        *sequence = EW_LINE_LIFE_FORCE_DOOR;
    } else {
        *sequence = state->lastSequence == EW_LINE_LIGHT_BEACONS ? EW_LINE_ENTER_TEMPLE : EW_LINE_LIGHT_BEACONS;
    }
}

/* Both temple guides assume Fox has found the King on the first visit.
 * If he hasn't, retail leaves the sequence unset. */
static inline void earthwalker_chooseMoonGuideSequence(GameObject* obj, const EarthWalkerState* state, int* sequence) {
    if (earthwalker_isReturnVisit(obj)) {
        if (state->lastSequence == EW_LINE_MOON_FADING_WALLS) {
            *sequence = EW_LINE_MOON_BLOCKS;
        } else if (state->lastSequence == EW_LINE_MOON_BLOCKS) {
            *sequence = EW_LINE_MOON_ENTRANCE;
        } else if (state->lastSequence == EW_LINE_MOON_ENTRANCE) {
            *sequence = EW_LINE_MOON_TIME_OF_DAY;
        } else {
            *sequence = EW_LINE_MOON_FADING_WALLS;
        }
    } else if (earthwalker_hasPostBossSceneStarted()) {
        *sequence = EW_LINE_FIGHT_SCALES;
    } else if (earthwalker_isSpiritDoorUnlocked()) {
        *sequence = EW_LINE_POWERFUL_STAFF;
    } else if (earthwalker_hasSuperQuake()) {
        *sequence = EW_LINE_DEFEAT_REDEYE;
    } else if (earthwalker_hasFoundKing()) {
        *sequence = state->lastSequence == EW_LINE_ASK_SOLDIERS ? EW_LINE_STAFF_TOO_WEAK : EW_LINE_ASK_SOLDIERS;
    }
}

static inline void earthwalker_chooseSunGuideSequence(GameObject* obj, const EarthWalkerState* state, int* sequence) {
    if (earthwalker_isReturnVisit(obj)) {
        if (state->lastSequence == EW_LINE_SUN_GOAL) {
            *sequence = EW_LINE_SUN_BLOCKS;
        } else if (state->lastSequence == EW_LINE_SUN_BLOCKS) {
            *sequence = EW_LINE_SUN_ENTRANCE;
        } else if (state->lastSequence == EW_LINE_SUN_ENTRANCE) {
            *sequence = EW_LINE_SUN_TIME_OF_DAY;
        } else {
            *sequence = EW_LINE_SUN_GOAL;
        }
    } else if (earthwalker_hasPostBossSceneStarted()) {
        *sequence = EW_LINE_NO_MORE_FEAR;
    } else if (earthwalker_isSpiritDoorUnlocked()) {
        *sequence = state->lastSequence == EW_LINE_SPELLSTONE ? EW_LINE_RETURN_TEETH : EW_LINE_SPELLSTONE;
    } else if (earthwalker_hasSuperQuake()) {
        *sequence = EW_LINE_RIVER_SECRET;
    } else if (earthwalker_hasFoundKing()) {
        *sequence = EW_LINE_RIVER_SECRET;
    }
}

static inline void earthwalker_chooseKingSequence(GameObject* obj, int* sequence) {
    if (earthwalker_isReturnVisit(obj)) {
        if (earthwalker_hasTrickySaidGoodbye()) {
            obj->anim.resetHitboxFlags |= INTERACT_FLAG_DISABLED;
            *sequence = EW_NO_SEQUENCE;
            return;
        }
        *sequence = earthwalker_hasPlacedSunMoonStones() ? EW_KING_FINAL_TEST : EW_KING_SUN_MOON_STONES;
    } else if (earthwalker_hasPostBossSceneStarted()) {
        *sequence = EW_KING_RETURN_SPELLSTONE;
    } else if (earthwalker_isSpiritDoorUnlocked()) {
        *sequence = EW_KING_RETURN_TEETH;
    } else {
        *sequence = earthwalker_hasSuperQuake() ? EW_KING_DEFEAT_REDEYE : EW_KING_MAGIC_CAVE;
    }
}

void earthwalker_update(GameObject* obj) {
    EarthWalkerState* state = obj->extra;
    int previousPhase;

    if ((state->hitReactState = ObjHitReact_Update(obj, gEarthWalkerHitReactEntries,
                                                   ARRAY_SIZE(gEarthWalkerHitReactEntries), state->hitReactState,
                                                   &state->hitReactStepScale)) != OBJHITREACT_REACTION_STATE_INACTIVE) {
        return;
    }

    if (state->encounterType >= EW_GUARD_ROLL && state->encounterType <= EW_GUARD_SHRINE) {
        if (obj->anim.currentMove != EW_MOVE_WOUNDED) {
            ObjAnim_SetCurrentMove(obj, EW_MOVE_WOUNDED, 0.0f, 0);
        }
    } else if (obj->anim.currentMove != EW_MOVE_IDLE) {
        ObjAnim_SetCurrentMove(obj, EW_MOVE_IDLE, 0.0f, 0);
    }

    previousPhase = state->moveLib.phase;
    dll_2E_updateLookAt(obj, &state->moveLib);
    if (state->encounterType >= EW_GUARD_ROLL && state->encounterType <= EW_GUARD_SPIRITS &&
        previousPhase != MOVELIB_PHASE_TURN && state->moveLib.phase == MOVELIB_PHASE_TURN) {
        Sfx_PlayFromObject(obj, SFXTRIG_mammoth);
    }

    characterDoEyeAnims(obj, &state->eyeAnimState);
    if (state->flags & EW_WAIT_FOR_SEQUENCE) {
        return;
    }

    switch (state->interactionState) {
    case EW_WAIT_FOR_KING_INTRO:
        if (obj->anim.resetHitboxFlags & INTERACT_FLAG_ACTIVATED) {
            buttonDisable(0, PAD_BUTTON_A);
            mainSetBits(GAMEBIT_WC_KingIntroTriggered, 1);
            state->interactionState = EW_TALK;
            state->flags |= EW_WAIT_FOR_SEQUENCE;
        }
        break;
    case EW_TALK:
        if (obj->anim.resetHitboxFlags & INTERACT_FLAG_ACTIVATED) {
            int sequence;

            switch (state->encounterType) {
            case EW_CITY_SOLDIER:
                earthwalker_chooseCitySoldierSequence(obj, state, &sequence);
                break;
            case EW_BEACON_SOLDIER:
                earthwalker_chooseBeaconSoldierSequence(obj, state, &sequence);
                break;
            case EW_MOON_GUIDE:
                earthwalker_chooseMoonGuideSequence(obj, state, &sequence);
                break;
            case EW_SUN_GUIDE:
                earthwalker_chooseSunGuideSequence(obj, state, &sequence);
                break;
            case EW_KING:
                earthwalker_chooseKingSequence(obj, &sequence);
                break;
            case EW_UNPLACED_3:
                sequence = 0;
                break;
            case EW_UNPLACED_2:
                sequence = 0;
                break;
            case EW_GUARD_ROLL:
                sequence = EW_HINT_ROLL;
                break;
            case EW_GUARD_HEAD_VIEW:
                sequence = EW_HINT_HEAD_VIEW;
                break;
            case EW_GUARD_SIDESTEP:
                sequence = EW_HINT_SIDESTEP;
                break;
            case EW_GUARD_SPIRITS:
                sequence = EW_HINT_SPIRITS;
                break;
            case EW_GUARD_SHRINE:
                if (mainGetBit(GAMEBIT_K1_SHRINE_DOOR_DIALOGUE_DONE) == 0) {
                    sequence = EW_HINT_SHRINE;
                    buttonDisable(0, PAD_BUTTON_A);
                    mainSetBits(GAMEBIT_K1_SHRINE_DOOR_DIALOGUE_DONE, 1);
                } else {
                    sequence = EW_HINT_ROLL;
                }
                break;
            }

            if (sequence != EW_NO_SEQUENCE) {
                buttonDisable(0, PAD_BUTTON_A);
                (*gObjectTriggerInterface)->runSequence(sequence, obj, -1);
                state->lastSequence = sequence;
            }
        }
        break;
    }

    ObjAnim_AdvanceCurrentMove(obj, 0.005f, timeDelta, NULL);
}

void earthwalker_init(GameObject* obj, EarthWalkerPlacement* setup) {
    EarthWalkerState* state = obj->extra;
    EarthWalkerPitchLimits pitchLimits = sEarthWalkerPitchLimits;

    obj->animEventCallback = earthwalker_seqFn;
    dll_2E_initState(obj, &state->moveLib, -8192, 12743, ARRAY_SIZE(pitchLimits.degrees));
    dll_2E_setMoveTables(&state->moveLib, NULL, pitchLimits.degrees, ARRAY_SIZE(pitchLimits.degrees));
    dll_2E_setLookAtMaxDistance(&state->moveLib, 150.0f);
    state->moveLib.modeBits |= MOVELIB_STOP_WHEN_ALIGNED;
    obj->anim.rotX = (s16)(setup->yaw << 8);
    state->encounterType = setup->encounterType;

    if (state->encounterType == EW_KING) {
        if (earthwalker_hasFoundKing() || earthwalker_isReturnVisit(obj)) {
            state->interactionState = EW_TALK;
        } else {
            state->interactionState = EW_WAIT_FOR_KING_INTRO;
        }
    } else {
        state->interactionState = EW_TALK;
    }
    state->lastSequence = EW_NO_SEQUENCE;
}

void earthwalker_release(void) {
}

void earthwalker_initialise(void) {
}

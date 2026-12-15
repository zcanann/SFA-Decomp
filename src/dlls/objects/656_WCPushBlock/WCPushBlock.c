/*
 * WCPushBlock (DLL 656). A block slides until it hits another block
 * or locks onto a target. Reaching the edge without hitting either resets
 * the grid. Locking all four blocks arms that temple's aperture.
 */
#include "dlls/objects/656_WCPushBlock.h"

#include "MSL_C/PPCEABI/bare/H/math_api.h"
#include "game/objects/object.h"
#include "global.h"
#include "main/audio/sfx_keep_alive_api.h"
#include "main/audio/sfx_object_volume_api.h"
#include "main/audio/sfx_play_api.h"
#include "main/audio/sfx_trigger_ids.h"
#include "main/dll/WC/dll_028D_wclevelcont.h"
#include "main/dll/player_api.h"
#include "main/frame_timing.h"
#include "main/gamebits.h"
#include "main/gameloop_gamebit_api.h"
#include "main/object_render.h"
#include "main/objfx.h"
#include "main/objhits.h"
#include "main/objtexture.h"
#include "main/objtype.h"
#include "sys/objects.h"

enum WCPushBlockPhase {
    WCPUSHBLOCK_PHASE_PLACE = 0,
    WCPUSHBLOCK_PHASE_IDLE = 1,
    WCPUSHBLOCK_PHASE_SLIDING = 2,
    WCPUSHBLOCK_PHASE_FADE_OUT = 3,
    WCPUSHBLOCK_PHASE_LOCKED = 4,
    WCPUSHBLOCK_PHASE_FADE_IN = 5,
    WCPUSHBLOCK_PHASE_SOLVED = 6,
};

#define WCPUSHBLOCK_MAX_SPEED    1.5f
#define WCPUSHBLOCK_ACCELERATION 0.05f

void wcpushblock_initialise(void) {
}

void wcpushblock_release(void) {
}

void wcpushblock_init(GameObject* obj, WCPushBlockSetup* setup) {
    WCPushBlockState* state = obj->extra;

    obj->anim.alpha = 0;
    obj->anim.bankIndex = setup->modelIndex;
    if (obj->anim.bankIndex >= obj->anim.modelInstance->modelCount) {
        obj->anim.bankIndex = WC_GRID_MODEL_MOON;
    }
    ObjHitbox_SetStateIndex(obj, obj->anim.hitReactState, obj->anim.bankIndex);
    state->blockId = setup->blockId;
    state->baseY = 5.0f + setup->base.posY;
}

static inline void wcpushblock_placeAtStart(GameObject* obj, WCPushBlockState* state) {
    if (obj->anim.bankIndex == WC_GRID_MODEL_SUN) {
        WC_LEVEL_CONT_INTERFACE(state->controller)->getInitialSunTileXY(state->blockId, &state->cellX, &state->cellZ);
        WC_LEVEL_CONT_INTERFACE(state->controller)
            ->sunTileToWorldPos(obj, state->cellX, state->cellZ, &obj->anim.localPosX, &obj->anim.localPosZ);
    } else {
        WC_LEVEL_CONT_INTERFACE(state->controller)->getInitialMoonTileXY(state->blockId, &state->cellX, &state->cellZ);
        WC_LEVEL_CONT_INTERFACE(state->controller)
            ->moonTileToWorldPos(obj, state->cellX, state->cellZ, &obj->anim.localPosX, &obj->anim.localPosZ);
    }
}

static inline void wcpushblock_fadeIn(GameObject* obj) {
    int alpha = obj->anim.alpha + framesThisStep * 8;
    obj->anim.alpha = alpha > 255 ? 255 : alpha;
}

/* The controller subtracts dx and dz as it scans toward the next occupied cell. */
static inline void wcpushblock_traceMove(GameObject* obj, WCPushBlockState* state, enum WCGridModel grid, int dx,
                                         int dz) {
    if (grid == WC_GRID_MODEL_SUN) {
        state->moveResult =
            WC_LEVEL_CONT_INTERFACE(state->controller)
                ->traceSunMove(obj, state->cellX, state->cellZ, &state->targetX, &state->targetZ, dx, dz);
    } else {
        state->moveResult =
            WC_LEVEL_CONT_INTERFACE(state->controller)
                ->traceMoonMove(obj, state->cellX, state->cellZ, &state->targetX, &state->targetZ, dx, dz);
    }
}

static inline void wcpushblock_tracePush(GameObject* obj, WCPushBlockState* state, enum WCGridModel grid) {
    if (state->pushDir == PLAYER_PUSH_POS_X) {
        wcpushblock_traceMove(obj, state, grid, -1, 0);
    } else if (state->pushDir == PLAYER_PUSH_NEG_X) {
        wcpushblock_traceMove(obj, state, grid, 1, 0);
    } else if (state->pushDir == PLAYER_PUSH_POS_Z) {
        wcpushblock_traceMove(obj, state, grid, 0, -1);
    } else if (state->pushDir == PLAYER_PUSH_NEG_Z) {
        wcpushblock_traceMove(obj, state, grid, 0, 1);
    }
}

static inline void wcpushblock_clampVelocity(f32* velocity) {
    if (*velocity > WCPUSHBLOCK_MAX_SPEED) {
        *velocity = WCPUSHBLOCK_MAX_SPEED;
    }
    if (*velocity < -WCPUSHBLOCK_MAX_SPEED) {
        *velocity = -WCPUSHBLOCK_MAX_SPEED;
    }
}

void wcpushblock_update(GameObject* obj) {
    WCPushBlockState* state;
    GameObject* player;
    f32 distance;
    ObjTextureRuntimeSlot* tex;
    f32 speed;
    f32 volume;
    int alpha;
    BOOL reachedTarget;

    state = obj->extra;
    player = Obj_GetPlayerObject();

    distance = 100000.0f;
    if (state->controller == NULL) {
        state->controller = objGetNearestTypeTo(WCLEVELCONT_OBJGROUP, obj, &distance);
        obj->anim.alpha = 0;
        return;
    }

    tex = objFindTexture(obj, 0, 0);
    if (tex != NULL) {
        tex->frameFixed = 0;
    }

    obj->objectFlags &= ~OBJECT_OBJFLAG_INTERSECTION_LINES_DISABLED;

    if (state->flags.phase != WCPUSHBLOCK_PHASE_SOLVED) {
        if (obj->anim.bankIndex == WC_GRID_MODEL_SUN) {
            if (mainGetBit(GAMEBIT_WC_SunPushBlockSolved) != 0) {
                state->flags.phase = WCPUSHBLOCK_PHASE_SOLVED;
                WC_LEVEL_CONT_INTERFACE(state->controller)
                    ->getSolvedSunTileXY(state->blockId, &state->cellX, &state->cellZ);
                WC_LEVEL_CONT_INTERFACE(state->controller)
                    ->sunTileToWorldPos(obj, state->cellX, state->cellZ, &obj->anim.localPosX, &obj->anim.localPosZ);
            } else if (mainGetBit(GAMEBIT_WC_SunPushBlockFade) != 0) {
                state->flags.phase = WCPUSHBLOCK_PHASE_FADE_OUT;
            }
        } else {
            if (mainGetBit(GAMEBIT_WC_MoonPushBlockSolved) != 0) {
                state->flags.phase = WCPUSHBLOCK_PHASE_SOLVED;
                WC_LEVEL_CONT_INTERFACE(state->controller)
                    ->getSolvedMoonTileXY(state->blockId, &state->cellX, &state->cellZ);
                WC_LEVEL_CONT_INTERFACE(state->controller)
                    ->moonTileToWorldPos(obj, state->cellX, state->cellZ, &obj->anim.localPosX, &obj->anim.localPosZ);
            } else if (mainGetBit(GAMEBIT_WC_MoonPushBlockFade) != 0) {
                state->flags.phase = WCPUSHBLOCK_PHASE_FADE_OUT;
            }
        }
    }

    if (state->flags.phase != WCPUSHBLOCK_PHASE_FADE_OUT && state->flags.phase != WCPUSHBLOCK_PHASE_FADE_IN) {
        if (obj->anim.bankIndex == WC_GRID_MODEL_SUN) {
            objfx_spawnBoxBurst(obj, 1, 2.0f, 3, 1, 50, 65.0f, 2.0f, 65.0f, NULL, 0);
        } else {
            objfx_spawnBoxBurst(obj, 1, 2.0f, 1, 1, 50, 65.0f, 2.0f, 65.0f, NULL, 0);
        }
    }

    switch (state->flags.phase) {
    case WCPUSHBLOCK_PHASE_PLACE:
        wcpushblock_placeAtStart(obj, state);
        state->flags.phase = WCPUSHBLOCK_PHASE_IDLE;
        break;
    case WCPUSHBLOCK_PHASE_IDLE:
        wcpushblock_fadeIn(obj);
        obj->anim.velocityX = 0.0f;
        obj->anim.velocityZ = 0.0f;
        if (playerIsPushingObject(player, obj, &state->pushDir)) {
            if (obj->anim.bankIndex == WC_GRID_MODEL_SUN) {
                wcpushblock_tracePush(obj, state, WC_GRID_MODEL_SUN);
            } else {
                wcpushblock_tracePush(obj, state, WC_GRID_MODEL_MOON);
            }
            /* Retail compares Z with Y, so even a stationary push off the edge resets the grid. */
            if (state->targetX != obj->anim.localPosX || state->targetZ != obj->anim.localPosY) {
                state->flags.phase = WCPUSHBLOCK_PHASE_SLIDING;
            }
        }
        break;
    case WCPUSHBLOCK_PHASE_SLIDING:
        if (obj->anim.velocityX != 0.0f || obj->anim.velocityZ != 0.0f) {
            speed =
                sqrtf(obj->anim.velocityX * obj->anim.velocityX + obj->anim.velocityZ * obj->anim.velocityZ) - 0.25f;
            if (speed < 0.0f) {
                speed = 0.0f;
            }

            volume = 1.0f + 126.0f * speed / 1.25f;
            if (volume > 127.0f) {
                volume = 127.0f;
            }

            Sfx_KeepAliveLoopedObjectSound(obj, SFXTRIG_en_treedrum16_c8);
            Sfx_SetObjectSfxVolume(obj, SFXTRIG_en_treedrum16_c8, volume, 0.5f);
            state->flags.slideSoundActive = 1;
        }

        objMove(obj, obj->anim.velocityX * timeDelta, 0.0f, obj->anim.velocityZ * timeDelta);
        reachedTarget = FALSE;
        if (state->pushDir == PLAYER_PUSH_POS_X) {
            if (obj->anim.velocityX < WCPUSHBLOCK_MAX_SPEED) {
                obj->anim.velocityX += WCPUSHBLOCK_ACCELERATION * timeDelta;
            }
            if (obj->anim.localPosX >= state->targetX) {
                obj->anim.localPosX = state->targetX;
                reachedTarget = TRUE;
            }
        } else if (state->pushDir == PLAYER_PUSH_NEG_X) {
            if (obj->anim.velocityX > -WCPUSHBLOCK_MAX_SPEED) {
                obj->anim.velocityX -= WCPUSHBLOCK_ACCELERATION * timeDelta;
            }
            if (obj->anim.localPosX <= state->targetX) {
                obj->anim.localPosX = state->targetX;
                reachedTarget = TRUE;
            }
        } else if (state->pushDir == PLAYER_PUSH_POS_Z) {
            if (obj->anim.velocityZ < WCPUSHBLOCK_MAX_SPEED) {
                obj->anim.velocityZ += WCPUSHBLOCK_ACCELERATION * timeDelta;
            }
            if (obj->anim.localPosZ >= state->targetZ) {
                obj->anim.localPosZ = state->targetZ;
                reachedTarget = TRUE;
            }
        } else if (state->pushDir == PLAYER_PUSH_NEG_Z) {
            if (obj->anim.velocityZ > -WCPUSHBLOCK_MAX_SPEED) {
                obj->anim.velocityZ -= WCPUSHBLOCK_ACCELERATION * timeDelta;
            }
            if (obj->anim.localPosZ <= state->targetZ) {
                obj->anim.localPosZ = state->targetZ;
                reachedTarget = TRUE;
            }
        }

        wcpushblock_clampVelocity(&obj->anim.velocityX);
        wcpushblock_clampVelocity(&obj->anim.velocityZ);

        if (reachedTarget) {
            obj->anim.velocityX = 0.0f;
            obj->anim.velocityZ = 0.0f;

            if (state->moveResult == WC_GRID_HIT_TARGET) {
                state->flags.phase = WCPUSHBLOCK_PHASE_LOCKED;
                if (obj->anim.bankIndex == WC_GRID_MODEL_SUN) {
                    if (gameBitIncrement(GAMEBIT_WC_SunPushBlockCount) != WC_GRID_BLOCK_COUNT) {
                        Sfx_PlayFromObject(NULL, SFXTRIG_sc_menuups16k_ca);
                    }
                } else {
                    if (gameBitIncrement(GAMEBIT_WC_MoonPushBlockCount) != WC_GRID_BLOCK_COUNT) {
                        Sfx_PlayFromObject(NULL, SFXTRIG_sc_menuups16k_ca);
                    }
                }
            } else if (state->moveResult == WC_GRID_HIT_BLOCK) {
                state->flags.phase = WCPUSHBLOCK_PHASE_IDLE;
                if (state->flags.slideSoundActive) {
                    state->flags.slideSoundActive = 0;
                    Sfx_PlayFromObject(obj, SFXTRIG_mv_bflconc1);
                }
            } else {
                if (obj->anim.bankIndex == WC_GRID_MODEL_SUN) {
                    mainSetBits(GAMEBIT_WC_SunPushBlockFade, 1);
                } else {
                    mainSetBits(GAMEBIT_WC_MoonPushBlockFade, 1);
                }
            }
            if (state->flags.phase != WCPUSHBLOCK_PHASE_FADE_OUT) {
                if (obj->anim.bankIndex == WC_GRID_MODEL_SUN) {
                    WC_LEVEL_CONT_INTERFACE(state->controller)->setSunTile(0, state->cellX, state->cellZ);
                    WC_LEVEL_CONT_INTERFACE(state->controller)
                        ->worldPosToSunTile(obj, obj->anim.localPosX, obj->anim.localPosZ, &state->cellX,
                                            &state->cellZ);
                    WC_LEVEL_CONT_INTERFACE(state->controller)->setSunTile(state->blockId, state->cellX, state->cellZ);
                } else {
                    WC_LEVEL_CONT_INTERFACE(state->controller)->setMoonTile(0, state->cellX, state->cellZ);
                    WC_LEVEL_CONT_INTERFACE(state->controller)
                        ->worldPosToMoonTile(obj, obj->anim.localPosX, obj->anim.localPosZ, &state->cellX,
                                             &state->cellZ);
                    WC_LEVEL_CONT_INTERFACE(state->controller)->setMoonTile(state->blockId, state->cellX, state->cellZ);
                }
            }
        }
        break;
    case WCPUSHBLOCK_PHASE_FADE_OUT:
        ObjHits_DisableObject(obj);
        if (obj->anim.alpha == 255) {
            Sfx_PlayFromObject(obj, SFXTRIG_wp_iceywindlp16_cb);
        }

        alpha = obj->anim.alpha - framesThisStep * 8;
        obj->anim.alpha = alpha < 0 ? 0 : alpha;

        if (obj->anim.alpha == 0 && wcpushblock_isStartCellClear(obj, state, Obj_GetPlayerObject())) {
            wcpushblock_placeAtStart(obj, state);
            state->flags.phase = WCPUSHBLOCK_PHASE_FADE_IN;
        }
        break;
    case WCPUSHBLOCK_PHASE_FADE_IN:
        if (obj->anim.alpha == 0) {
            ObjHits_EnableObject(obj);
            Sfx_PlayFromObject(NULL, SFXTRIG_en_cvdrip1c_cc);
        }
        wcpushblock_fadeIn(obj);
        if (obj->anim.alpha >= 255) {
            state->flags.phase = WCPUSHBLOCK_PHASE_IDLE;
        }
        break;
    case WCPUSHBLOCK_PHASE_SOLVED:
        obj->anim.alpha = 255;
        /* fall through */
    case WCPUSHBLOCK_PHASE_LOCKED:
        tex = objFindTexture(obj, 0, 0);
        if (tex != NULL) {
            tex->frameFixed = 0x100;
        }
        obj->objectFlags |= OBJECT_OBJFLAG_INTERSECTION_LINES_DISABLED;
        break;
    }

    state->bobAngle += 250.0f * timeDelta;
    state->bobY = 3.0f * mathSinf(S16_TO_RAD(state->bobAngle));
    obj->anim.localPosY = state->baseY + state->bobY;
}

void wcpushblock_hitDetect(void) {
}

void wcpushblock_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible) {
    if (visible == 0) {
        return;
    }

    objRenderModelAndHitVolumes(obj, p2, p3, p4, p5, 1.0f);
}

void wcpushblock_free(void) {
}

int wcpushblock_getObjectTypeId(GameObject* obj) {
    WCPushBlockSetup* setup = (WCPushBlockSetup*)obj->anim.placementData;
    int modelIndex = setup->modelIndex;

    if (modelIndex >= obj->anim.modelInstance->modelCount) {
        modelIndex = WC_GRID_MODEL_MOON;
    }

    return (modelIndex << 11) | 0x0400;
}

int wcpushblock_getExtraSize(void) {
    return sizeof(WCPushBlockState);
}

int wcpushblock_isStartCellClear(GameObject* obj, WCPushBlockState* state, GameObject* player) {
    f32 x;
    f32 z;
    f32 minX;
    f32 maxX;
    f32 minZ;
    f32 maxZ;

    if (obj->anim.bankIndex == WC_GRID_MODEL_SUN) {
        WC_LEVEL_CONT_INTERFACE(state->controller)->getInitialSunTileXY(state->blockId, &state->cellX, &state->cellZ);
        WC_LEVEL_CONT_INTERFACE(state->controller)->sunTileToWorldPos(obj, state->cellX, state->cellZ, &x, &z);
    } else {
        WC_LEVEL_CONT_INTERFACE(state->controller)->getInitialMoonTileXY(state->blockId, &state->cellX, &state->cellZ);
        WC_LEVEL_CONT_INTERFACE(state->controller)->moonTileToWorldPos(obj, state->cellX, state->cellZ, &x, &z);
    }

    minX = x - 56.0f;
    maxX = x + 56.0f;
    if (player->anim.localPosX > maxX || player->anim.localPosX < minX) {
        return 1;
    }

    minZ = z - 56.0f;
    maxZ = z + 56.0f;
    if (player->anim.localPosZ > maxZ || player->anim.localPosZ < minZ) {
        return 1;
    }

    return 0;
}

ObjectDescriptor gWCPushBlockObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_10_SLOTS,
    wcpushblock_initialise,
    wcpushblock_release,
    0,
    (ObjectDescriptorCallback)wcpushblock_init,
    (ObjectDescriptorCallback)wcpushblock_update,
    wcpushblock_hitDetect,
    (ObjectDescriptorCallback)wcpushblock_render,
    wcpushblock_free,
    (ObjectDescriptorCallback)wcpushblock_getObjectTypeId,
    wcpushblock_getExtraSize,
};

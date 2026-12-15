/*
 * WCLevelCont (DLL 653). The first visit has timed Sun and Moon beacons.
 * On the return visit each temple has a four-block grid and a timed run.
 * The Sun Temple also has three separate pushable blocks. The Moon Temple
 * has a collapsing floor with three timed portcullises.
 */
#include "main/audio/music_api.h"
#include "main/game_timer.h"
#include "main/gamebits.h"
#include "main/lightmap_api.h"
#include "main/mapEventTypes.h"
#include "main/objtype.h"
#include "main/sky_interface.h"
#include "main/dll/WC/dll_028D_wclevelcont.h"
#include "main/render_envfx_api.h"
#include "main/sky_api.h"
#include "main/audio/music_trigger_ids.h"
#include "main/gamebit_ids.h"
#include "main/object_render.h"
#include "dlls/object_descriptor.h"
#include "main/frame_timing.h"
#include "main/objseq.h"
#include "main/audio/sfx_trigger_ids.h"
#include "main/audio/sfx_play_legacy_api.h"
#include "main/vecmath.h"
#include "string.h"
#include "sys/objects.h"
#include "main/game_timer_control_api.h"

/* env effects co-activated once on first update (gated by gamebit 0xe05) alongside the sky preset; opaque distinct roles */
#define WCLEVELCONT_ENVFX_A 0x1fb
#define WCLEVELCONT_ENVFX_B 0x1ff
#define WCLEVELCONT_ENVFX_C 0x1fc
#define WCLEVELCONT_ENVFX_D 0x1fd

u8 gWcMoonTileGrid[8][8];

#define WCLEVELCONT_TILE_MESSAGE_TEXT_ID 1401
#define WCLEVELCONT_TILE_MESSAGE_FRAMES  300.0f

void wclevelcont_updateAct2State(GameObject* obj, WcLevelControlState* state) {
    f32 sunTime;

    (*gSkyInterface)->getSunPosition(&sunTime);
    switch (state->mode) {
    case WCLEVELCTL_MODE_SUN_RUN_INIT:
        gameTimerInit(GAME_TIMER_COUNT_DOWN | GAME_TIMER_LOOP_SOUND | GAME_TIMER_END_SOUND | GAME_TIMER_DISPLAY, 0x50);
        gameTimerResume();
        state->mode = WCLEVELCTL_MODE_SUN_RUN_ACTIVE;
        break;
    case WCLEVELCTL_MODE_SUN_RUN_ACTIVE:
        if (mainGetBit(GAMEBIT_WC_SunRunComplete) != 0) {
            GameObject* player;
            mainSetBits(GAMEBIT_WC_SunRunExitEnabled, 1);
            mainSetBits(GAMEBIT_WC_SunRunEntranceBlocked, 0);
            player = (GameObject*)Obj_GetPlayerObject();
            (*gMapEventInterface)->savePoint(&player->anim.localPosX, player->anim.rotX, 1, 0);
            state->completionFlags |= WCLEVELCTL_FLAG_SUN_RUN;
            state->mode = WCLEVELCTL_MODE_IDLE;
            Sfx_PlayFromObject(0, SFXTRIG_mpick1_b);
            gameTimerStop();
        } else if (isGameTimerDisabled() != 0) {
            mainSetBits(GAMEBIT_WC_SunRunExitEnabled, 0);
            mainSetBits(GAMEBIT_WC_SunRunEntranceBlocked, 0);
            if (mainGetBit(GAMEBIT_WC_SunRunExitLatch) == 0) {
                mainSetBits(GAMEBIT_WC_SunRunPadPressed, 0);
                mainSetBits(GAMEBIT_WC_SunRunLever1Activated, 1);
                mainSetBits(GAMEBIT_WC_SunRunLever2Activated, 1);
                mainSetBits(GAMEBIT_WC_SunRunProjectileSwitch, 1);
                mainSetBits(GAMEBIT_WC_SunRunLever3Activated, 1);
                state->mode = WCLEVELCTL_MODE_IDLE;
            }
        }
        break;
    default:
        if (!(state->completionFlags & WCLEVELCTL_FLAG_SUN_RUN) && mainGetBit(GAMEBIT_WC_SunRunPadPressed) != 0) {
            mainSetBits(GAMEBIT_WC_SunRunEntranceBlocked, 1);
            mainSetBits(GAMEBIT_WC_SunRunLever2Enabled, 0);
            if (mainGetBit(GAMEBIT_WC_SunRunStart) != 0) {
                mainSetBits(GAMEBIT_WC_SunRunLever1Activated, 0);
                mainSetBits(GAMEBIT_WC_SunRunLever2Activated, 0);
                mainSetBits(GAMEBIT_WC_SunRunProjectileSwitch, 0);
                mainSetBits(GAMEBIT_WC_SunRunLever3Activated, 0);
                mainSetBits(GAMEBIT_WC_SunRunExitEnabled, 1);
                state->mode = WCLEVELCTL_MODE_SUN_RUN_INIT;
            }
        }
        break;
    }

    if (!(state->completionFlags & WCLEVELCTL_FLAG_SUN_GRID)) {
        if ((u8)mainGetBit(GAMEBIT_WC_SunPushBlockCount) == WC_GRID_BLOCK_COUNT) {
            mainSetBits(GAMEBIT_WC_SunPushBlockSolved, 1);
            Sfx_PlayFromObject(0, SFXTRIG_mpick1_b);
            state->completionFlags |= WCLEVELCTL_FLAG_SUN_GRID;
        } else if (mainGetBit(GAMEBIT_WC_SunPushBlockFade) != 0) {
            if (state->sunGridResetTimer <= 0.0f) {
                mainSetBits(GAMEBIT_WC_SunPushBlockCount, 0);
                memcpy(gWcSunTileGrid, gWcSunTileGridInitial.g, 0x40);
                state->sunGridResetTimer = 20.0f;
            }
        }
        if (state->sunGridResetTimer > 0.0f) {
            state->sunGridResetTimer -= timeDelta;
            if (state->sunGridResetTimer <= 0.0f) {
                mainSetBits(GAMEBIT_WC_SunPushBlockFade, 0);
            }
        }
    }

    if (!(state->completionFlags & WCLEVELCTL_FLAG_MOON_GRID)) {
        if ((u8)mainGetBit(GAMEBIT_WC_MoonPushBlockCount) == WC_GRID_BLOCK_COUNT) {
            mainSetBits(GAMEBIT_WC_MoonPushBlockSolved, 1);
            Sfx_PlayFromObject(0, SFXTRIG_mpick1_b);
            state->completionFlags |= WCLEVELCTL_FLAG_MOON_GRID;
        } else if (mainGetBit(GAMEBIT_WC_MoonPushBlockFade) != 0) {
            if (state->moonGridResetTimer <= 0.0f) {
                mainSetBits(GAMEBIT_WC_MoonPushBlockCount, 0);
                memcpy(gWcMoonTileGrid, gWcMoonTileGridInitial.g, 0x40);
                state->moonGridResetTimer = 20.0f;
            }
        }
        if (state->moonGridResetTimer > 0.0f) {
            state->moonGridResetTimer -= timeDelta;
            if (state->moonGridResetTimer <= 0.0f) {
                mainSetBits(GAMEBIT_WC_MoonPushBlockFade, 0);
            }
        }
    }

    if (!(state->completionFlags & WCLEVELCTL_FLAG_SUN_BLOCKS)) {
        if (mainGetBit(GAMEBIT_WC_SunBlock1Locked) != 0 && mainGetBit(GAMEBIT_WC_SunBlock2Locked) != 0 &&
            mainGetBit(GAMEBIT_WC_SunBlock3Locked) != 0) {
            mainSetBits(GAMEBIT_WC_SunThreeBlocksSolved, 1);
            Sfx_PlayFromObject(0, SFXTRIG_mpick1_b);
            state->completionFlags |= WCLEVELCTL_FLAG_SUN_BLOCKS;
        } else if (!state->sunBlockChimes.block1 && mainGetBit(GAMEBIT_WC_SunBlock1Locked) != 0) {
            Sfx_PlayFromObject(0, SFXTRIG_menuups16k);
            state->sunBlockChimes.block1 = 1;
        } else if (!state->sunBlockChimes.block2 && mainGetBit(GAMEBIT_WC_SunBlock2Locked) != 0) {
            Sfx_PlayFromObject(0, SFXTRIG_menuups16k);
            state->sunBlockChimes.block2 = 1;
        } else if (!state->sunBlockChimes.block3 && mainGetBit(GAMEBIT_WC_SunBlock3Locked) != 0) {
            Sfx_PlayFromObject(0, SFXTRIG_menuups16k);
            state->sunBlockChimes.block3 = 1;
        }
    }

    if (!(state->completionFlags & WCLEVELCTL_FLAG_MOON_RUN)) {
        if (mainGetBit(GAMEBIT_WC_MoonRunComplete) != 0) {
            GameObject* player;
            mainSetBits(GAMEBIT_WC_MoonRunTimerEnabled, 0);
            mainSetBits(GAMEBIT_WC_MoonRunExitEnabled, 1);
            mainSetBits(GAMEBIT_WC_MoonRunEntranceBlocked, 0);
            mainSetBits(GAMEBIT_WC_MoonRunAnimatorActive, 0);
            player = (GameObject*)Obj_GetPlayerObject();
            (*gMapEventInterface)->savePoint(&player->anim.localPosX, player->anim.rotX, 1, 0);
            Sfx_PlayFromObject(0, SFXTRIG_mpick1_b);
            state->completionFlags |= WCLEVELCTL_FLAG_MOON_RUN;
        }
    }

    state->completionFlags &= ~WCLEVELCTL_FLAG_TRIGGERED;
    if (mainGetBit(GAMEBIT_Tricky_SaidGoodBye) != 0) {
        mainSetBits(GAMEBIT_Tricky_Unlocked_Sidekick_Commands, 0);
        mainSetBits(GAMEBIT_Tricky_Spawns, 0);
        if (mainGetBit(GAMEBIT_TrickyTalk) == 0xff) {
            mainSetBits(GAMEBIT_TrickyTalk, randomGetRange(6, 7));
        }
    }
}

u8 gWcSunTileGrid[9][8];

void wclevelcont_updateAct1State(GameObject* obj, WcLevelControlState* state) {
    if (state->completionFlags & WCLEVELCTL_FLAG_EVENT_ACTIVE) {
        return;
    }
    state->previousMode = state->mode;
    switch (state->mode) {
    case WCLEVELCTL_MODE_SUN_BEACON:
        if (state->completionFlags & WCLEVELCTL_FLAG_TRIGGERED) {
            gameTimerInit(GAME_TIMER_COUNT_DOWN | GAME_TIMER_LOOP_SOUND | GAME_TIMER_END_SOUND | GAME_TIMER_DISPLAY,
                          0x3c);
            gameTimerResume();
            mainSetBits(GAMEBIT_WC_BeaconTimerActive, 1);
            mainSetBits(GAMEBIT_WC_SunBeaconTimerActive, 1);
        } else if (mainGetBit(GAMEBIT_WC_SunBeaconLit) != 0) {
            state->completionFlags |= WCLEVELCTL_FLAG_SUN_BEACON;
            gameTimerStop();
            if (mainGetBit(GAMEBIT_WC_MoonBeaconLit) != 0) {
                Sfx_PlayFromObject(0, SFXTRIG_mpick1_b);
            } else {
                Sfx_PlayFromObject(0, SFXTRIG_menuups16k);
            }
            mainSetBits(GAMEBIT_WC_BeaconTimerActive, 0);
            mainSetBits(GAMEBIT_WC_SunBeaconTimerActive, 0);
            if (mainGetBit(GAMEBIT_WC_MoonBeaconLit) != 0) {
                (*gObjectTriggerInterface)->runSequence(0, obj, -1);
                state->mode = WCLEVELCTL_MODE_SEQUENCE;
            } else {
                (*gObjectTriggerInterface)->runSequence(1, obj, -1);
                state->mode = WCLEVELCTL_MODE_IDLE;
            }
            state->completionFlags |= WCLEVELCTL_FLAG_EVENT_ACTIVE;
        } else if (isGameTimerDisabled() != 0) {
            mainSetBits(GAMEBIT_WC_SunBeaconActive, 0);
            mainSetBits(GAMEBIT_WC_SunBeaconPadPressed, 0);
            mainSetBits(GAMEBIT_WC_BeaconTimerActive, 0);
            mainSetBits(GAMEBIT_WC_SunBeaconTimerActive, 0);
            state->mode = WCLEVELCTL_MODE_IDLE;
        }
        break;
    case WCLEVELCTL_MODE_MOON_BEACON:
        if (state->completionFlags & WCLEVELCTL_FLAG_TRIGGERED) {
            gameTimerInit(GAME_TIMER_COUNT_DOWN | GAME_TIMER_LOOP_SOUND | GAME_TIMER_END_SOUND | GAME_TIMER_DISPLAY,
                          0x50);
            gameTimerResume();
            mainSetBits(GAMEBIT_WC_BeaconTimerActive, 1);
            mainSetBits(GAMEBIT_WC_MoonBeaconTimerActive, 1);
        } else if (mainGetBit(GAMEBIT_WC_MoonBeaconLit) != 0) {
            state->completionFlags |= WCLEVELCTL_FLAG_MOON_BEACON;
            gameTimerStop();
            if (mainGetBit(GAMEBIT_WC_SunBeaconLit) != 0) {
                Sfx_PlayFromObject(0, SFXTRIG_mpick1_b);
            } else {
                Sfx_PlayFromObject(0, SFXTRIG_menuups16k);
            }
            mainSetBits(GAMEBIT_WC_BeaconTimerActive, 0);
            mainSetBits(GAMEBIT_WC_MoonBeaconTimerActive, 0);
            if (mainGetBit(GAMEBIT_WC_SunBeaconLit) != 0) {
                (*gObjectTriggerInterface)->runSequence(0, obj, -1);
                state->mode = WCLEVELCTL_MODE_SEQUENCE;
            } else {
                (*gObjectTriggerInterface)->runSequence(1, obj, -1);
                state->mode = WCLEVELCTL_MODE_IDLE;
            }
            state->completionFlags |= WCLEVELCTL_FLAG_EVENT_ACTIVE;
        } else if (isGameTimerDisabled() != 0) {
            mainSetBits(GAMEBIT_WC_MoonBeaconActive, 0);
            mainSetBits(GAMEBIT_WC_MoonBeaconPadPressed, 0);
            mainSetBits(GAMEBIT_WC_BeaconTimerActive, 0);
            mainSetBits(GAMEBIT_WC_MoonBeaconTimerActive, 0);
            state->mode = WCLEVELCTL_MODE_IDLE;
        }
        break;
    case WCLEVELCTL_MODE_SEQUENCE:
        if (mainGetBit(GAMEBIT_WC_FinalSequenceComplete) != 0) {
            GameObject* player;
            mainSetBits(GAMEBIT_WC_StopwatchEnabled, 0);
            mainSetBits(GAMEBIT_WC_FinalSequenceReward, 1);
            player = (GameObject*)Obj_GetPlayerObject();
            (*gMapEventInterface)->savePoint(&player->anim.localPosX, player->anim.rotX, 1, 0);
            state->mode = WCLEVELCTL_MODE_DONE;
        }
        break;
    case WCLEVELCTL_MODE_DONE:
        break;
    default:
        if (!(state->completionFlags & WCLEVELCTL_FLAG_SUN_BEACON) && mainGetBit(GAMEBIT_WC_SunBeaconPadPressed) != 0) {
            mainSetBits(GAMEBIT_WC_SunBeaconActive, 1);
            state->beaconCheckpointTimer = 70.0f;
            state->mode = WCLEVELCTL_MODE_SUN_BEACON;
            state->completionFlags |= WCLEVELCTL_FLAG_EVENT_ACTIVE;
            break;
        }
        if (!(state->completionFlags & WCLEVELCTL_FLAG_MOON_BEACON) &&
            mainGetBit(GAMEBIT_WC_MoonBeaconPadPressed) != 0) {
            mainSetBits(GAMEBIT_WC_MoonBeaconActive, 1);
            state->beaconCheckpointTimer = 70.0f;
            state->mode = WCLEVELCTL_MODE_MOON_BEACON;
            state->completionFlags |= WCLEVELCTL_FLAG_EVENT_ACTIVE;
        }
        break;
    }
    state->completionFlags &= ~WCLEVELCTL_FLAG_TRIGGERED;
}

int wclevelcont_seqFn(GameObject* obj, int unused, ObjSeqState* animUpdate) {
    WcLevelControlState* state = obj->extra;
    int i;

    state->completionFlags |= WCLEVELCTL_FLAG_TRIGGERED;
    state->completionFlags &= ~WCLEVELCTL_FLAG_EVENT_ACTIVE;
    if (state->previousMode == WCLEVELCTL_MODE_SUN_BEACON) {
        f32 t = state->beaconCheckpointTimer - timeDelta;
        state->beaconCheckpointTimer = t;
        if (t <= 0.0f) {
            GameObject* player;
            mainSetBits(GAMEBIT_WC_SunBeaconCheckpoint, 1);
            player = (GameObject*)Obj_GetPlayerObject();
            (*gMapEventInterface)->savePoint(&player->anim.localPosX, player->anim.rotX, 1, 0);
        }
    } else if (state->previousMode == WCLEVELCTL_MODE_MOON_BEACON) {
        f32 t = state->beaconCheckpointTimer - timeDelta;
        state->beaconCheckpointTimer = t;
        if (t <= 0.0f) {
            GameObject* player;
            mainSetBits(GAMEBIT_WC_MoonBeaconCheckpoint, 1);
            player = (GameObject*)Obj_GetPlayerObject();
            (*gMapEventInterface)->savePoint(&player->anim.localPosX, player->anim.rotX, 1, 0);
        }
    }
    for (i = 0; i < animUpdate->eventCount; i++) {
        switch (animUpdate->eventIds[i]) {
        case 1:
            state->mode = WCLEVELCTL_MODE_SUN_RUN_INIT;
            break;
        }
    }
    return 0;
}

u8 wclevelcont_traceMoonMove(GameObject* obj, s16 a, s16 b, f32* outX, f32* outZ, int dx, int dy) {
    int i;
    int limit;

    if (dx != 0) {
        int bi = b;
        if (dx == -1) {
            f32 pz, px;
            mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
            {
                f32 base = 24.0f;
                f32 ofs = 336.0f;
                *outX = base + (224.0f + px + ofs);
                *outZ = base + (128.0f + pz + (f32)(bi * 48));
            }
            a += 1;
            limit = 8;
        } else {
            f32 pz, px;
            mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
            {
                f32 base = 24.0f;
                f32 ofs = 0.0f;
                *outX = base + (224.0f + px + ofs);
                *outZ = base + (128.0f + pz + (f32)(bi * 48));
            }
            a -= 1;
            limit = -1;
        }
        for (i = a; i != limit; i -= dx) {
            if (gWcMoonTileGrid[i][b] != 0) {
                if (gWcMoonTileGrid[i][b] <= WC_GRID_BLOCK_COUNT) {
                    f32 pz, px;
                    i += dx;
                    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
                    *outX = 24.0f + (224.0f + px + (f32)((s16)i * 48));
                    return WC_GRID_HIT_BLOCK;
                }
                {
                    f32 pz, px;
                    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
                    *outX = 24.0f + (224.0f + px + (f32)((s16)i * 48));
                    return WC_GRID_HIT_TARGET;
                }
            }
        }
    } else {
        int ai = a;
        if (dy == -1) {
            f32 pz, px;
            mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
            {
                f32 base = 24.0f;
                f32 ofs = 336.0f;
                *outX = base + (224.0f + px + (f32)(ai * 48));
                *outZ = base + (128.0f + pz + ofs);
            }
            b += 1;
            limit = 8;
        } else {
            f32 pz, px;
            mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
            {
                f32 base = 24.0f;
                f32 ofs = 0.0f;
                *outX = base + (224.0f + px + (f32)(ai * 48));
                *outZ = base + (128.0f + pz + ofs);
            }
            b -= 1;
            limit = -1;
        }
        for (i = b; i != limit; i -= dy) {
            if (gWcMoonTileGrid[a][i] != 0) {
                if (gWcMoonTileGrid[a][i] <= WC_GRID_BLOCK_COUNT) {
                    f32 pz, px;
                    i += dy;
                    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
                    *outZ = 24.0f + (128.0f + pz + (f32)((s16)i * 48));
                    return WC_GRID_HIT_BLOCK;
                }
                {
                    f32 pz, px;
                    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
                    *outZ = 24.0f + (128.0f + pz + (f32)((s16)i * 48));
                    return WC_GRID_HIT_TARGET;
                }
            }
        }
    }
    return WC_GRID_REACHED_EDGE;
}

void wclevelcont_getSolvedMoonTileXY(s16 value, s16* outTileX, s16* outTileY) {
    int i, j;

    for (i = 0; i < 8; i++) {
        for (j = 0; j < 8; j++) {
            if (value == gWcMoonTileGridSolved.g[i][j]) {
                *outTileX = i;
                *outTileY = j;
                return;
            }
        }
    }
}

void wclevelcont_getInitialMoonTileXY(s16 value, s16* outTileX, s16* outTileY) {
    int i, j;

    for (i = 0; i < 8; i++) {
        for (j = 0; j < 8; j++) {
            if (value == gWcMoonTileGridInitial.g[i][j]) {
                *outTileX = i;
                *outTileY = j;
                return;
            }
        }
    }
}

u8 wclevelcont_getMoonTile(s16 tileX, s16 tileY) {
    if (tileX < 0 || tileX > 7 || tileY < 0 || tileY > 7) {
        return 0;
    }
    return gWcMoonTileGrid[tileX][tileY];
}

void wclevelcont_setMoonTile(int value, s16 tileX, s16 tileY) {
    if (tileX < 0 || tileX > 7 || tileY < 0 || tileY > 7) {
        return;
    }
    gWcMoonTileGrid[tileX][tileY] = value;
}

void wclevelcont_worldPosToMoonTile(GameObject* obj, f32 px, f32 pz, s16* outTileX, s16* outTileY) {
    f32 outX, outZ;

    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &outX, &outZ);
    *outTileX = (s16)((s16)(px - outX - 224.0f) / 48);
    *outTileY = (s16)((s16)(pz - outZ - 128.0f) / 48);
}

void wclevelcont_moonTileToWorldPos(GameObject* obj, s16 tileX, s16 tileY, f32* outXp, f32* outZp) {
    f32 outX, outZ;

    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &outX, &outZ);
    {
        f32 base = 24.0f;
        *outXp = base + (224.0f + outX + (f32)(tileX * 48));
        *outZp = base + (128.0f + outZ + (f32)(tileY * 48));
    }
}

u8 wclevelcont_traceSunMove(GameObject* obj, s16 a, s16 b, f32* outX, f32* outZ, int dx, int dy) {
    int i;
    int limit;

    if (dx != 0) {
        int bi = b;
        if (dx == -1) {
            f32 pz, px;
            mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
            {
                f32 base = 24.0f;
                f32 tx = 32.0f + px;
                f32 ofs = 336.0f;
                *outX = base + (tx + ofs);
                *outZ = (129.0f + pz + (f32)(bi * 48)) + base;
            }
            a += 1;
            limit = 8;
        } else {
            f32 pz, px;
            mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
            {
                f32 base = 24.0f;
                f32 tx = 32.0f + px;
                f32 ofs = 0.0f;
                *outX = base + (tx + ofs);
                *outZ = (129.0f + pz + (f32)(bi * 48)) + base;
            }
            a -= 1;
            limit = -1;
        }
        for (i = a; i != limit; i -= dx) {
            if (gWcSunTileGrid[i][b] != 0) {
                if (gWcSunTileGrid[i][b] <= WC_GRID_BLOCK_COUNT) {
                    f32 pz, px;
                    i += dx;
                    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
                    *outX = (32.0f + px + (f32)((s16)i * 48)) + 24.0f;
                    return WC_GRID_HIT_BLOCK;
                }
                {
                    f32 pz, px;
                    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
                    *outX = (32.0f + px + (f32)((s16)i * 48)) + 24.0f;
                    return WC_GRID_HIT_TARGET;
                }
            }
        }
    } else {
        int ai = a;
        if (dy == -1) {
            f32 pz, px;
            mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
            {
                f32 base = 24.0f;
                f32 tz;
                f32 ofs = 336.0f;
                *outX = (32.0f + px + (f32)(ai * 48)) + base;
                tz = 129.0f + pz;
                *outZ = base + (tz + ofs);
            }
            b += 1;
            limit = 8;
        } else {
            f32 pz, px;
            mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
            {
                f32 base = 24.0f;
                f32 tz;
                f32 ofs = 0.0f;
                *outX = (32.0f + px + (f32)(ai * 48)) + base;
                tz = 129.0f + pz;
                *outZ = base + (tz + ofs);
            }
            b -= 1;
            limit = -1;
        }
        for (i = b; i != limit; i -= dy) {
            if (gWcSunTileGrid[a][i] != 0) {
                if (gWcSunTileGrid[a][i] <= WC_GRID_BLOCK_COUNT) {
                    f32 pz, px;
                    i += dy;
                    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
                    *outZ = (129.0f + pz + (f32)((s16)i * 48)) + 24.0f;
                    return WC_GRID_HIT_BLOCK;
                }
                {
                    f32 pz, px;
                    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &px, &pz);
                    *outZ = (129.0f + pz + (f32)((s16)i * 48)) + 24.0f;
                    return WC_GRID_HIT_TARGET;
                }
            }
        }
    }
    return WC_GRID_REACHED_EDGE;
}

void wclevelcont_getSolvedSunTileXY(s16 value, s16* outTileX, s16* outTileY) {
    int i, j;

    for (i = 0; i < 8; i++) {
        for (j = 0; j < 8; j++) {
            if (value == gWcSunTileGridSolved.g[i][j]) {
                *outTileX = i;
                *outTileY = j;
                return;
            }
        }
    }
}

void wclevelcont_getInitialSunTileXY(s16 value, s16* outTileX, s16* outTileY) {
    int i, j;

    for (i = 0; i < 8; i++) {
        for (j = 0; j < 8; j++) {
            if (value == gWcSunTileGridInitial.g[i][j]) {
                *outTileX = i;
                *outTileY = j;
                return;
            }
        }
    }
}

u8 wclevelcont_getSunTile(s16 tileX, s16 tileY) {
    if (tileX < 0 || tileX > 7 || tileY < 0 || tileY > 7) {
        return 0;
    }
    return gWcSunTileGrid[tileX][tileY];
}

void wclevelcont_setSunTile(int value, s16 tileX, s16 tileY) {
    if (tileX < 0 || tileX > 7 || tileY < 0 || tileY > 7) {
        return;
    }
    gWcSunTileGrid[tileX][tileY] = value;
}

void wclevelcont_worldPosToSunTile(GameObject* obj, f32 px, f32 pz, s16* outTileX, s16* outTileY) {
    f32 outX, outZ;

    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &outX, &outZ);
    *outTileX = (s16)((s16)(px - outX - 32.0f) / 48);
    *outTileY = (s16)((s16)(pz - outZ - 129.0f) / 48);
}

void wclevelcont_sunTileToWorldPos(GameObject* obj, s16 tileX, s16 tileY, f32* outXp, f32* outZp) {
    f32 outX, outZ;

    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &outX, &outZ);
    {
        f32 base = 24.0f;
        *outXp = base + (32.0f + outX + (f32)(tileX * 48));
        *outZp = base + (129.0f + outZ + (f32)(tileY * 48));
    }
}

int wclevelcont_getExtraSize(void) {
    return sizeof(WcLevelControlState);
}

int wclevelcont_getObjectTypeId(void) {
    return 0;
}

void wclevelcont_free(GameObject* obj) {
    WcLevelControlState* state = obj->extra;
    u8 mode;

    objFreeObjectType(obj, WCLEVELCONT_OBJGROUP);
    mode = state->mode;
    if (mode == WCLEVELCTL_MODE_SUN_BEACON) {
        mainSetBits(GAMEBIT_WC_SunBeaconActive, 0);
        mainSetBits(GAMEBIT_WC_SunBeaconPadPressed, 0);
        mainSetBits(GAMEBIT_WC_BeaconTimerActive, 0);
        mainSetBits(GAMEBIT_WC_SunBeaconTimerActive, 0);
    } else if (mode == WCLEVELCTL_MODE_MOON_BEACON) {
        mainSetBits(GAMEBIT_WC_MoonBeaconActive, 0);
        mainSetBits(GAMEBIT_WC_MoonBeaconPadPressed, 0);
        mainSetBits(GAMEBIT_WC_BeaconTimerActive, 0);
        mainSetBits(GAMEBIT_WC_MoonBeaconTimerActive, 0);
    }
    gameTimerStop();
}

void wclevelcont_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible) {
    if (visible != 0) {
        objRenderModelAndHitVolumes(obj, p2, p3, p4, p5, 1.0f);
    }
}

void wclevelcont_hitDetect(void) {
}

void wclevelcont_syncProgressBits(WcLevelControlState* state) {
    int flag;

    if ((*gSkyInterface)->getSunPosition(0)) {
        if (state->thorntailMusicId != 0x2d) {
            state->thorntailMusicId = 0x2d;
            Music_Trigger(MUSICTRIG_PU1_Mysterious, 1);
        }
        if (state->ambientMusicId != -1) {
            state->ambientMusicId = 0xffff;
            Music_Trigger(MUSICTRIG_fox_arwing, 0);
        }
    } else {
        if (state->thorntailMusicId != 0x39) {
            state->thorntailMusicId = 0x39;
            Music_Trigger(MUSICTRIG_nightjungle, 1);
        }
        if (state->ambientMusicId != 0x22) {
            state->ambientMusicId = 0x22;
            Music_Trigger(MUSICTRIG_fox_arwing, 1);
        }
    }
    GameBitLatch_Update(&state->gameBitLatch, 0x8, -1, -1, GAMEBIT_WC_BeaconTimerActive, 0xd2);
    GameBitLatch_Update(&state->gameBitLatch, 0x4, -1, -1, GAMEBIT_WC_WarpActive0CCE, 0x36);
    GameBitLatch_Update(&state->gameBitLatch, 0x10, -1, -1, GAMEBIT_WC_MusicLatch0CD0, 0xd4);
    GameBitLatch_Update(&state->gameBitLatch, 0x40, -1, -1, GAMEBIT_SHRINE_MUSIC_LOCK, MUSICTRIG_PU3_Adventure_c4);
    flag = 0;
    if (mainGetBit(GAMEBIT_WC_BeaconTimerActive) == 0 &&
        (mainGetBit(GAMEBIT_WC_StopwatchEnabled) != 0 || gameTimerIsRunning() != 0)) {
        flag = 1;
    }
    mainSetBits(GAMEBIT_CountdownTimerRunning, flag);
    GameBitLatch_Update(&state->gameBitLatch, 0x80, -1, -1, GAMEBIT_CountdownTimerRunning, 0xaf);
}

void wclevelcont_update(GameObject* obj) {
    WcLevelControlState* state = obj->extra;
    f32 sunTime;

#if !defined(VERSION_GSAE01) && !defined(VERSION_GSAJ01)
    if (state->messageTimer > 0.0f) {
        gameTextSetColor(0xff, 0xff, 0xff, 0xff);
        gameTextShow(WCLEVELCONT_TILE_MESSAGE_TEXT_ID);
        state->messageTimer -= timeDelta;
        if (state->messageTimer < 0.0f) {
            state->messageTimer = 0.0f;
        }
    }
#endif
    if (obj->userData1 == 0) {
        if (mainGetBit(GAMEBIT_WC_MagicCaveRelated0E05) == 0) {
            getEnvfxActImmediately(obj, obj, WCLEVELCONT_ENVFX_A, 0);
            getEnvfxActImmediately(obj, obj, WCLEVELCONT_ENVFX_B, 0);
            getEnvfxActImmediately(obj, obj, WCLEVELCONT_ENVFX_C, 0);
            getEnvfxActImmediately(obj, obj, WCLEVELCONT_ENVFX_D, 0);
            skySetLightIndex(0, 0.0f);
            mainSetBits(GAMEBIT_WC_MagicCaveRelated0E05, 1);
        }
        obj->userData1 = 1;
    }
    switch ((*gMapEventInterface)->getMapAct(obj->anim.mapEventSlot)) {
    case 1:
    default:
        wclevelcont_updateAct1State(obj, state);
        break;
    case 2:
        wclevelcont_updateAct2State(obj, state);
        break;
    }
    wclevelcont_syncProgressBits(state);
    if ((*gSkyInterface)->getSunPosition(&sunTime)) {
        mainSetBits(GAMEBIT_WC_IsDay, 1);
        mainSetBits(GAMEBIT_WC_IsNight, 0);
    } else {
        mainSetBits(GAMEBIT_WC_IsDay, 0);
        mainSetBits(GAMEBIT_WC_IsNight, 1);
    }
}

void wclevelcont_init(GameObject* obj) {
    WcLevelControlState* state = obj->extra;
    u16 flags;

    obj->animEventCallback = wclevelcont_seqFn;
    mainSetBits(GAMEBIT_WC_SunPushBlockCount, 0);
    memcpy(gWcSunTileGrid, gWcSunTileGridInitial.g, 0x40);
    mainSetBits(GAMEBIT_WC_MoonPushBlockCount, 0);
    memcpy(gWcMoonTileGrid, gWcMoonTileGridInitial.g, 0x40);
#if !defined(VERSION_GSAE01) && !defined(VERSION_GSAJ01)
    state->messageTimer = WCLEVELCONT_TILE_MESSAGE_FRAMES;
#endif
    if (mainGetBit(GAMEBIT_WC_MoonBeaconLit) != 0) {
        state->completionFlags |= WCLEVELCTL_FLAG_MOON_BEACON;
    }
    if (mainGetBit(GAMEBIT_WC_SunBeaconLit) != 0) {
        state->completionFlags |= WCLEVELCTL_FLAG_SUN_BEACON;
    }
    if (mainGetBit(GAMEBIT_WC_MoonPushBlockSolved) != 0) {
        state->completionFlags |= WCLEVELCTL_FLAG_MOON_GRID;
    }
    if (mainGetBit(GAMEBIT_WC_SunPushBlockSolved) != 0) {
        state->completionFlags |= WCLEVELCTL_FLAG_SUN_GRID;
    }
    if (mainGetBit(GAMEBIT_WC_SunRunComplete) != 0) {
        state->completionFlags |= WCLEVELCTL_FLAG_SUN_RUN;
    }
    if (mainGetBit(GAMEBIT_WC_SunThreeBlocksSolved) != 0) {
        state->completionFlags |= WCLEVELCTL_FLAG_SUN_BLOCKS;
    }
    if (mainGetBit(GAMEBIT_WC_MoonRunComplete) != 0) {
        state->completionFlags |= WCLEVELCTL_FLAG_MOON_RUN;
    }
    if (mainGetBit(GAMEBIT_WC_FinalSequenceComplete) != 0) {
        state->completionFlags |= WCLEVELCTL_FLAG_FINAL_SEQUENCE;
    }
    flags = state->completionFlags;
    if (flags & WCLEVELCTL_FLAG_FINAL_SEQUENCE) {
        state->mode = WCLEVELCTL_MODE_DONE;
    } else if ((flags & WCLEVELCTL_FLAG_SUN_BEACON) && (flags & WCLEVELCTL_FLAG_MOON_BEACON)) {
        state->mode = WCLEVELCTL_MODE_SEQUENCE;
    }
    objAddObjectType(obj, WCLEVELCONT_OBJGROUP);
    mainSetBits(GAMEBIT_WC_SunRunLever1Activated, 1);
    mainSetBits(GAMEBIT_WC_SunRunLever2Activated, 1);
    mainSetBits(GAMEBIT_WC_SunRunProjectileSwitch, 1);
    mainSetBits(GAMEBIT_WC_SunRunLever3Activated, 1);
    (*gMapEventInterface)->getMapAct(obj->anim.mapEventSlot);
    state->sunBlockChimes.block1 = mainGetBit(GAMEBIT_WC_SunBlock1Locked);
    state->sunBlockChimes.block2 = mainGetBit(GAMEBIT_WC_SunBlock2Locked);
    state->sunBlockChimes.block3 = mainGetBit(GAMEBIT_WC_SunBlock3Locked);
}

void wclevelcont_release(void) {
}

void wclevelcont_initialise(void) {
}

WcTileGrid gWcSunTileGridInitial = {{
    {0, 0, 0, 0, 0, 0, 8, 0},
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 4, 0, 0, 0},
    {0, 2, 0, 0, 0, 0, 3, 0},
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 7},
    {0, 0, 0, 0, 6, 0, 0, 0},
    {0, 5, 0, 0, 1, 0, 0, 0},
}};
WcTileGrid gWcSunTileGridSolved = {{
    {0, 0, 0, 0, 0, 0, 4, 0},
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 3},
    {0, 0, 0, 0, 2, 0, 0, 0},
    {0, 1, 0, 0, 0, 0, 0, 0},
}};
WcTileGrid gWcMoonTileGridInitial = {{
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0, 1, 5, 0, 0, 2, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 3},
    {0, 0, 0, 0, 0, 0, 6, 0},
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 7},
    {0, 8, 0, 0, 4, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0},
}};
WcTileGrid gWcMoonTileGridSolved = {{
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 1, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 2, 0},
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 3},
    {0, 4, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0},
}};

ObjectDescriptor24 gWCLevelContObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_24_SLOTS,
    (ObjectDescriptorCallback)wclevelcont_initialise,
    (ObjectDescriptorCallback)wclevelcont_release,
    0,
    (ObjectDescriptorCallback)wclevelcont_init,
    (ObjectDescriptorCallback)wclevelcont_update,
    (ObjectDescriptorCallback)wclevelcont_hitDetect,
    (ObjectDescriptorCallback)wclevelcont_render,
    (ObjectDescriptorCallback)wclevelcont_free,
    (ObjectDescriptorCallback)wclevelcont_getObjectTypeId,
    (ObjectDescriptorExtraSizeCallback)wclevelcont_getExtraSize,
    (ObjectDescriptorCallback)wclevelcont_sunTileToWorldPos,
    (ObjectDescriptorCallback)wclevelcont_worldPosToSunTile,
    (ObjectDescriptorCallback)wclevelcont_setSunTile,
    (ObjectDescriptorCallback)wclevelcont_getSunTile,
    (ObjectDescriptorCallback)wclevelcont_getInitialSunTileXY,
    (ObjectDescriptorCallback)wclevelcont_getSolvedSunTileXY,
    (ObjectDescriptorCallback)wclevelcont_traceSunMove,
    (ObjectDescriptorCallback)wclevelcont_moonTileToWorldPos,
    (ObjectDescriptorCallback)wclevelcont_worldPosToMoonTile,
    (ObjectDescriptorCallback)wclevelcont_setMoonTile,
    (ObjectDescriptorCallback)wclevelcont_getMoonTile,
    (ObjectDescriptorCallback)wclevelcont_getInitialMoonTileXY,
    (ObjectDescriptorCallback)wclevelcont_getSolvedMoonTileXY,
    (ObjectDescriptorCallback)wclevelcont_traceMoonMove,
};

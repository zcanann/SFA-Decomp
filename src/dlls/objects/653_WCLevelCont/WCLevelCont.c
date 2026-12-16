/*
 * WCLevelCont (DLL 653). The first visit has timed Sun and Moon beacons.
 * On the return visit each temple has a four-block grid and a timed run.
 * The Sun Temple also has three separate pushable blocks. The Moon Temple
 * has a collapsing floor with three timed portcullises.
 */
#include "dlls/objects/653_WCLevelCont.h"

#include "main/audio/music_api.h"
#include "main/audio/music_trigger_ids.h"
#include "main/audio/sfx_play_api.h"
#include "main/audio/sfx_trigger_ids.h"
#include "main/frame_timing.h"
#include "main/game_timer.h"
#include "main/gamebit_ids.h"
#include "main/gamebits.h"
#include "main/gametext_color_api.h"
#include "main/gametext_show_api.h"
#include "main/lightmap_api.h"
#include "main/mapEventTypes.h"
#include "main/object_render.h"
#include "main/objseq.h"
#include "main/objtype.h"
#include "main/render_envfx_api.h"
#include "main/sky_api.h"
#include "main/sky_interface.h"
#include "main/vecmath.h"
#include "string.h"
#include "sys/objects.h"

#define WC_AREA_TITLE_FRAMES        300.0f
#define WC_BEACON_CHECKPOINT_FRAMES 70.0f
#define WC_GRID_RESET_FRAMES        20.0f

enum {
    WC_AREA_TITLE_TEXT_ID = 1401,
    WC_TILE_SIZE = 48,
};

enum WCLevelContEnvfx {
    WC_ENVFX_LIGHT_0 = 0x1FB,
    WC_ENVFX_CLOUD_ACTION = 0x1FC,
    WC_ENVFX_SKY2 = 0x1FD,
    WC_ENVFX_LIGHT_1 = 0x1FF,
};

enum WCLevelContSequence {
    WC_SEQUENCE_BOTH_BEACONS = 0,
    WC_SEQUENCE_FIRST_BEACON = 1,
};

enum WCLevelContFlag {
    WCLEVELCTL_FLAG_TRIGGERED = 0x1,
    WCLEVELCTL_FLAG_EVENT_ACTIVE = 0x2,
    WCLEVELCTL_FLAG_SUN_BEACON = 0x4,
    WCLEVELCTL_FLAG_MOON_BEACON = 0x8,
    WCLEVELCTL_FLAG_SUN_GRID = 0x10,
    WCLEVELCTL_FLAG_MOON_GRID = 0x20,
    WCLEVELCTL_FLAG_SUN_RUN = 0x40,
    WCLEVELCTL_FLAG_SUN_BLOCKS = 0x80,
    WCLEVELCTL_FLAG_MOON_RUN = 0x100,
    WCLEVELCTL_FLAG_FINAL_SEQUENCE = 0x200,
};

enum WCLevelContMode {
    WCLEVELCTL_MODE_IDLE = 0,
    WCLEVELCTL_MODE_SUN_BEACON = 1,
    WCLEVELCTL_MODE_MOON_BEACON = 2,
    WCLEVELCTL_MODE_SEQUENCE = 3,
    WCLEVELCTL_MODE_SUN_RUN_ACTIVE = 4,
    WCLEVELCTL_MODE_SUN_RUN_INIT = 6,
    WCLEVELCTL_MODE_DONE = 7,
};

WCTileGrid gWcMoonTileGrid;

static inline void wclevelcont_saveCheckpoint(void) {
    GameObject* player = Obj_GetPlayerObject();

    (*gMapEventInterface)->savePoint(&player->anim.localPosX, player->anim.rotX, 1, 0);
}

static inline void wclevelcont_startCountdown(int seconds) {
    gameTimerInit(GAME_TIMER_COUNT_DOWN | GAME_TIMER_LOOP_SOUND | GAME_TIMER_END_SOUND | GAME_TIMER_DISPLAY, seconds);
    gameTimerResume();
}

static inline void wclevelcont_setSunRunSwitches(int active) {
    mainSetBits(GAMEBIT_WC_SunRunLever1Activated, active);
    mainSetBits(GAMEBIT_WC_SunRunLever2Activated, active);
    mainSetBits(GAMEBIT_WC_SunRunProjectileSwitch, active);
    mainSetBits(GAMEBIT_WC_SunRunLever3Activated, active);
}

static inline void wclevelcont_updateGrid(WCLevelContState* state, enum WCGridModel model) {
    int isSun = model == WC_GRID_MODEL_SUN;
    int countBit = isSun ? GAMEBIT_WC_SunPushBlockCount : GAMEBIT_WC_MoonPushBlockCount;
    int solvedBit = isSun ? GAMEBIT_WC_SunPushBlockSolved : GAMEBIT_WC_MoonPushBlockSolved;
    int fadeBit = isSun ? GAMEBIT_WC_SunPushBlockFade : GAMEBIT_WC_MoonPushBlockFade;
    int solvedFlag = isSun ? WCLEVELCTL_FLAG_SUN_GRID : WCLEVELCTL_FLAG_MOON_GRID;
    f32* resetTimer = isSun ? &state->sunGridResetTimer : &state->moonGridResetTimer;

    if (state->flags & solvedFlag) {
        return;
    }

    if ((u8)mainGetBit(countBit) == WC_GRID_BLOCK_COUNT) {
        mainSetBits(solvedBit, 1);
        Sfx_PlayFromObject(NULL, SFXTRIG_mpick1_b);
        state->flags |= solvedFlag;
    } else if (mainGetBit(fadeBit) != 0 && *resetTimer <= 0.0f) {
        mainSetBits(countBit, 0);
        if (isSun) {
            memcpy(gWcSunTileGrid, gWcSunTileGridInitial, sizeof(WCTileGrid));
        } else {
            memcpy(gWcMoonTileGrid, gWcMoonTileGridInitial, sizeof(WCTileGrid));
        }
        *resetTimer = WC_GRID_RESET_FRAMES;
    }
    if (*resetTimer > 0.0f) {
        *resetTimer -= timeDelta;
        if (*resetTimer <= 0.0f) {
            mainSetBits(fadeBit, 0);
        }
    }
}

void wclevelcont_updateAct2State(GameObject* obj, WCLevelContState* state) {
    f32 sunTime;

    (*gSkyInterface)->getSunPosition(&sunTime);
    switch (state->mode) {
    case WCLEVELCTL_MODE_SUN_RUN_INIT:
        wclevelcont_startCountdown(80);
        state->mode = WCLEVELCTL_MODE_SUN_RUN_ACTIVE;
        break;
    case WCLEVELCTL_MODE_SUN_RUN_ACTIVE:
        if (mainGetBit(GAMEBIT_WC_SunRunComplete) != 0) {
            mainSetBits(GAMEBIT_WC_SunRunExitEnabled, 1);
            mainSetBits(GAMEBIT_WC_SunRunEntranceBlocked, 0);
            wclevelcont_saveCheckpoint();
            state->flags |= WCLEVELCTL_FLAG_SUN_RUN;
            state->mode = WCLEVELCTL_MODE_IDLE;
            Sfx_PlayFromObject(NULL, SFXTRIG_mpick1_b);
            gameTimerStop();
        } else if (isGameTimerDisabled() != 0) {
            mainSetBits(GAMEBIT_WC_SunRunExitEnabled, 0);
            mainSetBits(GAMEBIT_WC_SunRunEntranceBlocked, 0);
            if (mainGetBit(GAMEBIT_WC_SunRunExitLatch) == 0) {
                mainSetBits(GAMEBIT_WC_SunRunPadPressed, 0);
                wclevelcont_setSunRunSwitches(1);
                state->mode = WCLEVELCTL_MODE_IDLE;
            }
        }
        break;
    default:
        if (!(state->flags & WCLEVELCTL_FLAG_SUN_RUN) && mainGetBit(GAMEBIT_WC_SunRunPadPressed) != 0) {
            mainSetBits(GAMEBIT_WC_SunRunEntranceBlocked, 1);
            mainSetBits(GAMEBIT_WC_SunRunLever2Enabled, 0);
            if (mainGetBit(GAMEBIT_WC_SunRunStart) != 0) {
                wclevelcont_setSunRunSwitches(0);
                mainSetBits(GAMEBIT_WC_SunRunExitEnabled, 1);
                state->mode = WCLEVELCTL_MODE_SUN_RUN_INIT;
            }
        }
        break;
    }

    wclevelcont_updateGrid(state, WC_GRID_MODEL_SUN);
    wclevelcont_updateGrid(state, WC_GRID_MODEL_MOON);

    if (!(state->flags & WCLEVELCTL_FLAG_SUN_BLOCKS)) {
        if (mainGetBit(GAMEBIT_WC_SunBlock1Locked) != 0 && mainGetBit(GAMEBIT_WC_SunBlock2Locked) != 0 &&
            mainGetBit(GAMEBIT_WC_SunBlock3Locked) != 0) {
            mainSetBits(GAMEBIT_WC_SunThreeBlocksSolved, 1);
            Sfx_PlayFromObject(NULL, SFXTRIG_mpick1_b);
            state->flags |= WCLEVELCTL_FLAG_SUN_BLOCKS;
        } else if (!state->sunBlockChimes.block1 && mainGetBit(GAMEBIT_WC_SunBlock1Locked) != 0) {
            Sfx_PlayFromObject(NULL, SFXTRIG_menuups16k);
            state->sunBlockChimes.block1 = 1;
        } else if (!state->sunBlockChimes.block2 && mainGetBit(GAMEBIT_WC_SunBlock2Locked) != 0) {
            Sfx_PlayFromObject(NULL, SFXTRIG_menuups16k);
            state->sunBlockChimes.block2 = 1;
        } else if (!state->sunBlockChimes.block3 && mainGetBit(GAMEBIT_WC_SunBlock3Locked) != 0) {
            Sfx_PlayFromObject(NULL, SFXTRIG_menuups16k);
            state->sunBlockChimes.block3 = 1;
        }
    }

    if (!(state->flags & WCLEVELCTL_FLAG_MOON_RUN) && mainGetBit(GAMEBIT_WC_MoonRunComplete) != 0) {
        mainSetBits(GAMEBIT_WC_MoonRunTimerEnabled, 0);
        mainSetBits(GAMEBIT_WC_MoonRunExitEnabled, 1);
        mainSetBits(GAMEBIT_WC_MoonRunEntranceBlocked, 0);
        mainSetBits(GAMEBIT_WC_MoonRunAnimatorActive, 0);
        wclevelcont_saveCheckpoint();
        Sfx_PlayFromObject(NULL, SFXTRIG_mpick1_b);
        state->flags |= WCLEVELCTL_FLAG_MOON_RUN;
    }

    state->flags &= ~WCLEVELCTL_FLAG_TRIGGERED;
    if (mainGetBit(GAMEBIT_Tricky_SaidGoodBye) != 0) {
        mainSetBits(GAMEBIT_Tricky_Unlocked_Sidekick_Commands, 0);
        mainSetBits(GAMEBIT_Tricky_Spawns, 0);
        if (mainGetBit(GAMEBIT_TrickyTalk) == 0xff) {
            mainSetBits(GAMEBIT_TrickyTalk, randomGetRange(6, 7));
        }
    }
}

WCTileGrid gWcSunTileGrid;

static inline void wclevelcont_cancelBeacon(enum WCLevelContMode mode) {
    int isSun = mode == WCLEVELCTL_MODE_SUN_BEACON;

    mainSetBits(isSun ? GAMEBIT_WC_SunBeaconActive : GAMEBIT_WC_MoonBeaconActive, 0);
    mainSetBits(isSun ? GAMEBIT_WC_SunBeaconPadPressed : GAMEBIT_WC_MoonBeaconPadPressed, 0);
    mainSetBits(GAMEBIT_WC_BeaconTimerActive, 0);
    mainSetBits(isSun ? GAMEBIT_WC_SunBeaconTimerActive : GAMEBIT_WC_MoonBeaconTimerActive, 0);
}

static inline void wclevelcont_updateBeacon(GameObject* obj, WCLevelContState* state, enum WCLevelContMode mode) {
    int isSun = mode == WCLEVELCTL_MODE_SUN_BEACON;
    int timerBit = isSun ? GAMEBIT_WC_SunBeaconTimerActive : GAMEBIT_WC_MoonBeaconTimerActive;
    int litBit = isSun ? GAMEBIT_WC_SunBeaconLit : GAMEBIT_WC_MoonBeaconLit;
    int otherLitBit = isSun ? GAMEBIT_WC_MoonBeaconLit : GAMEBIT_WC_SunBeaconLit;

    if (state->flags & WCLEVELCTL_FLAG_TRIGGERED) {
        wclevelcont_startCountdown(isSun ? 60 : 80);
        mainSetBits(GAMEBIT_WC_BeaconTimerActive, 1);
        mainSetBits(timerBit, 1);
    } else if (mainGetBit(litBit) != 0) {
        state->flags |= isSun ? WCLEVELCTL_FLAG_SUN_BEACON : WCLEVELCTL_FLAG_MOON_BEACON;
        gameTimerStop();
        if (mainGetBit(otherLitBit) != 0) {
            Sfx_PlayFromObject(NULL, SFXTRIG_mpick1_b);
        } else {
            Sfx_PlayFromObject(NULL, SFXTRIG_menuups16k);
        }
        mainSetBits(GAMEBIT_WC_BeaconTimerActive, 0);
        mainSetBits(timerBit, 0);
        if (mainGetBit(otherLitBit) != 0) {
            (*gObjectTriggerInterface)->runSequence(WC_SEQUENCE_BOTH_BEACONS, obj, -1);
            state->mode = WCLEVELCTL_MODE_SEQUENCE;
        } else {
            (*gObjectTriggerInterface)->runSequence(WC_SEQUENCE_FIRST_BEACON, obj, -1);
            state->mode = WCLEVELCTL_MODE_IDLE;
        }
        state->flags |= WCLEVELCTL_FLAG_EVENT_ACTIVE;
    } else if (isGameTimerDisabled() != 0) {
        wclevelcont_cancelBeacon(mode);
        state->mode = WCLEVELCTL_MODE_IDLE;
    }
}

void wclevelcont_updateAct1State(GameObject* obj, WCLevelContState* state) {
    if (state->flags & WCLEVELCTL_FLAG_EVENT_ACTIVE) {
        return;
    }
    state->previousMode = state->mode;
    switch (state->mode) {
    case WCLEVELCTL_MODE_SUN_BEACON:
        wclevelcont_updateBeacon(obj, state, WCLEVELCTL_MODE_SUN_BEACON);
        break;
    case WCLEVELCTL_MODE_MOON_BEACON:
        wclevelcont_updateBeacon(obj, state, WCLEVELCTL_MODE_MOON_BEACON);
        break;
    case WCLEVELCTL_MODE_SEQUENCE:
        if (mainGetBit(GAMEBIT_WC_FinalSequenceComplete) != 0) {
            mainSetBits(GAMEBIT_WC_StopwatchEnabled, 0);
            mainSetBits(GAMEBIT_WC_FinalSequenceReward, 1);
            wclevelcont_saveCheckpoint();
            state->mode = WCLEVELCTL_MODE_DONE;
        }
        break;
    case WCLEVELCTL_MODE_DONE:
        break;
    default:
        if (!(state->flags & WCLEVELCTL_FLAG_SUN_BEACON) && mainGetBit(GAMEBIT_WC_SunBeaconPadPressed) != 0) {
            mainSetBits(GAMEBIT_WC_SunBeaconActive, 1);
            state->beaconCheckpointTimer = WC_BEACON_CHECKPOINT_FRAMES;
            state->mode = WCLEVELCTL_MODE_SUN_BEACON;
            state->flags |= WCLEVELCTL_FLAG_EVENT_ACTIVE;
            break;
        }
        if (!(state->flags & WCLEVELCTL_FLAG_MOON_BEACON) && mainGetBit(GAMEBIT_WC_MoonBeaconPadPressed) != 0) {
            mainSetBits(GAMEBIT_WC_MoonBeaconActive, 1);
            state->beaconCheckpointTimer = WC_BEACON_CHECKPOINT_FRAMES;
            state->mode = WCLEVELCTL_MODE_MOON_BEACON;
            state->flags |= WCLEVELCTL_FLAG_EVENT_ACTIVE;
        }
        break;
    }
    state->flags &= ~WCLEVELCTL_FLAG_TRIGGERED;
}

static inline void wclevelcont_updateBeaconCheckpoint(WCLevelContState* state, int checkpointBit) {
    f32 remaining = state->beaconCheckpointTimer - timeDelta;

    state->beaconCheckpointTimer = remaining;
    if (remaining <= 0.0f) {
        mainSetBits(checkpointBit, 1);
        wclevelcont_saveCheckpoint();
    }
}

int wclevelcont_seqFn(GameObject* obj, int unused, ObjSeqState* animUpdate) {
    WCLevelContState* state = obj->extra;
    int i;

    state->flags |= WCLEVELCTL_FLAG_TRIGGERED;
    state->flags &= ~WCLEVELCTL_FLAG_EVENT_ACTIVE;
    if (state->previousMode == WCLEVELCTL_MODE_SUN_BEACON) {
        wclevelcont_updateBeaconCheckpoint(state, GAMEBIT_WC_SunBeaconCheckpoint);
    } else if (state->previousMode == WCLEVELCTL_MODE_MOON_BEACON) {
        wclevelcont_updateBeaconCheckpoint(state, GAMEBIT_WC_MoonBeaconCheckpoint);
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

#define WC_TILE_CENTER (WC_TILE_SIZE * 0.5f)
#define WC_MOON_GRID_X 224.0f
#define WC_MOON_GRID_Z 128.0f
#define WC_SUN_GRID_X  32.0f
#define WC_SUN_GRID_Z  129.0f

#define WC_TILE_COORD(offset, origin, tile) (WC_TILE_CENTER + ((offset) + (origin) + (f32)((tile) * WC_TILE_SIZE)))
#define WC_OUTSIDE_GRID(x, z)               ((x) < 0 || (x) > WC_GRID_SIZE - 1 || (z) < 0 || (z) > WC_GRID_SIZE - 1)

static inline void wclevelcont_worldToTile(GameObject* obj, f32 x, f32 z, s16* outTileX, s16* outTileZ, f32 offsetX,
                                           f32 offsetZ) {
    f32 originZ, originX;

    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &originX, &originZ);
    *outTileX = (s16)(x - originX - offsetX) / WC_TILE_SIZE;
    *outTileZ = (s16)(z - originZ - offsetZ) / WC_TILE_SIZE;
}

static inline f32 wclevelcont_tileCenterX(GameObject* obj, s16 tileX, f32 offsetX) {
    f32 originX, originZ;

    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &originX, &originZ);
    return WC_TILE_COORD(offsetX, originX, tileX);
}

static inline f32 wclevelcont_tileCenterZ(GameObject* obj, s16 tileZ, f32 offsetZ) {
    f32 originX, originZ;

    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &originX, &originZ);
    return WC_TILE_COORD(offsetZ, originZ, tileZ);
}

static inline void wclevelcont_tileCenter(GameObject* obj, s16 tileX, s16 tileZ, f32* outX, f32* outZ, f32 offsetX,
                                          f32 offsetZ) {
    f32 originX, originZ;

    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &originX, &originZ);
    *outX = WC_TILE_COORD(offsetX, originX, tileX);
    *outZ = WC_TILE_COORD(offsetZ, originZ, tileZ);
}

/*
 * Both grids trace opposite (dx, dz). Aim for the edge first, then stop
 * on the first target or one tile short of the first block in the way.
 */
u8 wclevelcont_traceMoonMove(GameObject* obj, s16 tileX, s16 tileZ, f32* outX, f32* outZ, int dx, int dz) {
    int i;
    int limit;

    if (dx != 0) {
        int row = tileZ;
        if (dx == -1) {
            wclevelcont_tileCenter(obj, WC_GRID_SIZE - 1, row, outX, outZ, WC_MOON_GRID_X, WC_MOON_GRID_Z);
            tileX++;
            limit = WC_GRID_SIZE;
        } else {
            wclevelcont_tileCenter(obj, 0, row, outX, outZ, WC_MOON_GRID_X, WC_MOON_GRID_Z);
            tileX--;
            limit = -1;
        }
        for (i = tileX; i != limit; i -= dx) {
            if (gWcMoonTileGrid[i][tileZ] != 0) {
                if (gWcMoonTileGrid[i][tileZ] <= WC_GRID_BLOCK_COUNT) {
                    i += dx;
                    *outX = wclevelcont_tileCenterX(obj, i, WC_MOON_GRID_X);
                    return WC_GRID_HIT_BLOCK;
                }
                *outX = wclevelcont_tileCenterX(obj, i, WC_MOON_GRID_X);
                return WC_GRID_HIT_TARGET;
            }
        }
    } else {
        int column = tileX;
        if (dz == -1) {
            wclevelcont_tileCenter(obj, column, WC_GRID_SIZE - 1, outX, outZ, WC_MOON_GRID_X, WC_MOON_GRID_Z);
            tileZ++;
            limit = WC_GRID_SIZE;
        } else {
            wclevelcont_tileCenter(obj, column, 0, outX, outZ, WC_MOON_GRID_X, WC_MOON_GRID_Z);
            tileZ--;
            limit = -1;
        }
        for (i = tileZ; i != limit; i -= dz) {
            if (gWcMoonTileGrid[tileX][i] != 0) {
                if (gWcMoonTileGrid[tileX][i] <= WC_GRID_BLOCK_COUNT) {
                    i += dz;
                    *outZ = wclevelcont_tileCenterZ(obj, i, WC_MOON_GRID_Z);
                    return WC_GRID_HIT_BLOCK;
                }
                *outZ = wclevelcont_tileCenterZ(obj, i, WC_MOON_GRID_Z);
                return WC_GRID_HIT_TARGET;
            }
        }
    }
    return WC_GRID_REACHED_EDGE;
}

void wclevelcont_getSolvedMoonTileXY(s16 value, s16* outTileX, s16* outTileZ) {
    int x, z;

    for (x = 0; x < WC_GRID_SIZE; x++) {
        for (z = 0; z < WC_GRID_SIZE; z++) {
            if (value == gWcMoonTileGridSolved[x][z]) {
                *outTileX = x;
                *outTileZ = z;
                return;
            }
        }
    }
}

void wclevelcont_getInitialMoonTileXY(s16 value, s16* outTileX, s16* outTileZ) {
    int x, z;

    for (x = 0; x < WC_GRID_SIZE; x++) {
        for (z = 0; z < WC_GRID_SIZE; z++) {
            if (value == gWcMoonTileGridInitial[x][z]) {
                *outTileX = x;
                *outTileZ = z;
                return;
            }
        }
    }
}

u8 wclevelcont_getMoonTile(s16 tileX, s16 tileZ) {
    if (WC_OUTSIDE_GRID(tileX, tileZ)) {
        return 0;
    }
    return gWcMoonTileGrid[tileX][tileZ];
}

void wclevelcont_setMoonTile(int value, s16 tileX, s16 tileZ) {
    if (WC_OUTSIDE_GRID(tileX, tileZ)) {
        return;
    }
    gWcMoonTileGrid[tileX][tileZ] = value;
}

void wclevelcont_worldPosToMoonTile(GameObject* obj, f32 x, f32 z, s16* outTileX, s16* outTileZ) {
    wclevelcont_worldToTile(obj, x, z, outTileX, outTileZ, WC_MOON_GRID_X, WC_MOON_GRID_Z);
}

void wclevelcont_moonTileToWorldPos(GameObject* obj, s16 tileX, s16 tileZ, f32* outX, f32* outZ) {
    f32 originX, originZ;

    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &originX, &originZ);
    *outX = WC_TILE_COORD(WC_MOON_GRID_X, originX, tileX);
    *outZ = WC_TILE_COORD(WC_MOON_GRID_Z, originZ, tileZ);
}

u8 wclevelcont_traceSunMove(GameObject* obj, s16 tileX, s16 tileZ, f32* outX, f32* outZ, int dx, int dz) {
    int i;
    int limit;

    if (dx != 0) {
        int row = tileZ;
        if (dx == -1) {
            wclevelcont_tileCenter(obj, WC_GRID_SIZE - 1, row, outX, outZ, WC_SUN_GRID_X, WC_SUN_GRID_Z);
            tileX++;
            limit = WC_GRID_SIZE;
        } else {
            wclevelcont_tileCenter(obj, 0, row, outX, outZ, WC_SUN_GRID_X, WC_SUN_GRID_Z);
            tileX--;
            limit = -1;
        }
        for (i = tileX; i != limit; i -= dx) {
            if (gWcSunTileGrid[i][tileZ] != 0) {
                if (gWcSunTileGrid[i][tileZ] <= WC_GRID_BLOCK_COUNT) {
                    i += dx;
                    *outX = wclevelcont_tileCenterX(obj, i, WC_SUN_GRID_X);
                    return WC_GRID_HIT_BLOCK;
                }
                *outX = wclevelcont_tileCenterX(obj, i, WC_SUN_GRID_X);
                return WC_GRID_HIT_TARGET;
            }
        }
    } else {
        int column = tileX;
        if (dz == -1) {
            wclevelcont_tileCenter(obj, column, WC_GRID_SIZE - 1, outX, outZ, WC_SUN_GRID_X, WC_SUN_GRID_Z);
            tileZ++;
            limit = WC_GRID_SIZE;
        } else {
            wclevelcont_tileCenter(obj, column, 0, outX, outZ, WC_SUN_GRID_X, WC_SUN_GRID_Z);
            tileZ--;
            limit = -1;
        }
        for (i = tileZ; i != limit; i -= dz) {
            if (gWcSunTileGrid[tileX][i] != 0) {
                if (gWcSunTileGrid[tileX][i] <= WC_GRID_BLOCK_COUNT) {
                    i += dz;
                    *outZ = wclevelcont_tileCenterZ(obj, i, WC_SUN_GRID_Z);
                    return WC_GRID_HIT_BLOCK;
                }
                *outZ = wclevelcont_tileCenterZ(obj, i, WC_SUN_GRID_Z);
                return WC_GRID_HIT_TARGET;
            }
        }
    }
    return WC_GRID_REACHED_EDGE;
}

void wclevelcont_getSolvedSunTileXY(s16 value, s16* outTileX, s16* outTileZ) {
    int x, z;

    for (x = 0; x < WC_GRID_SIZE; x++) {
        for (z = 0; z < WC_GRID_SIZE; z++) {
            if (value == gWcSunTileGridSolved[x][z]) {
                *outTileX = x;
                *outTileZ = z;
                return;
            }
        }
    }
}

void wclevelcont_getInitialSunTileXY(s16 value, s16* outTileX, s16* outTileZ) {
    int x, z;

    for (x = 0; x < WC_GRID_SIZE; x++) {
        for (z = 0; z < WC_GRID_SIZE; z++) {
            if (value == gWcSunTileGridInitial[x][z]) {
                *outTileX = x;
                *outTileZ = z;
                return;
            }
        }
    }
}

u8 wclevelcont_getSunTile(s16 tileX, s16 tileZ) {
    if (WC_OUTSIDE_GRID(tileX, tileZ)) {
        return 0;
    }
    return gWcSunTileGrid[tileX][tileZ];
}

void wclevelcont_setSunTile(int value, s16 tileX, s16 tileZ) {
    if (WC_OUTSIDE_GRID(tileX, tileZ)) {
        return;
    }
    gWcSunTileGrid[tileX][tileZ] = value;
}

void wclevelcont_worldPosToSunTile(GameObject* obj, f32 x, f32 z, s16* outTileX, s16* outTileZ) {
    wclevelcont_worldToTile(obj, x, z, outTileX, outTileZ, WC_SUN_GRID_X, WC_SUN_GRID_Z);
}

void wclevelcont_sunTileToWorldPos(GameObject* obj, s16 tileX, s16 tileZ, f32* outX, f32* outZ) {
    f32 originX, originZ;

    mapGetBlockOriginForPos(obj->anim.localPosX, obj->anim.localPosY, obj->anim.localPosZ, &originX, &originZ);
    *outX = WC_TILE_COORD(WC_SUN_GRID_X, originX, tileX);
    *outZ = WC_TILE_COORD(WC_SUN_GRID_Z, originZ, tileZ);
}

int wclevelcont_getExtraSize(void) {
    return sizeof(WCLevelContState);
}

int wclevelcont_getObjectTypeId(void) {
    return 0;
}

void wclevelcont_free(GameObject* obj) {
    WCLevelContState* state = obj->extra;

    objFreeObjectType(obj, WCLEVELCONT_OBJGROUP);
    if (state->mode == WCLEVELCTL_MODE_SUN_BEACON) {
        wclevelcont_cancelBeacon(WCLEVELCTL_MODE_SUN_BEACON);
    } else if (state->mode == WCLEVELCTL_MODE_MOON_BEACON) {
        wclevelcont_cancelBeacon(WCLEVELCTL_MODE_MOON_BEACON);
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

void wclevelcont_syncProgressBits(WCLevelContState* state) {
    int countdownRunning;

    if ((*gSkyInterface)->getSunPosition(NULL)) {
        if (state->dayNightMusicId != MUSICTRIG_PU1_Mysterious) {
            state->dayNightMusicId = MUSICTRIG_PU1_Mysterious;
            Music_Trigger(MUSICTRIG_PU1_Mysterious, 1);
        }
        /* Retail compares a zero-extended u16 with -1, so this runs every daytime update. */
        if (state->ambientMusicId != -1) {
            state->ambientMusicId = 0xffff;
            Music_Trigger(MUSICTRIG_fox_arwing, 0);
        }
    } else {
        if (state->dayNightMusicId != MUSICTRIG_nightjungle) {
            state->dayNightMusicId = MUSICTRIG_nightjungle;
            Music_Trigger(MUSICTRIG_nightjungle, 1);
        }
        if (state->ambientMusicId != MUSICTRIG_fox_arwing) {
            state->ambientMusicId = MUSICTRIG_fox_arwing;
            Music_Trigger(MUSICTRIG_fox_arwing, 1);
        }
    }

    GameBitLatch_Update(&state->gameBitLatch, 0x8, -1, -1, GAMEBIT_WC_BeaconTimerActive, MUSICTRIG_cave_trade);
    GameBitLatch_Update(&state->gameBitLatch, 0x4, -1, -1, GAMEBIT_WC_WarpActive0CCE, MUSICTRIG_Teleport);
    GameBitLatch_Update(&state->gameBitLatch, 0x10, -1, -1, GAMEBIT_WC_MusicLatch0CD0, MUSICTRIG_new_ice_race);
    GameBitLatch_Update(&state->gameBitLatch, 0x40, -1, -1, GAMEBIT_SHRINE_MUSIC_LOCK, MUSICTRIG_PU3_Adventure_c4);

    countdownRunning = 0;
    if (mainGetBit(GAMEBIT_WC_BeaconTimerActive) == 0 &&
        (mainGetBit(GAMEBIT_WC_StopwatchEnabled) != 0 || gameTimerIsRunning() != 0)) {
        countdownRunning = 1;
    }
    mainSetBits(GAMEBIT_CountdownTimerRunning, countdownRunning);
    GameBitLatch_Update(&state->gameBitLatch, 0x80, -1, -1, GAMEBIT_CountdownTimerRunning, MUSICTRIG_CRF_Treasure);
}

void wclevelcont_update(GameObject* obj) {
    WCLevelContState* state = obj->extra;
    f32 sunTime;

#if !defined(VERSION_GSAE01) && !defined(VERSION_GSAJ01)
    if (state->areaTitleTimer > 0.0f) {
        gameTextSetColor(0xff, 0xff, 0xff, 0xff);
        gameTextShow(WC_AREA_TITLE_TEXT_ID);
        state->areaTitleTimer -= timeDelta;
        if (state->areaTitleTimer < 0.0f) {
            state->areaTitleTimer = 0.0f;
        }
    }
#endif
    if (obj->userData1 == 0) {
        if (mainGetBit(GAMEBIT_WC_EnvironmentInitialized) == 0) {
            getEnvfxActImmediately(obj, obj, WC_ENVFX_LIGHT_0, 0);
            getEnvfxActImmediately(obj, obj, WC_ENVFX_LIGHT_1, 0);
            getEnvfxActImmediately(obj, obj, WC_ENVFX_CLOUD_ACTION, 0);
            getEnvfxActImmediately(obj, obj, WC_ENVFX_SKY2, 0);
            skySetLightIndex(0, 0.0f);
            mainSetBits(GAMEBIT_WC_EnvironmentInitialized, 1);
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
    WCLevelContState* state = obj->extra;

    obj->animEventCallback = wclevelcont_seqFn;
    mainSetBits(GAMEBIT_WC_SunPushBlockCount, 0);
    memcpy(gWcSunTileGrid, gWcSunTileGridInitial, sizeof(WCTileGrid));
    mainSetBits(GAMEBIT_WC_MoonPushBlockCount, 0);
    memcpy(gWcMoonTileGrid, gWcMoonTileGridInitial, sizeof(WCTileGrid));
#if !defined(VERSION_GSAE01) && !defined(VERSION_GSAJ01)
    state->areaTitleTimer = WC_AREA_TITLE_FRAMES;
#endif
    if (mainGetBit(GAMEBIT_WC_MoonBeaconLit) != 0) {
        state->flags |= WCLEVELCTL_FLAG_MOON_BEACON;
    }
    if (mainGetBit(GAMEBIT_WC_SunBeaconLit) != 0) {
        state->flags |= WCLEVELCTL_FLAG_SUN_BEACON;
    }
    if (mainGetBit(GAMEBIT_WC_MoonPushBlockSolved) != 0) {
        state->flags |= WCLEVELCTL_FLAG_MOON_GRID;
    }
    if (mainGetBit(GAMEBIT_WC_SunPushBlockSolved) != 0) {
        state->flags |= WCLEVELCTL_FLAG_SUN_GRID;
    }
    if (mainGetBit(GAMEBIT_WC_SunRunComplete) != 0) {
        state->flags |= WCLEVELCTL_FLAG_SUN_RUN;
    }
    if (mainGetBit(GAMEBIT_WC_SunThreeBlocksSolved) != 0) {
        state->flags |= WCLEVELCTL_FLAG_SUN_BLOCKS;
    }
    if (mainGetBit(GAMEBIT_WC_MoonRunComplete) != 0) {
        state->flags |= WCLEVELCTL_FLAG_MOON_RUN;
    }
    if (mainGetBit(GAMEBIT_WC_FinalSequenceComplete) != 0) {
        state->flags |= WCLEVELCTL_FLAG_FINAL_SEQUENCE;
    }
    if (state->flags & WCLEVELCTL_FLAG_FINAL_SEQUENCE) {
        state->mode = WCLEVELCTL_MODE_DONE;
    } else if ((state->flags & WCLEVELCTL_FLAG_SUN_BEACON) && (state->flags & WCLEVELCTL_FLAG_MOON_BEACON)) {
        state->mode = WCLEVELCTL_MODE_SEQUENCE;
    }
    objAddObjectType(obj, WCLEVELCONT_OBJGROUP);
    wclevelcont_setSunRunSwitches(1);
    (*gMapEventInterface)->getMapAct(obj->anim.mapEventSlot);
    state->sunBlockChimes.block1 = mainGetBit(GAMEBIT_WC_SunBlock1Locked);
    state->sunBlockChimes.block2 = mainGetBit(GAMEBIT_WC_SunBlock2Locked);
    state->sunBlockChimes.block3 = mainGetBit(GAMEBIT_WC_SunBlock3Locked);
}

void wclevelcont_release(void) {
}

void wclevelcont_initialise(void) {
}

/* Rows are indexed by world X, columns by world Z. */
WCTileGrid gWcSunTileGridInitial = {
    {0, 0, 0, 0, 0, 0, 8, 0}, {0, 0, 0, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 4, 0, 0, 0}, {0, 2, 0, 0, 0, 0, 3, 0},
    {0, 0, 0, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 0, 0, 0, 7}, {0, 0, 0, 0, 6, 0, 0, 0}, {0, 5, 0, 0, 1, 0, 0, 0},
};

WCTileGrid gWcSunTileGridSolved = {
    {0, 0, 0, 0, 0, 0, 4, 0}, {0, 0, 0, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 0, 0, 0, 0},
    {0, 0, 0, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 0, 0, 0, 3}, {0, 0, 0, 0, 2, 0, 0, 0}, {0, 1, 0, 0, 0, 0, 0, 0},
};

WCTileGrid gWcMoonTileGridInitial = {
    {0, 0, 0, 0, 0, 0, 0, 0}, {0, 1, 5, 0, 0, 2, 0, 0}, {0, 0, 0, 0, 0, 0, 0, 3}, {0, 0, 0, 0, 0, 0, 6, 0},
    {0, 0, 0, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 0, 0, 0, 7}, {0, 8, 0, 0, 4, 0, 0, 0}, {0, 0, 0, 0, 0, 0, 0, 0},
};

WCTileGrid gWcMoonTileGridSolved = {
    {0, 0, 0, 0, 0, 0, 0, 0}, {0, 0, 1, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 0, 0, 2, 0},
    {0, 0, 0, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 0, 0, 0, 3}, {0, 4, 0, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 0, 0, 0, 0},
};

ObjectDescriptor24 gWCLevelContObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_24_SLOTS,
    wclevelcont_initialise,
    wclevelcont_release,
    0,
    (ObjectDescriptorCallback)wclevelcont_init,
    (ObjectDescriptorCallback)wclevelcont_update,
    wclevelcont_hitDetect,
    (ObjectDescriptorCallback)wclevelcont_render,
    (ObjectDescriptorCallback)wclevelcont_free,
    (ObjectDescriptorCallback)wclevelcont_getObjectTypeId,
    wclevelcont_getExtraSize,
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

#ifndef MAIN_DLL_WC_DLL_028D_WCLEVELCONT_H_
#define MAIN_DLL_WC_DLL_028D_WCLEVELCONT_H_

#include "global.h"
#include "dlls/objects/430_SH_LevelCon.h"
#include "game/objects/object.h"
#include "main/objseq.h"

#define WCLEVELCONT_OBJGROUP 9

/* Both the blocks and their targets select the grid by model bank. */
enum WCGridModel {
    WC_GRID_MODEL_MOON = 0,
    WC_GRID_MODEL_SUN = 1,
};

/* Each grid starts with block IDs 1-4 and target IDs 5-8. */
#define WC_GRID_BLOCK_COUNT 4

enum WCGridMoveResult {
    WC_GRID_HIT_BLOCK = 1,
    WC_GRID_HIT_TARGET = 2,
    WC_GRID_REACHED_EDGE = 4,
};

typedef struct WCLevelContInterface WCLevelContInterface;

struct WCLevelContInterface {
    u8 pad00[0x20];
    void (*sunTileToWorldPos)(GameObject* obj, s16 tileX, s16 tileY, f32* outX, f32* outZ);
    void (*worldPosToSunTile)(GameObject* obj, f32 x, f32 z, s16* outTileX, s16* outTileY);
    void (*setSunTile)(int value, s16 tileX, s16 tileY);
    u8 (*getSunTile)(s16 tileX, s16 tileY);
    void (*getInitialSunTileXY)(s16 value, s16* outTileX, s16* outTileY);
    void (*getSolvedSunTileXY)(s16 value, s16* outTileX, s16* outTileY);
    u8 (*traceSunMove)(GameObject* obj, s16 tileX, s16 tileY, f32* outX, f32* outZ, int dx, int dy);
    void (*moonTileToWorldPos)(GameObject* obj, s16 tileX, s16 tileY, f32* outX, f32* outZ);
    void (*worldPosToMoonTile)(GameObject* obj, f32 x, f32 z, s16* outTileX, s16* outTileY);
    void (*setMoonTile)(int value, s16 tileX, s16 tileY);
    u8 (*getMoonTile)(s16 tileX, s16 tileY);
    void (*getInitialMoonTileXY)(s16 value, s16* outTileX, s16* outTileY);
    void (*getSolvedMoonTileXY)(s16 value, s16* outTileX, s16* outTileY);
    u8 (*traceMoonMove)(GameObject* obj, s16 tileX, s16 tileY, f32* outX, f32* outZ, int dx, int dy);
};

#define WC_LEVEL_CONT_INTERFACE(controller) (*(WCLevelContInterface**)((controller)->anim.dll))

STATIC_ASSERT(offsetof(WCLevelContInterface, sunTileToWorldPos) == 0x20);
STATIC_ASSERT(offsetof(WCLevelContInterface, worldPosToSunTile) == 0x24);
STATIC_ASSERT(offsetof(WCLevelContInterface, setSunTile) == 0x28);
STATIC_ASSERT(offsetof(WCLevelContInterface, getSunTile) == 0x2C);
STATIC_ASSERT(offsetof(WCLevelContInterface, getInitialSunTileXY) == 0x30);
STATIC_ASSERT(offsetof(WCLevelContInterface, getSolvedSunTileXY) == 0x34);
STATIC_ASSERT(offsetof(WCLevelContInterface, traceSunMove) == 0x38);
STATIC_ASSERT(offsetof(WCLevelContInterface, moonTileToWorldPos) == 0x3C);
STATIC_ASSERT(offsetof(WCLevelContInterface, worldPosToMoonTile) == 0x40);
STATIC_ASSERT(offsetof(WCLevelContInterface, setMoonTile) == 0x44);
STATIC_ASSERT(offsetof(WCLevelContInterface, getMoonTile) == 0x48);
STATIC_ASSERT(offsetof(WCLevelContInterface, getInitialMoonTileXY) == 0x4C);
STATIC_ASSERT(offsetof(WCLevelContInterface, getSolvedMoonTileXY) == 0x50);
STATIC_ASSERT(offsetof(WCLevelContInterface, traceMoonMove) == 0x54);

typedef struct WCSunBlockChimes {
    u8 b80 : 1;
    u8 block1 : 1;
    u8 block2 : 1;
    u8 block3 : 2;
    u8 b07 : 3;
} WCSunBlockChimes;

#define WCLEVELCTL_FLAG_TRIGGERED      0x1
#define WCLEVELCTL_FLAG_EVENT_ACTIVE   0x2
#define WCLEVELCTL_FLAG_SUN_BEACON     0x4
#define WCLEVELCTL_FLAG_MOON_BEACON    0x8
#define WCLEVELCTL_FLAG_SUN_GRID       0x10
#define WCLEVELCTL_FLAG_MOON_GRID      0x20
#define WCLEVELCTL_FLAG_SUN_RUN        0x40
#define WCLEVELCTL_FLAG_SUN_BLOCKS     0x80
#define WCLEVELCTL_FLAG_MOON_RUN       0x100
#define WCLEVELCTL_FLAG_FINAL_SEQUENCE 0x200

#define WCLEVELCTL_MODE_IDLE           0
#define WCLEVELCTL_MODE_SUN_BEACON     1
#define WCLEVELCTL_MODE_MOON_BEACON    2
#define WCLEVELCTL_MODE_SEQUENCE       3
#define WCLEVELCTL_MODE_SUN_RUN_ACTIVE 4
#define WCLEVELCTL_MODE_SUN_RUN_INIT   6
#define WCLEVELCTL_MODE_DONE           7

typedef struct WcLevelControlState {
#if !defined(VERSION_GSAE01) && !defined(VERSION_GSAJ01)
    f32 messageTimer;
#endif
    f32 beaconCheckpointTimer;
    f32 moonGridResetTimer;
    f32 sunGridResetTimer;
    u8 mode;
    u8 previousMode;
    u8 pad0E[0x10 - 0x0E];
    GameBitLatchState gameBitLatch;
    WCSunBlockChimes sunBlockChimes;
    u8 pad15;
    u16 thorntailMusicId;
    u16 ambientMusicId;
    u16 completionFlags;
} WcLevelControlState;

STATIC_ASSERT(sizeof(WCSunBlockChimes) == 1);
#if defined(VERSION_GSAE01) || defined(VERSION_GSAJ01)
STATIC_ASSERT(sizeof(WcLevelControlState) == 0x1C);
STATIC_ASSERT(offsetof(WcLevelControlState, beaconCheckpointTimer) == 0x0);
STATIC_ASSERT(offsetof(WcLevelControlState, moonGridResetTimer) == 0x4);
STATIC_ASSERT(offsetof(WcLevelControlState, sunGridResetTimer) == 0x8);
STATIC_ASSERT(offsetof(WcLevelControlState, mode) == 0xC);
STATIC_ASSERT(offsetof(WcLevelControlState, previousMode) == 0xD);
STATIC_ASSERT(offsetof(WcLevelControlState, gameBitLatch) == 0x10);
STATIC_ASSERT(offsetof(WcLevelControlState, sunBlockChimes) == 0x14);
STATIC_ASSERT(offsetof(WcLevelControlState, thorntailMusicId) == 0x16);
STATIC_ASSERT(offsetof(WcLevelControlState, ambientMusicId) == 0x18);
STATIC_ASSERT(offsetof(WcLevelControlState, completionFlags) == 0x1A);
#else
STATIC_ASSERT(sizeof(WcLevelControlState) == 0x20);
STATIC_ASSERT(offsetof(WcLevelControlState, messageTimer) == 0x00);
STATIC_ASSERT(offsetof(WcLevelControlState, beaconCheckpointTimer) == 0x4);
STATIC_ASSERT(offsetof(WcLevelControlState, moonGridResetTimer) == 0x8);
STATIC_ASSERT(offsetof(WcLevelControlState, sunGridResetTimer) == 0xC);
STATIC_ASSERT(offsetof(WcLevelControlState, mode) == 0x10);
STATIC_ASSERT(offsetof(WcLevelControlState, previousMode) == 0x11);
STATIC_ASSERT(offsetof(WcLevelControlState, gameBitLatch) == 0x14);
STATIC_ASSERT(offsetof(WcLevelControlState, sunBlockChimes) == 0x18);
STATIC_ASSERT(offsetof(WcLevelControlState, thorntailMusicId) == 0x1A);
STATIC_ASSERT(offsetof(WcLevelControlState, ambientMusicId) == 0x1C);
STATIC_ASSERT(offsetof(WcLevelControlState, completionFlags) == 0x1E);
#endif

typedef union WcTileGrid {
    u8 g[8][8];
    u64 align8;
} WcTileGrid;

extern WcTileGrid gWcMoonTileGridSolved;
extern WcTileGrid gWcMoonTileGridInitial;
extern WcTileGrid gWcSunTileGridSolved;
extern WcTileGrid gWcSunTileGridInitial;
extern u8 gWcMoonTileGrid[][8];
extern u8 gWcSunTileGrid[][8];

void wclevelcont_getSolvedMoonTileXY(s16 value, s16* outTileX, s16* outTileY);
void wclevelcont_getInitialMoonTileXY(s16 value, s16* outTileX, s16* outTileY);
u8 wclevelcont_getMoonTile(s16 tileX, s16 tileY);
void wclevelcont_setMoonTile(int value, s16 tileX, s16 tileY);
void wclevelcont_worldPosToMoonTile(GameObject* obj, f32 px, f32 pz, s16* outTileX, s16* outTileY);
void wclevelcont_moonTileToWorldPos(GameObject* obj, s16 tileX, s16 tileY, f32* outX, f32* outZ);
void wclevelcont_getSolvedSunTileXY(s16 value, s16* outTileX, s16* outTileY);
void wclevelcont_getInitialSunTileXY(s16 value, s16* outTileX, s16* outTileY);
u8 wclevelcont_getSunTile(s16 tileX, s16 tileY);
void wclevelcont_setSunTile(int value, s16 tileX, s16 tileY);
void wclevelcont_worldPosToSunTile(GameObject* obj, f32 px, f32 pz, s16* outTileX, s16* outTileY);
void wclevelcont_sunTileToWorldPos(GameObject* obj, s16 tileX, s16 tileY, f32* outX, f32* outZ);
int wclevelcont_getExtraSize(void);
int wclevelcont_getObjectTypeId(void);
void wclevelcont_free(GameObject* obj);
void wclevelcont_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible);
void wclevelcont_hitDetect(void);
void wclevelcont_syncProgressBits(WcLevelControlState* state);
void wclevelcont_update(GameObject* obj);
void wclevelcont_updateAct2State(GameObject* obj, WcLevelControlState* state);
u8 wclevelcont_traceSunMove(GameObject* obj, s16 x, s16 y, f32* outX, f32* outZ, int dx, int dy);
void wclevelcont_updateAct1State(GameObject* obj, WcLevelControlState* state);
int wclevelcont_seqFn(GameObject* obj, int unused, ObjSeqState* animUpdate);
u8 wclevelcont_traceMoonMove(GameObject* obj, s16 x, s16 y, f32* outX, f32* outZ, int dx, int dy);
void wclevelcont_init(GameObject* obj);
void wclevelcont_release(void);
void wclevelcont_initialise(void);

#endif /* MAIN_DLL_WC_DLL_028D_WCLEVELCONT_H_ */

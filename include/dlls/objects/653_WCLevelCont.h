#ifndef DLLS_OBJECTS_653_WCLEVELCONT_H_
#define DLLS_OBJECTS_653_WCLEVELCONT_H_

#include "dlls/object_descriptor.h"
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
enum {
    WC_GRID_SIZE = 8,
    WC_GRID_BLOCK_COUNT = 4,
};

enum WCGridMoveResult {
    WC_GRID_HIT_BLOCK = 1,
    WC_GRID_HIT_TARGET = 2,
    WC_GRID_REACHED_EDGE = 4,
};

typedef struct WCLevelContInterface {
    ObjectInterface base;
    void (*sunTileToWorldPos)(GameObject* obj, s16 tileX, s16 tileZ, f32* outX, f32* outZ);
    void (*worldPosToSunTile)(GameObject* obj, f32 x, f32 z, s16* outTileX, s16* outTileZ);
    void (*setSunTile)(int value, s16 tileX, s16 tileZ);
    u8 (*getSunTile)(s16 tileX, s16 tileZ);
    void (*getInitialSunTileXY)(s16 value, s16* outTileX, s16* outTileZ);
    void (*getSolvedSunTileXY)(s16 value, s16* outTileX, s16* outTileZ);
    u8 (*traceSunMove)(GameObject* obj, s16 tileX, s16 tileZ, f32* outX, f32* outZ, int dx, int dz);
    void (*moonTileToWorldPos)(GameObject* obj, s16 tileX, s16 tileZ, f32* outX, f32* outZ);
    void (*worldPosToMoonTile)(GameObject* obj, f32 x, f32 z, s16* outTileX, s16* outTileZ);
    void (*setMoonTile)(int value, s16 tileX, s16 tileZ);
    u8 (*getMoonTile)(s16 tileX, s16 tileZ);
    void (*getInitialMoonTileXY)(s16 value, s16* outTileX, s16* outTileZ);
    void (*getSolvedMoonTileXY)(s16 value, s16* outTileX, s16* outTileZ);
    u8 (*traceMoonMove)(GameObject* obj, s16 tileX, s16 tileZ, f32* outX, f32* outZ, int dx, int dz);
} WCLevelContInterface;

#define WC_LEVEL_CONT_INTERFACE(controller) (*(WCLevelContInterface**)((controller)->anim.dll))

STATIC_ASSERT(sizeof(WCLevelContInterface) == 0x58);
STATIC_ASSERT(offsetof(WCLevelContInterface, base) == 0x00);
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
    u8 pad80 : 1;
    u8 block1 : 1;
    u8 block2 : 1;
    u8 block3 : 2;
    u8 pad07 : 3;
} WCSunBlockChimes;

typedef struct WCLevelContState {
#if !defined(VERSION_GSAE01) && !defined(VERSION_GSAJ01)
    f32 areaTitleTimer;
#endif
    f32 beaconCheckpointTimer;
    f32 moonGridResetTimer;
    f32 sunGridResetTimer;
    u8 mode;
    u8 previousMode;
    u8 padAfterMode[2];
    GameBitLatchState gameBitLatch;
    WCSunBlockChimes sunBlockChimes;
    u8 padAfterChimes;
    u16 dayNightMusicId;
    u16 ambientMusicId;
    u16 flags;
} WCLevelContState;

STATIC_ASSERT(sizeof(WCSunBlockChimes) == 1);
#if defined(VERSION_GSAE01) || defined(VERSION_GSAJ01)
STATIC_ASSERT(sizeof(WCLevelContState) == 0x1C);
STATIC_ASSERT(offsetof(WCLevelContState, beaconCheckpointTimer) == 0x0);
STATIC_ASSERT(offsetof(WCLevelContState, moonGridResetTimer) == 0x4);
STATIC_ASSERT(offsetof(WCLevelContState, sunGridResetTimer) == 0x8);
STATIC_ASSERT(offsetof(WCLevelContState, mode) == 0xC);
STATIC_ASSERT(offsetof(WCLevelContState, previousMode) == 0xD);
STATIC_ASSERT(offsetof(WCLevelContState, gameBitLatch) == 0x10);
STATIC_ASSERT(offsetof(WCLevelContState, sunBlockChimes) == 0x14);
STATIC_ASSERT(offsetof(WCLevelContState, dayNightMusicId) == 0x16);
STATIC_ASSERT(offsetof(WCLevelContState, ambientMusicId) == 0x18);
STATIC_ASSERT(offsetof(WCLevelContState, flags) == 0x1A);
#else
STATIC_ASSERT(sizeof(WCLevelContState) == 0x20);
STATIC_ASSERT(offsetof(WCLevelContState, areaTitleTimer) == 0x00);
STATIC_ASSERT(offsetof(WCLevelContState, beaconCheckpointTimer) == 0x4);
STATIC_ASSERT(offsetof(WCLevelContState, moonGridResetTimer) == 0x8);
STATIC_ASSERT(offsetof(WCLevelContState, sunGridResetTimer) == 0xC);
STATIC_ASSERT(offsetof(WCLevelContState, mode) == 0x10);
STATIC_ASSERT(offsetof(WCLevelContState, previousMode) == 0x11);
STATIC_ASSERT(offsetof(WCLevelContState, gameBitLatch) == 0x14);
STATIC_ASSERT(offsetof(WCLevelContState, sunBlockChimes) == 0x18);
STATIC_ASSERT(offsetof(WCLevelContState, dayNightMusicId) == 0x1A);
STATIC_ASSERT(offsetof(WCLevelContState, ambientMusicId) == 0x1C);
STATIC_ASSERT(offsetof(WCLevelContState, flags) == 0x1E);
#endif

typedef u8 WCTileGrid[WC_GRID_SIZE][WC_GRID_SIZE];

STATIC_ASSERT(sizeof(WCTileGrid) == 0x40);

extern WCTileGrid gWcSunTileGrid;
extern WCTileGrid gWcMoonTileGrid;
extern WCTileGrid gWcSunTileGridInitial;
extern WCTileGrid gWcSunTileGridSolved;
extern WCTileGrid gWcMoonTileGridInitial;
extern WCTileGrid gWcMoonTileGridSolved;
extern ObjectDescriptor24 gWCLevelContObjDescriptor;

void wclevelcont_updateAct2State(GameObject* obj, WCLevelContState* state);
void wclevelcont_updateAct1State(GameObject* obj, WCLevelContState* state);
int wclevelcont_seqFn(GameObject* obj, int unused, ObjSeqState* animUpdate);
u8 wclevelcont_traceMoonMove(GameObject* obj, s16 tileX, s16 tileZ, f32* outX, f32* outZ, int dx, int dz);
void wclevelcont_getSolvedMoonTileXY(s16 value, s16* outTileX, s16* outTileZ);
void wclevelcont_getInitialMoonTileXY(s16 value, s16* outTileX, s16* outTileZ);
u8 wclevelcont_getMoonTile(s16 tileX, s16 tileZ);
void wclevelcont_setMoonTile(int value, s16 tileX, s16 tileZ);
void wclevelcont_worldPosToMoonTile(GameObject* obj, f32 x, f32 z, s16* outTileX, s16* outTileZ);
void wclevelcont_moonTileToWorldPos(GameObject* obj, s16 tileX, s16 tileZ, f32* outX, f32* outZ);
u8 wclevelcont_traceSunMove(GameObject* obj, s16 tileX, s16 tileZ, f32* outX, f32* outZ, int dx, int dz);
void wclevelcont_getSolvedSunTileXY(s16 value, s16* outTileX, s16* outTileZ);
void wclevelcont_getInitialSunTileXY(s16 value, s16* outTileX, s16* outTileZ);
u8 wclevelcont_getSunTile(s16 tileX, s16 tileZ);
void wclevelcont_setSunTile(int value, s16 tileX, s16 tileZ);
void wclevelcont_worldPosToSunTile(GameObject* obj, f32 x, f32 z, s16* outTileX, s16* outTileZ);
void wclevelcont_sunTileToWorldPos(GameObject* obj, s16 tileX, s16 tileZ, f32* outX, f32* outZ);
int wclevelcont_getExtraSize(void);
int wclevelcont_getObjectTypeId(void);
void wclevelcont_free(GameObject* obj);
void wclevelcont_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible);
void wclevelcont_hitDetect(void);
void wclevelcont_syncProgressBits(WCLevelContState* state);
void wclevelcont_update(GameObject* obj);
void wclevelcont_init(GameObject* obj);
void wclevelcont_release(void);
void wclevelcont_initialise(void);

#endif /* DLLS_OBJECTS_653_WCLEVELCONT_H_ */

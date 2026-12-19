#ifndef MAIN_OBJPRINT_CHARACTER_API_H_
#define MAIN_OBJPRINT_CHARACTER_API_H_

#include "global.h"
#include "game/objects/object.h"

typedef struct CharacterEyeAnimState
{
    s8 lookAtActive; /* external look-at request gate */
    u8 pad01[3];
    f32 lookAtPosX;
    f32 lookAtPosY;
    f32 lookAtPosZ;
    f32 headTrackBlend; /* 1.0 -> 0.0 decay */
    s16 headYaw;
    s16 headYawStart; /* lerp source */
    u8 pad18[2];
    s16 headTrackMode;  /* low byte = state 0..6, high byte = far-flag */
    s16 headTrackTimer; /* -= framesThisStep */
    s8 blinkState;
    s8 blinkTimer;
    s8 movementTimer;
    u8 pad21;
    s16 movementStep;
    s32 movementTarget;
} CharacterEyeAnimState;

STATIC_ASSERT(sizeof(CharacterEyeAnimState) == 0x28);
STATIC_ASSERT(offsetof(CharacterEyeAnimState, headYaw) == 0x14);
STATIC_ASSERT(offsetof(CharacterEyeAnimState, headTrackMode) == 0x1A);
STATIC_ASSERT(offsetof(CharacterEyeAnimState, headTrackTimer) == 0x1C);

/* one tracked rotation channel; a joint uses a pair (yaw then pitch, 0x60 total) */
typedef struct ObjJointTrackChannel
{
    u8 pad00[0x14];
    s16 angle;      /* current/target angle */
    s16 angleStart; /* lerp start */
    u8 pad18[0x30 - 0x18];
} ObjJointTrackChannel;

/* Maximum rotation in degrees for each joint in the look-at chain. */
typedef struct ObjJointAimLimits {
    s16 yaw[15];
    s16 pitch[15];
} ObjJointAimLimits;

STATIC_ASSERT(sizeof(ObjJointAimLimits) == 0x3C);
STATIC_ASSERT(offsetof(ObjJointAimLimits, yaw) == 0);
STATIC_ASSERT(offsetof(ObjJointAimLimits, pitch) == 0x1E);

typedef struct ObjJointTrackPair
{
    ObjJointTrackChannel yaw;
    ObjJointTrackChannel pitch;
} ObjJointTrackPair;

STATIC_ASSERT(sizeof(ObjJointTrackChannel) == 0x30);
STATIC_ASSERT(sizeof(ObjJointTrackPair) == 0x60);

void characterDoEyeAnims(GameObject* obj, void* state);
void characterUpdateHeadLook(GameObject* obj, CharacterEyeAnimState* state, f32 scale);
void characterSetHeadYawToTarget(GameObject* obj, GameObject* target, CharacterEyeAnimState* state, int maxAngle);
void characterCloseEyes(GameObject* obj, void* state);
void characterAimHeadAtTarget(GameObject* obj, void* target, void* state, int limit, u8 inverted, int mode);

#endif /* MAIN_OBJPRINT_CHARACTER_API_H_ */

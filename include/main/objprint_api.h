#ifndef MAIN_OBJPRINT_API_H_
#define MAIN_OBJPRINT_API_H_

#include "global.h"
#include "game/objects/object.h"
#include "main/objprint_character_api.h"

typedef struct ModelFileHeader ModelFileHeader;
typedef struct ObjModel ObjModel;

int* objGetLookAtJointKeys(void);
void objGetJointWorldPosition(GameObject* obj, int key, f32* outPosition);
void characterClampJointVecs(GameObject* obj, int* keys, int count, int lo, int hi);
s16* objFindJointPoseVector(GameObject* obj, int key);
void characterHeadLookRelax(GameObject* obj, void* state);
void objSetColorFilter(s16 red, s16 green, s16 blue);
void objSetGlowColor(int red, int green, int blue, int alpha);
void objSetModelMatrixOverride(f32* matrix);
u8 objGetAlphaCompareThreshold(void);
void objSetAlphaCompareThreshold(u8 alpha);
void modelCalcVtxGroupMtxs(ModelFileHeader* def, ObjModel* model);
void staffUpdateSegmentTransforms(GameObject* staff, GameObject* obj, ObjModel* model, int a, int b, int c);
void objModelClearJointVectors(GameObject* obj);
int characterTrackJointList(GameObject* obj, int* keys, int count, ObjJointTrackPair* channels);
s16 objJointTracksAimAtTarget(GameObject* obj, GameObject* target, f32* targetPos, ObjJointTrackPair* channels,
                              const ObjJointAimLimits* limits, f32 yOffset, int unused, int basePitch);
void objJointTracksSetAngles(ObjJointTrackPair* tracks, int count, s16 yaw, s16 pitch);
void characterDecayJointVecs(GameObject* obj, int* keys, int count);
void objJointTracksCaptureCurrentAngles(GameObject* obj, int* keys, int count, ObjJointTrackPair* channels);

#endif /* MAIN_OBJPRINT_API_H_ */

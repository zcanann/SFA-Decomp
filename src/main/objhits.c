#define OBJHITS_SETTERS_S16
#include <string.h>
#include "main/frame_timing.h"
#include "main/shader_api.h"
#include "main/debug.h"
#include "MSL_C/PPCEABI/bare/H/math_api.h"
#include "game/objects/object.h"
#include "main/model.h"
#include "main/obj_contact.h"
#include "main/obj_list.h"
#include "main/objhits.h"
#include "main/object_transform.h"
#include "main/vecmath.h"
#include "main/track_dolphin_api.h"
#include "dolphin/os.h"
#include "main/asset_load.h"
#include "main/audio/sfx.h"
#include "main/mm.h"
#include "main/objanim_internal.h"
#include "main/objfx.h"
#include "main/objHitReact_types.h"
#include "main/dll/dll_005A_staffcollision.h"
#include "main/resource.h"
#include "dolphin/os/OSReport.h"
#include "dolphin/mtx.h"
#include "main/dll/objpathtransform_struct.h"
#include "main/game_ui_interface.h"
#include "main/lightmap_api.h"
#include "main/dll/player_api.h"
#include "sys/objects/lifecycle.h"
#include "sys/objects.h"
#include "main/objtype.h"
#include "main/obj_hit_region.h"
#include "main/obj_link.h"
#include "main/obj_message.h"
#include "main/obj_path.h"
#include "main/obj_query.h"
#include "main/obj_trigger.h"
#include "main/player_eye_anim.h"
#include "main/pad_api.h"
#include "main/audio/sfx_play_api.h"
#include "main/rcp_dolphin_render_api.h"
#include "main/texture.h"
#include "main/objprint_dolphin_api.h"
#include "main/curve_eval.h"
#include "main/objprint_anim_api.h"
#include "main/objprint_character_api.h"
#include "main/objprint_sound_api.h"
#include "main/newshadows.h"
#include "main/objtexture.h"
#include "main/object_render.h"
#include "main/dll/modgfx.h"
#include "dolphin/gx/GXLighting.h"
#include "dolphin/gx/GXPixel.h"
#include "MSL_C/PPCEABI/bare/H/inverse_trig.h"
#include "dolphin/gx/GXGeometry.h"
#include "dolphin/gx/GXTev.h"
#include "dolphin/gx/GXTransform.h"
#include "track/intersect_api.h"
#include "main/objprint_internal.h"
#include "main/objprint_render_api.h"

f32 gObjHitsPriorityHitTickDelta;
ObjAnimComponent** gObjHitReactResetObjects;
int gObjHitReactResetObjectCount;
ObjHitsPriorityWorkSlot* gObjHitsPriorityHitStates;
void* gObjHitsWorkBuffer;
void* gObjHitsPrimaryHitboxScratchBuffers[2];
void* gObjHitsSecondaryHitboxScratchBuffers[2];

GameObject* gObjHitsActiveHitVolumeObjects[OBJHITS_ACTIVE_HIT_VOLUME_OBJECT_COUNT] = {NULL};
ObjHitsSweepEntry* gObjHitsSweepEntryPtrs[OBJHITS_SWEEP_ENTRY_CAPACITY];
extern ObjHitsSweepEntry gObjHitsSweepEntries[OBJHITS_SWEEP_ENTRY_CAPACITY];
extern f32 gObjHitsResponseDominanceRatio;

void ObjHits_SumSkeletonHitPush(GameObject* obj, GameObject* other, ObjHitsSkeletonHit* hits, f32 totalWeight,
                                int keepVertical, Vec* out) {
    f32 weight;

    out->x = 0.0f;
    out->y = 0.0f;
    out->z = 0.0f;
    totalWeight = 2.0f * (1.0f / totalWeight);
    while (hits->pointIndexA != OBJHITS_SKELETON_HIT_SENTINEL) {
        weight = totalWeight * hits->inverseDistance;
        hits->axisDir[0] *= weight;
        hits->axisDir[1] *= weight;
        hits->axisDir[2] *= weight;
        out->x += hits->axisDir[0];
        out->y += hits->axisDir[1];
        out->z += hits->axisDir[2];
        hits++;
    }
    if (keepVertical == 0) {
        out->y = 0.0f;
    }
}

/* Retail body unknown; the E3 build's hit-volume test here gave a zero-distance hit this fallback. */
void ObjHits_SetFallbackHitDistance(ObjHitsSkeletonHit* hit) {
    if (0.0f == hit->signedSurfaceDistance) {
        hit->signedSurfaceDistance = 0.1f;
    }
    hit->inverseDistance = 1.0f;
}

static inline ObjModel* ObjHits_GetActiveModel(GameObject* obj) {
    ObjAnimComponent* objAnim = &obj->anim;
    return (ObjModel*)objAnim->banks[objAnim->bankIndex];
}

static inline f32 ObjHits_LengthSquared(f32 x, f32 y, f32 z) {
    return x * x + y * y + z * z;
}

static inline int ObjHits_JointPassesHorizontalCull(const Vec* jointPos, const Vec* parentPos, f32 doubledPointX,
                                                    f32 doubledPointZ, ModelJointWork* jointData, int joint,
                                                    f32 diameter, f32 jointRadius, f32 parentRadius) {
    f32 deltaZ;
    f32 deltaX;
    f32 limit;
    f32 maxJointDiameter;

    deltaX = (parentPos->x + jointPos->x) - doubledPointX;
    deltaZ = (parentPos->z + jointPos->z) - doubledPointZ;
    limit = jointData->jointLengths[joint];
    if (jointRadius > parentRadius) {
        maxJointDiameter = jointRadius + jointRadius;
    } else {
        maxJointDiameter = parentRadius + parentRadius;
    }
    limit = diameter + (limit + maxJointDiameter);
    limit *= limit;
    return ObjHits_LengthSquared(deltaX, 0.0f, deltaZ) < limit;
}

int ObjHits_CollectSkeletonHitsXZ(f32* point, f32 radius, ModelJointWork* jointData, ObjModel* model,
                                  ObjHitsSkeletonHit* hits, ObjHitsSkeletonHit** outBest, f32 yMax, f32 yMin,
                                  f32* outAccum) {
    float doubledPointX;
    float doubledPointZ;
    float diameter;
    float rootCullDistance;
    float* radii;
    int joint;
    int parent;
    int hitCount;
    ModelFileHeader* modelFile;
    ObjHitsSkeletonHit* hit;
    ObjModelJointMatrix* jointMatrix;
    float dx;
    float dz;
    float jointRadius;
    float parentRadius;
    float jointLength;
    float inverseJointLength;
    float distanceMagnitude;
    Vec jointPos;
    Vec parentPos;
    Vec axisDir;
    float axial;
    float distSq;
    float radSum;

    hitCount = 0;
    if (jointData == NULL) {
        return 0;
    }
    modelFile = model->file;
    radii = jointData->jointRadii;
    diameter = radius + radius;
    hit = hits;
    *outBest = hits;
    *outAccum = 0.0f;
    jointMatrix = ObjModel_GetJointMatrix((u8*)model, 0);
    jointPos.x = jointMatrix->translationX;
    jointPos.y = jointMatrix->translationY;
    jointPos.z = jointMatrix->translationZ;
    dx = jointPos.x - point[0];
    dz = jointPos.z - point[2];
    rootCullDistance = sqrtf(ObjHits_LengthSquared(dx, 0.0f, dz)) - radius;
    doubledPointX = point[0] + point[0];
    doubledPointZ = point[2] + point[2];
    joint = modelFile->jointCount;
    while (--joint != 0) {
        if (jointData->jointCullDistances[joint] > rootCullDistance) {
            parent = ((ModelBone*)modelFile->jointData)[joint].parent;
            jointMatrix = ObjModel_GetJointMatrix((u8*)model, joint);
            jointPos.x = jointMatrix->translationX;
            jointPos.y = jointMatrix->translationY;
            jointPos.z = jointMatrix->translationZ;
            jointMatrix = ObjModel_GetJointMatrix((u8*)model, parent);
            parentPos.x = jointMatrix->translationX;
            parentPos.y = jointMatrix->translationY;
            parentPos.z = jointMatrix->translationZ;
            jointData->touchedJoints[joint] = 1;
            jointData->touchedJoints[parent] = 1;
            jointRadius = radii[joint];
            parentRadius = radii[parent];
            if ((!(jointPos.y - jointRadius > yMax) || !(parentPos.y - parentRadius > yMax)) &&
                (!(jointPos.y + jointRadius < yMin) || !(parentPos.y + parentRadius < yMin))) {
                if (ObjHits_JointPassesHorizontalCull(&jointPos, &parentPos, doubledPointX, doubledPointZ, jointData,
                                                      joint, diameter, jointRadius, parentRadius)) {
                    axisDir.x = parentPos.x - jointPos.x;
                    axisDir.y = parentPos.y - jointPos.y;
                    axisDir.z = parentPos.z - jointPos.z;
                    jointLength = jointData->jointLengths[joint];
                    if (jointLength) {
                        inverseJointLength = 1.0f / jointLength;
                        axisDir.x *= inverseJointLength;
                        axisDir.y *= inverseJointLength;
                        axisDir.z *= inverseJointLength;
                    }
                    jointData->touchedJoints[joint] = 0;
                    jointData->touchedJoints[parent] = 0;
                    if (ObjHits_TestTaperedCapsuleXZ(point, radius, jointRadius, parentRadius, &jointPos.x, &axisDir.x,
                                                     &parentPos.x, jointData->jointLengths[joint], &axial, &distSq,
                                                     &radSum) != 0) {
                        jointData->touchedJoints[joint] = 1;
                        jointData->touchedJoints[parent] = 1;
                        hit->signedSurfaceDistance = radius + (sqrtf(distSq) - radSum);
                        if (0.0f == hit->signedSurfaceDistance) {
                            hit->signedSurfaceDistance = 1e-06f;
                        }
                        distanceMagnitude = (hit->signedSurfaceDistance > 0.0f) ? hit->signedSurfaceDistance
                                                                                : -hit->signedSurfaceDistance;
                        hit->inverseDistance = 1.0f / distanceMagnitude;
                        *outAccum = *outAccum + hit->inverseDistance;
                        if (hit->signedSurfaceDistance < (*outBest)->signedSurfaceDistance) {
                            *outBest = hit;
                        }
                        hit->pointARef = &jointPos.x;
                        hit->pointBRef = &parentPos.x;
                        hit->pointA[0] = jointPos.x;
                        hit->pointA[1] = jointPos.y;
                        hit->pointA[2] = jointPos.z;
                        hit->pointB[0] = parentPos.x;
                        hit->pointB[1] = parentPos.y;
                        hit->pointB[2] = parentPos.z;
                        hit->capsuleAxial = axial;
                        hit->radiusSum = radSum;
                        hit->centerDistance = sqrtf(distSq);
                        hit->axisDir[0] = axisDir.x;
                        hit->axisDir[1] = axisDir.y;
                        hit->axisDir[2] = axisDir.z;
                        hit->pointIndexA = joint;
                        hit->pointIndexB = parent;
                        if (hitCount < OBJHITS_SKELETON_HIT_CAPACITY) {
                            hit += 1;
                            hitCount += 1;
                        }
                    }
                }
            }
        }
    }
    hit->pointIndexA = OBJHITS_SKELETON_HIT_SENTINEL;
    return hit != hits;
}
int ObjHits_CollectSkeletonHits3D(f32* point, f32 radius, ModelJointWork* jointData, ObjModel* model,
                                  ObjHitsSkeletonHit* hits, ObjHitsSkeletonHit** outBest, f32* outAccum) {
    float doubledPointX;
    float doubledPointZ;
    float diameter;
    float rootCullDistance;
    float* radii;
    int joint;
    int parent;
    int hitCount;
    ObjHitsSkeletonHit* hit;
    ModelFileHeader* modelFile;
    ObjModelJointMatrix* jointMatrix;
    float dx;
    float dz;
    float jointRadius;
    float parentRadius;
    float inverseJointLength;
    float distanceMagnitude;
    Vec jointPos;
    Vec parentPos;
    Vec axisDir;
    float axial;
    float distSq;
    float radSum;

    hitCount = 0;
    if (jointData == NULL) {
        return 0;
    }
    modelFile = model->file;
    radii = jointData->jointRadii;
    diameter = radius + radius;
    hit = hits;
    *outBest = hits;
    *outAccum = 0.0f;
    jointMatrix = ObjModel_GetJointMatrix((u8*)model, 0);
    jointPos.x = jointMatrix->translationX;
    jointPos.y = jointMatrix->translationY;
    jointPos.z = jointMatrix->translationZ;
    dx = jointPos.x - point[0];
    dz = jointPos.z - point[2];
    rootCullDistance = sqrtf(ObjHits_LengthSquared(dx, 0.0f, dz)) - radius;
    doubledPointX = point[0] + point[0];
    doubledPointZ = point[2] + point[2];
    joint = modelFile->jointCount;
    while (--joint != 0) {
        if (jointData->jointCullDistances[joint] > rootCullDistance) {
            parent = ((ModelBone*)modelFile->jointData)[joint].parent;
            jointMatrix = ObjModel_GetJointMatrix((u8*)model, joint);
            jointPos.x = jointMatrix->translationX;
            jointPos.y = jointMatrix->translationY;
            jointPos.z = jointMatrix->translationZ;
            jointMatrix = ObjModel_GetJointMatrix((u8*)model, parent);
            parentPos.x = jointMatrix->translationX;
            parentPos.y = jointMatrix->translationY;
            parentPos.z = jointMatrix->translationZ;
            jointRadius = radii[joint];
            parentRadius = radii[parent];
            jointData->touchedJoints[joint] = 1;
            jointData->touchedJoints[parent] = 1;
            if (ObjHits_JointPassesHorizontalCull(&jointPos, &parentPos, doubledPointX, doubledPointZ, jointData, joint,
                                                  diameter, jointRadius, parentRadius)) {
                axisDir.x = parentPos.x - jointPos.x;
                axisDir.y = parentPos.y - jointPos.y;
                axisDir.z = parentPos.z - jointPos.z;
                inverseJointLength = 1.0f / jointData->jointLengths[joint];
                axisDir.x *= inverseJointLength;
                axisDir.y *= inverseJointLength;
                axisDir.z *= inverseJointLength;
                if (ObjHits_TestTaperedCapsule3D(point, radius, jointRadius, parentRadius, &jointPos.x, &axisDir.x,
                                                 &parentPos.x, jointData->jointLengths[joint], &axial, &distSq,
                                                 &radSum) != 0) {
                    jointData->touchedJoints[joint] = 1;
                    jointData->touchedJoints[parent] = 1;
                    hit->signedSurfaceDistance = radius + (sqrtf(distSq) - radSum);
                    if (0.0f == hit->signedSurfaceDistance) {
                        hit->signedSurfaceDistance = 1e-06f;
                    }
                    distanceMagnitude =
                        (hit->signedSurfaceDistance > 0.0f) ? hit->signedSurfaceDistance : -hit->signedSurfaceDistance;
                    hit->inverseDistance = 1.0f / distanceMagnitude;
                    *outAccum = *outAccum + hit->inverseDistance;
                    if (hit->signedSurfaceDistance < (*outBest)->signedSurfaceDistance) {
                        *outBest = hit;
                    }
                    hit->pointARef = &jointPos.x;
                    hit->pointBRef = &parentPos.x;
                    hit->pointA[0] = jointPos.x;
                    hit->pointA[1] = jointPos.y;
                    hit->pointA[2] = jointPos.z;
                    hit->pointB[0] = parentPos.x;
                    hit->pointB[1] = parentPos.y;
                    hit->pointB[2] = parentPos.z;
                    hit->capsuleAxial = axial;
                    hit->radiusSum = radSum;
                    hit->centerDistance = sqrtf(distSq);
                    hit->axisDir[0] = axisDir.x;
                    hit->axisDir[1] = axisDir.y;
                    hit->axisDir[2] = axisDir.z;
                    hit->pointIndexA = joint;
                    hit->pointIndexB = parent;
                    if (hitCount < OBJHITS_SKELETON_HIT_CAPACITY) {
                        hitCount += 1;
                        hit += 1;
                    }
                }
            }
        }
    }
    hit->pointIndexA = OBJHITS_SKELETON_HIT_SENTINEL;
    return hit != hits;
}

int ObjHits_CalcSkeletonResponseXZ(f32* pos, f32 radius, GameObject* obj, ObjHitsSkeletonHit* hits,
                                   ModelJointWork* jointPoints, ModelFileHeader* unusedModelFile,
                                   ObjHitsSkeletonHit* bestHit, f32 t, f32 axial, f32* out) {
    float moveLen;
    float zf;
    int idxA;
    float* pPtr;
    float* aPtr;
    ObjHitsSkeletonHit* saved;
    float* rPtr;
    float* norm;
    float* pb;
    float tdiff;
    struct {
        float out[9];
        Vec accum;
    } pj;
    float reflect[3];
    float normalOut[3];
    Vec normAccum;
    Vec diff;
    Vec move;
    Vec projPos;

    aPtr = &pj.out[9];
    saved = hits;
    move.x = obj->anim.worldPosX - obj->anim.previousWorldPosX;
    move.y = obj->anim.localPosY - obj->anim.previousWorldPosY;
    move.z = obj->anim.worldPosZ - obj->anim.previousWorldPosZ;
    moveLen = Vec3_Length(&move.x);
    projPos.x = pos[0];
    projPos.y = pos[1];
    projPos.z = pos[2];
    move.x *= t;
    move.y *= t;
    move.z *= t;
    projPos.x -= move.x;
    projPos.y -= move.y;
    projPos.z -= move.z;
    pj.accum.x = 0.0f;
    pj.accum.y = 0.0f;
    pj.accum.z = 0.0f;
    normAccum.x = 0.0f;
    normAccum.y = 0.0f;
    normAccum.z = 0.0f;
    Vec3_Normalize(ObjHits_CalcTaperedCapsuleNormal(&projPos.x, bestHit->capsuleAxial, bestHit->pointA, bestHit->pointB,
                                                    jointPoints->jointRadii[bestHit->pointIndexA],
                                                    jointPoints->jointRadii[bestHit->pointIndexB],
                                                    jointPoints->jointLengths[bestHit->pointIndexA], normalOut));
    pPtr = pj.out;
    zf = 0.0f;
    for (; (idxA = hits->pointIndexA) != OBJHITS_SKELETON_HIT_SENTINEL; hits = hits + 1) {
        pb = ObjHits_ProjectPointToTaperedCapsuleXZ(
            &projPos.x, radius, hits->capsuleAxial, hits->pointA, hits->pointB, jointPoints->jointRadii[idxA],
            jointPoints->jointRadii[hits->pointIndexB], jointPoints->jointLengths[idxA], pPtr);
        if (axial > zf) {
            hits->inverseDistance /= axial;
        } else {
            hits->inverseDistance = zf;
        }
        pb[0] *= hits->inverseDistance;
        pb[1] *= hits->inverseDistance;
        pb[2] *= hits->inverseDistance;
        pj.accum.x += pb[0];
        pj.accum.y += pb[1];
        pj.accum.z += pb[2];
        norm = ObjHits_CalcTaperedCapsuleNormal(
            pos, hits->capsuleAxial, hits->pointA, hits->pointB, jointPoints->jointRadii[hits->pointIndexA],
            jointPoints->jointRadii[hits->pointIndexB], jointPoints->jointLengths[hits->pointIndexA], normalOut);
        Vec3_Normalize(norm);
        normAccum.x += norm[0];
        normAccum.y += norm[1];
        normAccum.z += norm[2];
    }
    Vec3_Normalize(&normAccum.x);
    diff.x = pj.accum.x - projPos.x;
    diff.y = 0.0f;
    diff.z = pj.accum.z - projPos.z;
    axial = Vec3_Length(&diff.x);
    diff.x = pj.accum.x - pos[0];
    diff.y = 0.0f;
    diff.z = pj.accum.z - pos[2];
    Vec3_Normalize(&move.x);
    if (moveLen > axial) {
        f32 responseSpan = 0.25f;

        tdiff = 1.0f - t;
        t = 0.75 + tdiff * responseSpan;
        move.x = move.x * (t * (moveLen - axial));
        move.y = move.y * (t * (moveLen - axial));
        move.z = move.z * (t * (moveLen - axial));
        Vec3_ReflectAgainstNormal(&normAccum.x, &move.x, rPtr = reflect);
    } else {
        rPtr = reflect;
        rPtr[0] = 0.0f;
        rPtr[1] = 0.0f;
        rPtr[2] = 0.0f;
    }
    pj.accum.x += rPtr[0];
    pj.accum.y += rPtr[1];
    pj.accum.z += rPtr[2];
    rPtr[0] = 0.0f;
    rPtr[1] = 0.0f;
    rPtr[2] = 0.0f;
    hits = saved;
    for (; (idxA = hits->pointIndexA) != OBJHITS_SKELETON_HIT_SENTINEL; hits = hits + 1) {
        pb = ObjHits_ProjectPointToTaperedCapsuleXZ(
            aPtr, radius, hits->capsuleAxial, hits->pointA, hits->pointB, jointPoints->jointRadii[idxA],
            jointPoints->jointRadii[hits->pointIndexB], jointPoints->jointLengths[idxA], pPtr);
        pb[0] *= hits->inverseDistance;
        pb[1] *= hits->inverseDistance;
        pb[2] *= hits->inverseDistance;
        rPtr[0] += pb[0];
        rPtr[1] += pb[1];
        rPtr[2] += pb[2];
    }
    *out = rPtr[0] - pos[0];
    out[1] = 0.0f;
    out[2] = rPtr[2] - pos[2];
    return 1;
}

int ObjHits_CalcSkeletonResponse3D(f32* pos, f32 radius, GameObject* obj, ObjHitsSkeletonHit* hits,
                                   ModelJointWork* jointPoints, ModelFileHeader* unusedModelFile,
                                   ObjHitsSkeletonHit* bestHit, f32 t, f32 axial, f32* out) {
    float moveLen;
    float zf;
    int idxA;
    float* pPtr;
    float* aPtr;
    ObjHitsSkeletonHit* saved;
    float* rPtr;
    float* norm;
    float* pb;
    struct {
        float out[9];
        Vec accum;
    } pj;
    float reflect[3];
    float normalOut[3];
    Vec normAccum;
    Vec diff;
    Vec move;
    Vec projPos;

    aPtr = &pj.out[9];
    saved = hits;
    move.x = obj->anim.localPosX - obj->anim.previousLocalPosX;
    move.y = obj->anim.localPosY - obj->anim.previousLocalPosY;
    move.z = obj->anim.localPosZ - obj->anim.previousLocalPosZ;
    moveLen = Vec3_Length(&move.x);
    projPos.x = pos[0];
    projPos.y = pos[1];
    projPos.z = pos[2];
    projPos.x -= move.x;
    projPos.y -= move.y;
    projPos.z -= move.z;
    pj.accum.x = 0.0f;
    pj.accum.y = 0.0f;
    pj.accum.z = 0.0f;
    normAccum.x = 0.0f;
    normAccum.y = 0.0f;
    normAccum.z = 0.0f;
    Vec3_Normalize(ObjHits_CalcTaperedCapsuleNormal(&projPos.x, bestHit->capsuleAxial, bestHit->pointA, bestHit->pointB,
                                                    jointPoints->jointRadii[bestHit->pointIndexA],
                                                    jointPoints->jointRadii[bestHit->pointIndexB],
                                                    jointPoints->jointLengths[bestHit->pointIndexA], normalOut));
    pPtr = pj.out;
    zf = 0.0f;
    for (; (idxA = hits->pointIndexA) != OBJHITS_SKELETON_HIT_SENTINEL; hits = hits + 1) {
        pb = ObjHits_ProjectPointToTaperedCapsule3D(
            &projPos.x, radius, hits->capsuleAxial, hits->pointA, hits->pointB, jointPoints->jointRadii[idxA],
            jointPoints->jointRadii[hits->pointIndexB], jointPoints->jointLengths[idxA], pPtr);
        if (axial > zf) {
            hits->inverseDistance /= axial;
        } else {
            hits->inverseDistance = zf;
        }
        pb[0] *= hits->inverseDistance;
        pb[1] *= hits->inverseDistance;
        pb[2] *= hits->inverseDistance;
        pj.accum.x += pb[0];
        pj.accum.y += pb[1];
        pj.accum.z += pb[2];
        norm = ObjHits_CalcTaperedCapsuleNormal(
            pos, hits->capsuleAxial, hits->pointA, hits->pointB, jointPoints->jointRadii[hits->pointIndexA],
            jointPoints->jointRadii[hits->pointIndexB], jointPoints->jointLengths[hits->pointIndexA], normalOut);
        Vec3_Normalize(norm);
        normAccum.x += norm[0];
        normAccum.y += norm[1];
        normAccum.z += norm[2];
    }
    Vec3_Normalize(&normAccum.x);
    diff.x = pj.accum.x - projPos.x;
    diff.y = pj.accum.y - projPos.y;
    diff.z = pj.accum.z - projPos.z;
    axial = Vec3_Length(&diff.x);
    diff.x = pj.accum.x - pos[0];
    diff.y = pj.accum.y - pos[1];
    diff.z = pj.accum.z - pos[2];
    Vec3_Normalize(&move.x);
    if (moveLen > axial) {
        move.x *= (moveLen - axial);
        move.y *= (moveLen - axial);
        move.z *= (moveLen - axial);
        Vec3_ReflectAgainstNormal(&normAccum.x, &move.x, rPtr = reflect);
    } else {
        rPtr = reflect;
        rPtr[0] = 0.0f;
        rPtr[1] = 0.0f;
        rPtr[2] = 0.0f;
    }
    pj.accum.x += rPtr[0];
    pj.accum.y += rPtr[1];
    pj.accum.z += rPtr[2];
    rPtr[0] = 0.0f;
    rPtr[1] = 0.0f;
    rPtr[2] = 0.0f;
    hits = saved;
    for (; (idxA = hits->pointIndexA) != OBJHITS_SKELETON_HIT_SENTINEL; hits = hits + 1) {
        pb = ObjHits_ProjectPointToTaperedCapsule3D(
            aPtr, radius, hits->capsuleAxial, hits->pointA, hits->pointB, jointPoints->jointRadii[idxA],
            jointPoints->jointRadii[hits->pointIndexB], jointPoints->jointLengths[idxA], pPtr);
        pb[0] *= hits->inverseDistance;
        pb[1] *= hits->inverseDistance;
        pb[2] *= hits->inverseDistance;
        rPtr[0] += pb[0];
        rPtr[1] += pb[1];
        rPtr[2] += pb[2];
    }
    *out = rPtr[0] - pos[0];
    out[1] = rPtr[1] - pos[1];
    out[2] = rPtr[2] - pos[2];
    return 1;
}

float* ObjHits_ProjectPointToTaperedCapsuleXZ(float* point, float pointRadius, float axial, float* base, float* tip,
                                              float baseRadius, float tipRadius, float length, float* out) {
    float invLength;
    float zero;
    float axisDir[3];
    float surfacePoint[3];

    zero = 0.0f;
    if (axial < zero) {
        out[0] = point[0] - base[0];
        out[1] = zero;
        out[2] = point[2] - base[2];
        Vec3_Normalize(out);
        pointRadius += baseRadius;
        out[0] *= pointRadius;
        out[1] *= pointRadius;
        out[2] *= pointRadius;
        out[0] += base[0];
        out[1] += base[1];
        out[2] += base[2];
        return out;
    }
    if (axial > length) {
        out[0] = point[0] - tip[0];
        out[1] = zero;
        out[2] = point[2] - tip[2];
        Vec3_Normalize(out);
        pointRadius += tipRadius;
        out[0] *= pointRadius;
        out[1] *= pointRadius;
        out[2] *= pointRadius;
        out[0] += tip[0];
        out[1] += tip[1];
        out[2] += tip[2];
        return out;
    }
    axisDir[0] = tip[0] - base[0];
    axisDir[1] = tip[1] - base[1];
    axisDir[2] = tip[2] - base[2];
    invLength = 1.0f / length;
    axisDir[0] *= invLength;
    axisDir[1] *= invLength;
    axisDir[2] *= invLength;
    Vec3_ScaleAdd(base, axisDir, axial, surfacePoint);
    out[0] = point[0] - surfacePoint[0];
    out[1] = 0.0f;
    out[2] = point[2] - surfacePoint[2];
    Vec3_Normalize(out);
    invLength = (tipRadius - baseRadius) * (axial / length);
    pointRadius = invLength + (baseRadius + pointRadius);
    out[0] *= pointRadius;
    out[1] *= pointRadius;
    out[2] *= pointRadius;
    out[0] += surfacePoint[0];
    out[1] += surfacePoint[1];
    out[2] += surfacePoint[2];
    return out;
}

float* ObjHits_ProjectPointToTaperedCapsule3D(float* point, float pointRadius, float axial, float* base, float* tip,
                                              float baseRadius, float tipRadius, float length, float* out) {
    float invLength;
    float axisDir[3];
    float surfacePoint[3];

    if (axial < 0.0f) {
        out[0] = point[0] - base[0];
        out[1] = point[1] - base[1];
        out[2] = point[2] - base[2];
        Vec3_Normalize(out);
        pointRadius += baseRadius;
        out[0] *= pointRadius;
        out[1] *= pointRadius;
        out[2] *= pointRadius;
        out[0] += base[0];
        out[1] += base[1];
        out[2] += base[2];
        return out;
    }
    if (axial > length) {
        out[0] = point[0] - tip[0];
        out[1] = point[1] - tip[1];
        out[2] = point[2] - tip[2];
        Vec3_Normalize(out);
        pointRadius += tipRadius;
        out[0] *= pointRadius;
        out[1] *= pointRadius;
        out[2] *= pointRadius;
        out[0] += tip[0];
        out[1] += tip[1];
        out[2] += tip[2];
        return out;
    }
    axisDir[0] = tip[0] - base[0];
    axisDir[1] = tip[1] - base[1];
    axisDir[2] = tip[2] - base[2];
    invLength = 1.0f / length;
    axisDir[0] *= invLength;
    axisDir[1] *= invLength;
    axisDir[2] *= invLength;
    Vec3_ScaleAdd(base, axisDir, axial, surfacePoint);
    out[0] = point[0] - surfacePoint[0];
    out[1] = point[1] - surfacePoint[1];
    out[2] = point[2] - surfacePoint[2];
    Vec3_Normalize(out);
    invLength = (tipRadius - baseRadius) * (axial / length);
    pointRadius = invLength + (baseRadius + pointRadius);
    out[0] *= pointRadius;
    out[1] *= pointRadius;
    out[2] *= pointRadius;
    out[0] += surfacePoint[0];
    out[1] += surfacePoint[1];
    out[2] += surfacePoint[2];
    return out;
}

float* ObjHits_CalcTaperedCapsuleNormal(float* point, float axial, float* base, float* tip, float baseRadius,
                                        float tipRadius, float length, float* out) {
    float invAxial;
    float radiusDelta;
    float radiusOffset;
    float axisDir[3];
    float normal[3];
    float blended[3];
    float cross[3];
    float surface[3];

    if (axial <= 0.0f) {
        *out = *point - *tip;
        out[1] = point[1] - tip[1];
        out[2] = point[2] - tip[2];
        Vec3_Normalize(out);
        return out;
    }
    if (axial >= length) {
        *out = *point - *tip;
        out[1] = point[1] - tip[1];
        out[2] = point[2] - tip[2];
        Vec3_Normalize(out);
        return out;
    } else {
        radiusDelta = tipRadius - baseRadius;
        radiusOffset = radiusDelta * (axial / length);
        axisDir[0] = tip[0] - base[0];
        axisDir[1] = tip[1] - base[1];
        axisDir[2] = tip[2] - base[2];
        Vec3_Normalize(axisDir);
        Vec3_ScaleAdd(base, axisDir, axial, surface);
        normal[0] = point[0] - surface[0];
        normal[1] = point[1] - surface[1];
        normal[2] = point[2] - surface[2];
        Vec3_Normalize(normal);
        if (!radiusDelta) {
            out[0] = normal[0];
            out[1] = normal[1];
            out[2] = normal[2];
            return out;
        } else {
            axisDir[0] *= axial;
            axisDir[1] *= axial;
            axisDir[2] *= axial;
            Vec3_ScaleAdd(axisDir, normal, radiusOffset, blended);
            Vec3_Normalize(blended);
            axisDir[0] *= (1.0f / axial);
            invAxial = 1.0f / axial;
            axisDir[1] *= invAxial;
            axisDir[2] *= invAxial;
            Vec3_Cross(normal, axisDir, cross);
            Vec3_Normalize(cross);
            Vec3_Cross(cross, blended, out);
        }
    }
    return out;
}

int ObjHits_TestTaperedCapsuleXZ(float* point, float pointRadius, float baseRadius, float tipRadius, float* base,
                                 float* axis, float* tip, float length, float* axial, float* dist2, float* sumR) {
    float deltaX, deltaZ;
    float radialX, radialZ;
    float tipDeltaX, tipDeltaZ;
    float projection;
    float radiusSum;

    deltaX = point[0] - base[0];
    deltaZ = point[2] - base[2];
    *axial = deltaX * axis[0] + deltaZ * axis[2];
    if (*axial > length) {
        tipDeltaX = (tip[0] - point[0]) * (tip[0] - point[0]);
        tipDeltaZ = (tip[2] - point[2]) * (tip[2] - point[2]);
        *dist2 = tipDeltaX + tipDeltaZ;
        radiusSum = pointRadius + tipRadius;
        *sumR = radiusSum;
        return *dist2 <= radiusSum * radiusSum;
    }
    if (*axial < 0.0f) {
        *dist2 = deltaX * deltaX + deltaZ * deltaZ;
        radiusSum = pointRadius + baseRadius;
        *sumR = radiusSum;
        return *dist2 <= radiusSum * radiusSum;
    }
    radialX = axis[0] * (projection = -*axial) + deltaX;
    radialZ = axis[2] * projection + deltaZ;
    *dist2 = radialX * radialX + radialZ * radialZ;
    radiusSum = (*axial / length) * (tipRadius - baseRadius) + (pointRadius + baseRadius);
    *sumR = radiusSum;
    return *dist2 <= radiusSum * radiusSum;
}

int ObjHits_TestTaperedCapsule3D(float* point, float pointRadius, float baseRadius, float tipRadius, float* base,
                                 float* axis, float* tip, float length, float* axial, float* dist2, float* sumR) {
    float deltaX, deltaY, deltaZ;
    float radialX, radialY, radialZ;
    float tipDeltaX, tipDeltaY, tipDeltaZ;
    float radiusSum;

    deltaX = point[0] - base[0];
    deltaY = point[1] - base[1];
    deltaZ = point[2] - base[2];
    *axial = deltaZ * axis[2] + (deltaX * axis[0] + deltaY * axis[1]);
    if (*axial > length) {
        tipDeltaX = tip[0] - point[0];
        tipDeltaY = tip[1] - point[1];
        tipDeltaZ = tip[2] - point[2];
        *dist2 = tipDeltaZ * tipDeltaZ + (tipDeltaX * tipDeltaX + tipDeltaY * tipDeltaY);
        radiusSum = pointRadius + tipRadius;
        *sumR = radiusSum;
        return *dist2 <= radiusSum * radiusSum;
    }
    if (*axial < 0.0f) {
        *dist2 = deltaZ * deltaZ + (deltaX * deltaX + deltaY * deltaY);
        radiusSum = pointRadius + baseRadius;
        *sumR = radiusSum;
        return *dist2 <= radiusSum * radiusSum;
    }
    radialX = axis[0] * -*axial + deltaX;
    radialY = axis[1] * -*axial + deltaY;
    radialZ = axis[2] * -*axial + deltaZ;
    *dist2 = radialZ * radialZ + (radialX * radialX + radialY * radialY);
    radiusSum = (*axial / length) * (tipRadius - baseRadius) + (pointRadius + baseRadius);
    *sumR = radiusSum;
    return *dist2 <= radiusSum * radiusSum;
}

void ObjHits_SortSweepEntries(ObjHitsSweepEntry** sweepPtrs, int entryCount) {
    int maxGap;
    ObjHitsSweepEntry* prevEntry;
    int index;
    int insertIndex;
    int gap;
    ObjHitsSweepEntry* entry;

    gap = 1;
    maxGap = (entryCount - 1) / 9;
    for (; gap <= maxGap; gap = gap * 3 + 1) {
    }
    for (; gap > 0; gap = gap / 3) {
        for (index = gap + 1; index < entryCount; index++) {
            entry = sweepPtrs[index];
            insertIndex = index;
            while ((insertIndex > gap) && (prevEntry = sweepPtrs[insertIndex - gap], prevEntry->minX > entry->minX)) {
                sweepPtrs[insertIndex] = prevEntry;
                insertIndex -= gap;
            }
            sweepPtrs[insertIndex] = entry;
        }
    }
    return;
}

void ObjHits_TickPriorityHitCooldowns(void) {
    int slotOffset;
    short slotIndex;
    u8* base;
    ObjHitsPriorityWorkSlot* workSlot;

    slotIndex = 0;
    slotOffset = 0;
    do {
        base = (u8*)gObjHitsPriorityHitStates;
        workSlot = (ObjHitsPriorityWorkSlot*)(base + slotOffset);
        if (workSlot->active != 0) {
            workSlot->active--;
        }
        slotOffset += OBJHITS_PRIORITY_WORK_SLOT_SIZE;
        slotIndex++;
    } while (slotIndex < OBJHITS_PRIORITY_WORK_SLOT_COUNT);
    gObjHitsPriorityHitTickDelta = timeDelta;
    return;
}

void ObjHitbox_UpdateRotatedBounds(ObjAnimComponent* objAnim, int advanceMatrix) {
    ObjHitboxTransformState* transformState;
    float* matrixBase;
    int matrixFloatOffset;
    MatrixTransform xform;

    transformState = objAnim->hitboxTransformState;
    if (transformState != 0) {
        if (advanceMatrix != 0) {
            transformState->activeMatrixIndex = (transformState->activeMatrixIndex + 1) & 1;
        }
        matrixFloatOffset = transformState->activeMatrixIndex * OBJHITBOX_STATE_MATRIX_FLOAT_COUNT;
        matrixBase = (float*)transformState->matrices + matrixFloatOffset;
        xform.rotX = -objAnim->rotX;
        if ((ObjAnim_GetPriorityHitState(objAnim)->flags & OBJHITBOX_DEF_CLAMP_Y) != 0) {
            xform.rotY = 0;
        } else {
            xform.rotY = -objAnim->rotY;
        }
        if ((ObjAnim_GetPriorityHitState(objAnim)->flags & OBJHITBOX_DEF_CLAMP_Z) != 0) {
            xform.rotZ = 0;
        } else {
            xform.rotZ = -objAnim->rotZ;
        }
        xform.scale = 1.0f;
        xform.x = -objAnim->worldPosX;
        xform.y = -objAnim->worldPosY;
        xform.z = -objAnim->worldPosZ;
        mtxRotateByVec3s(matrixBase, &xform);
        xform.rotX = objAnim->rotX;
        if ((ObjAnim_GetPriorityHitState(objAnim)->flags & OBJHITBOX_DEF_CLAMP_Y) != 0) {
            xform.rotY = 0;
        } else {
            xform.rotY = objAnim->rotY;
        }
        if ((ObjAnim_GetPriorityHitState(objAnim)->flags & OBJHITBOX_DEF_CLAMP_Z) != 0) {
            xform.rotZ = 0;
        } else {
            xform.rotZ = objAnim->rotZ;
        }
        xform.scale = 1.0f;
        xform.x = objAnim->worldPosX;
        xform.y = objAnim->worldPosY;
        xform.z = objAnim->worldPosZ;
        matrixFloatOffset = (transformState->activeMatrixIndex + 2) * OBJHITBOX_STATE_MATRIX_FLOAT_COUNT;
        setMatrixFromObjectPos((float*)transformState->matrices + matrixFloatOffset, &xform);
        if (transformState->resetFrames != 0) {
            transformState->resetFrames--;
        }
    }
    return;
}

int ObjHits_CheckHitVolumes(GameObject* objA, GameObject* objB, GameObject* srcObj, char recordHits, char applyResponse,
                            u32 hitMask, u32 sweepMask) {
    ObjModelHitSphere* sphereB;
    char isCapsuleB;
    ObjHitsContactScratchEntry* writeContact;
    ModelFileHeader* modelFile;
    ObjHitsContactScratchEntry* nextContact;
    int i;
    int idxA;
    ModelHitSphereDef* volumeDef;
    u16 link;
    int maskIndexA;
    int hit;
    s64 bitA;
    int j;
    u32 linkA;
    int contactCount;
    ObjHitsContactScratchEntry* readContact;
    int maskIndexB;
    char isCapsuleA;
    char skipSweep;
    ObjModelHitSphere* contactSphereB;
    ObjHitsPriorityState* stateA;
    ObjHitsPriorityState* stateB;
    s64 maskA;
    u32 linkB;
    int k;
    s64 maskB;
    int sphereCountA;
    int sphereCountB;
    ObjModelHitSphere* sphereA;
    ObjModelHitSphere* previousSphereA;
    ObjModelHitSphere* activeSpheresA;
    ObjModelHitSphere* activeSpheresB;
    ObjModelHitSphere* previousSpheresA;
    ModelHitSphereDef* volumeDefsA;
    ModelHitSphereDef* volumeDefsB;
    ObjHitsPriorityState* stateSrc;
    s64 sweepSphereMask;
    ObjHitsContactScratchEntry* contactBase;
    ObjModel* model;
    int result;
    s64 bitB;
    ObjHitsPriorityState* react;
    float radiusA;
    float radiusB;
    float dxs;
    float dys;
    float dzs;
    float dsq;
    float sphereRadiusA;
    float xA;
    float yA;
    float zA;
    float minA;
    float maxA;
    float dax;
    float day;
    float daz;
    float sumSq;
    float ax;
    float ay;
    float az;
    float lenSq;
    float cx;
    float cy;
    float cz;
    float bb;
    float lo;
    float hi;
    float blo;
    float bhi;
    float cc;
    float sb0;
    float disc;
    float q;
    float sc;
    float bestX;
    float bestZ;
    float bestDepth;
    float invLenSq;
    ObjModelHitSphere fallbackPreviousSpheres[2];
    ObjModelHitSphere fallbackSpheres[2];
    ModelHitSphereDef fallbackVolumeDefB;
    ModelHitSphereDef fallbackVolumeDefA;

    result = 0;
    stateA = (ObjHitsPriorityState*)(&objA->anim)->hitReactState;
    stateB = (ObjHitsPriorityState*)(&objB->anim)->hitReactState;
    stateSrc = (ObjHitsPriorityState*)(&srcObj->anim)->hitReactState;
    if ((stateSrc->secondaryShapeFlags & OBJHITS_SHAPE_MODEL_HIT_VOLUMES) &&
        (*(s8*)&stateSrc->resetHitboxMode != 0 || stateSrc->activeHitboxMode != 0)) {
        return 0;
    }
    if ((stateB->secondaryShapeFlags & OBJHITS_SHAPE_MODEL_HIT_VOLUMES) &&
        (*(s8*)&stateB->resetHitboxMode != 0 || stateB->activeHitboxMode != 0)) {
        return 0;
    }
    isCapsuleA = 0;
    isCapsuleB = 0;
    if ((recordHits != 0 && (stateA->secondaryShapeFlags & OBJHITS_SHAPE_MODEL_HIT_VOLUMES) != 0) ||
        (applyResponse != 0 && stateA->shapeFlags == OBJHITS_SHAPE_MODEL_HIT_VOLUMES)) {
        model = ObjHits_GetActiveModel(objA);
        modelFile = model->file;
        sphereCountA = modelFile->hitVolumeCount;
        activeSpheresA = (ObjModelHitSphere*)model->activeHitVolumeSpheres;
        previousSpheresA = (ObjModelHitSphere*)model->hitVolumeSphereBuffers[((model->bufferFlags >> 2) & 1) ^ 1];
        volumeDefsA = (ModelHitSphereDef*)modelFile->hitVolumes;
        if (srcObj != objA) {
            radiusA = stateSrc->secondaryRadiusXZ;
        } else {
            radiusA = stateA->secondaryRadiusXZ;
        }
        if ((objA->anim.flags & OBJANIM_FLAG_HIDDEN) != 0) {
            return 0;
        }
    } else {
        sphereCountA = 1;
        activeSpheresA = fallbackSpheres;
        previousSpheresA = fallbackPreviousSpheres;
        volumeDefsA = &fallbackVolumeDefA;
        if (stateA->secondaryShapeFlags & OBJHITS_SHAPE_CAPSULE) {
            isCapsuleA = 1;
        }
        radiusA = stateA->secondaryRadius;
        fallbackSpheres[0].radius = radiusA;
        fallbackSpheres[0].pos[0] = objA->anim.worldPosX - playerMapOffsetX;
        fallbackSpheres[0].pos[1] = objA->anim.worldPosY;
        fallbackSpheres[0].pos[2] = objA->anim.worldPosZ - playerMapOffsetZ;
        fallbackPreviousSpheres[0].radius = radiusA;
        fallbackPreviousSpheres[0].pos[0] = stateA->worldPosX - playerMapOffsetX;
        fallbackPreviousSpheres[0].pos[1] = stateA->worldPosY;
        fallbackPreviousSpheres[0].pos[2] = stateA->worldPosZ - playerMapOffsetZ;
        volumeDefsA->sphereIndex = 0;
        volumeDefsA->maskBit = 0;
        volumeDefsA->linkedSpheres = 0;
    }
    if ((recordHits != 0 && (stateB->secondaryShapeFlags & OBJHITS_SHAPE_MODEL_HIT_VOLUMES) != 0) ||
        (applyResponse != 0 && stateB->shapeFlags == OBJHITS_SHAPE_MODEL_HIT_VOLUMES)) {
        model = ObjHits_GetActiveModel(objB);
        modelFile = model->file;
        sphereCountB = modelFile->hitVolumeCount;
        activeSpheresB = (ObjModelHitSphere*)model->activeHitVolumeSpheres;
        volumeDefsB = (ModelHitSphereDef*)modelFile->hitVolumes;
        radiusB = stateB->secondaryRadiusXZ;
        if ((objB->anim.flags & OBJANIM_FLAG_HIDDEN) != 0) {
            return 0;
        }
    } else {
        sphereCountB = 1;
        activeSpheresB = &fallbackSpheres[1];
        volumeDefsB = &fallbackVolumeDefB;
        if (stateB->secondaryShapeFlags & OBJHITS_SHAPE_CAPSULE) {
            isCapsuleB = 1;
        }
        radiusB = stateB->secondaryRadius;
        fallbackSpheres[1].radius = radiusB;
        fallbackSpheres[1].pos[0] = objB->anim.worldPosX - playerMapOffsetX;
        fallbackSpheres[1].pos[1] = objB->anim.worldPosY;
        fallbackSpheres[1].pos[2] = objB->anim.worldPosZ - playerMapOffsetZ;
        fallbackPreviousSpheres[1].radius = fallbackSpheres[0].radius;
        fallbackPreviousSpheres[1].pos[0] = stateA->worldPosX - playerMapOffsetX;
        fallbackPreviousSpheres[1].pos[1] = stateA->worldPosY;
        fallbackPreviousSpheres[1].pos[2] = stateA->worldPosZ - playerMapOffsetZ;
        volumeDefsB->sphereIndex = 0;
        volumeDefsB->maskBit = 0;
        volumeDefsB->linkedSpheres = 0;
    }
    if (sphereCountA > 64 || sphereCountB > 64) {
        debugPrintf(sObjHitsTooManyHitSpheresWarning);
    }
    dxs = objA->anim.worldPosX - objB->anim.worldPosX;
    dys = objA->anim.worldPosY - objB->anim.worldPosY;
    dzs = objA->anim.worldPosZ - objB->anim.worldPosZ;
    dsq = sqrtf(dzs * dzs + (dxs * dxs + (dys * dys)));
    if (dsq > 100.0f + (radiusA + radiusB)) {
        return 0;
    }
    maskA = 0;
    maskB = 0;
    sweepSphereMask = 0;
    maskIndexA = 0;
    volumeDef = volumeDefsA;
    for (; maskIndexA < sphereCountA; maskIndexA++) {
        if (maskIndexA == volumeDef->sphereIndex) {
            if ((hitMask & 1 << volumeDef->maskBit) != 0) {
                maskA |= 1 << maskIndexA;
            }
            if ((sweepMask & 1 << volumeDef->maskBit) != 0) {
                sweepSphereMask |= 1 << maskIndexA;
            }
        }
        volumeDef++;
    }
    maskIndexB = 0;
    volumeDef = volumeDefsB;
    for (; maskIndexB < sphereCountB; maskIndexB++) {
        if (maskIndexB == volumeDef->sphereIndex) {
            maskB |= 1 << maskIndexB;
        }
        volumeDef++;
    }
    contactBase = gObjHitsContactScratch;
    bestDepth = -1.0f;
    contactCount = 1;
    while (contactCount != 0) {
        contactCount = 0;
        i = 0;
        sphereA = activeSpheresA;
        previousSphereA = previousSpheresA;
        nextContact = contactBase;
        for (; i < sphereCountA; i++) {
            bitA = 1 << i;
            if ((maskA & bitA) != 0) {
                sphereRadiusA = sphereA->radius;
                xA = sphereA->pos[0];
                yA = sphereA->pos[1];
                zA = sphereA->pos[2];
                skipSweep = 1;
                if ((sweepSphereMask & bitA) != 0) {
                    skipSweep = 0;
                }
                if (skipSweep == 0) {
                    dax = previousSphereA->pos[0];
                    day = previousSphereA->pos[1];
                    daz = previousSphereA->pos[2];
                    ax = xA - dax;
                    ay = yA - day;
                    az = zA - daz;
                    lenSq = az * az + (ax * ax + (ay * ay));
                    if (lenSq > 0.0f) {
                        invLenSq = 1.0f / lenSq;
                    } else {
                        skipSweep = 1;
                    }
                }
                j = 0;
                sphereB = activeSpheresB;
                writeContact = nextContact;
                minA = yA - sphereRadiusA;
                maxA = yA + sphereRadiusA;
                for (; j < sphereCountB; j++) {
                    bitB = 1 << j;
                    if ((maskB & bitB) != 0) {
                        hit = 0;
                        if ((i == 0 && isCapsuleA != 0) || (j == 0 && isCapsuleB != 0)) {
                            if (isCapsuleA != 0) {
                                lo = yA + stateA->secondaryCapsuleOffsetA;
                                hi = yA + stateA->secondaryCapsuleOffsetB;
                                blo = sphereB->pos[1] - sphereB->radius;
                                bhi = sphereB->pos[1] + sphereB->radius;
                            } else {
                                lo = minA;
                                hi = maxA;
                                blo = stateB->secondaryCapsuleOffsetA + sphereB->pos[1];
                                bhi = stateB->secondaryCapsuleOffsetB + sphereB->pos[1];
                            }
                            if ((!(blo < lo) || !(bhi < lo)) && (!(blo > hi) || !(bhi > hi))) {
                                sumSq = sphereRadiusA + sphereB->radius;
                                sumSq *= sumSq;
                                dxs = xA - sphereB->pos[0];
                                dsq = dxs * dxs;
                                if (dsq < sumSq) {
                                    dzs = zA - sphereB->pos[2];
                                    dsq = dzs * dzs + dsq;
                                    if (dsq < sumSq) {
                                        dys = 0.0f;
                                        hit = 1;
                                    }
                                }
                            }
                        } else {
                            sumSq = (sphereRadiusA + sphereB->radius) * (sphereRadiusA + sphereB->radius);
                            if (skipSweep != 0) {
                                dxs = xA - sphereB->pos[0];
                                dsq = dxs * dxs;
                                if (dsq < sumSq) {
                                    dys = yA - sphereB->pos[1];
                                    dsq = dys * dys + dsq;
                                    if (dsq < sumSq) {
                                        dzs = zA - sphereB->pos[2];
                                        dsq = dzs * dzs + dsq;
                                        if (dsq < sumSq) {
                                            hit = 1;
                                        }
                                    }
                                }
                            } else {
                                cx = dax - sphereB->pos[0];
                                cy = day - sphereB->pos[1];
                                cz = daz - sphereB->pos[2];
                                cc = (cz * cz + (cx * cx + (cy * cy))) - sumSq;
                                bb = cz * az + (cx * ax + (cy * ay));
                                if (!(bb > 0.0f) || !(cc > 0.0f)) {
                                    disc = bb * bb - lenSq * cc;
                                    if (disc >= 0.0f) {
                                        q = lenSq + bb;
                                        if (q >= 0.0f || q * q <= disc) {
                                            hit = 1;
                                            sc = sqrtf(disc);
                                            sc = invLenSq * -(bb + sc);
                                            dxs = ax * sc + cx;
                                            dys = ay * sc + cy;
                                            dzs = az * sc + cz;
                                            dsq = dzs * dzs + (dxs * dxs + (dys * dys));
                                        }
                                    }
                                }
                            }
                        }
                        if (hit != 0 && contactCount < 64) {
                            if (applyResponse != 0) {
                                if (dsq > 0.0f) {
                                    bb = sqrtf(sumSq);
                                    dsq = sqrtf(dsq);
                                    if (bb > 0.0f) {
                                        sumSq = (bb - dsq) / bb;
                                    } else {
                                        sumSq = 0.0f;
                                    }
                                    writeContact->depth = sumSq;
                                    writeContact->responseX = dxs * sumSq;
                                    writeContact->responseZ = dzs * sumSq;
                                }
                            } else {
                                sumSq = sqrtf(dzs * dzs + (dxs * dxs + (dys * dys)));
                                if (sumSq > 0.0f) {
                                    dxs /= sumSq;
                                    dys /= sumSq;
                                    dzs /= sumSq;
                                }
                                sb0 = sphereB->radius;
                                writeContact->contactOffsetX = dxs * sb0;
                                writeContact->contactOffsetY = dys * sb0;
                                writeContact->contactOffsetZ = dzs * sb0;
                            }
                            writeContact->sphereIndexA = i;
                            writeContact->sphereIndexB = j;
                            writeContact++;
                            nextContact++;
                            contactCount += 1;
                        }
                    }
                    sphereB++;
                }
            }
            sphereA++;
            previousSphereA++;
        }
        maskA = 0;
        maskB = 0;
        k = 0;
        readContact = contactBase;
        for (; k < contactCount; k++) {
            idxA = readContact->sphereIndexA;
            hit = readContact->sphereIndexB;
            linkA = volumeDefsA[idxA].linkedSpheres;
            linkB = volumeDefsB[hit].linkedSpheres;
            link = linkA;
            while (link != 0) {
                maskA |= 1 << (idxA + (u16)((link & 0xf000) >> 12));
                link <<= 4;
            }
            link = linkB;
            while (link != 0) {
                maskB |= 1 << (hit + (u16)((link & 0xf000) >> 12));
                link <<= 4;
            }
            if (linkA == 0 && linkB == 0) {
                if (recordHits != 0) {
                    contactSphereB = &activeSpheresB[hit];
                    cx = contactSphereB->pos[0] + readContact->contactOffsetX;
                    ObjHits_RecordPositionHit(objB, objA, stateSrc->hitVolumePriority, (u8)stateSrc->hitVolumeId, hit,
                                              cx,
                                              (isCapsuleB != 0) ? activeSpheresA[idxA].pos[1]
                                                                : contactSphereB->pos[1] + readContact->contactOffsetY,
                                              contactSphereB->pos[2] + readContact->contactOffsetZ);
                    result = 1;
                } else if (applyResponse != 0) {
                    if (readContact->depth > bestDepth) {
                        bestDepth = readContact->depth;
                        bestX = readContact->responseX;
                        bestZ = readContact->responseZ;
                    }
                }
            } else if (linkA == 0) {
                maskA |= 1 << idxA;
            } else if (linkB == 0) {
                maskB |= 1 << hit;
            }
            readContact++;
        }
    }
    if (recordHits != 0 && result != 0) {
        if ((stateA->flags & 0x80) != 0) {
            react = ObjAnim_GetPriorityHitState(&objA->anim);
            if (react != 0) {
                react->flags &= ~OBJHITS_PRIORITY_STATE_ENABLED;
            }
        }
        if ((stateB->flags & 0x80) != 0) {
            react = ObjAnim_GetPriorityHitState(&objB->anim);
            if (react != 0) {
                react->flags &= ~OBJHITS_PRIORITY_STATE_ENABLED;
            }
        }
        return 1;
    }
    if (applyResponse != 0) {
        if (bestDepth > 0.0f) {
            if (objA == srcObj) {
                ObjHits_RecordObjectHit(objB, objA, stateSrc->objectPairPriority, stateSrc->objectPairHitVolume, hit);
                ObjHits_RecordObjectHit(objA, objB, stateB->objectPairPriority, stateB->objectPairHitVolume, idxA);
                ObjHits_ApplyPairResponse(objA, objB, -bestX, 0.0f, -bestZ, 0);
                return 1;
            }
        }
    }
    return 0;
}

void ObjHits_OnPlayerHitVolumeMiss(GameObject* objA, GameObject* objB, GameObject* attachment, void* state,
                                   void* attachmentState, f32 dt) {
}

void ObjHits_CheckObjectHitVolumes(GameObject* objA, GameObject* objB, GameObject* attA, GameObject* attB, f32 dt) {
    ObjHitsPriorityState* attStateA;
    ObjHitsPriorityState* attStateB;
    ObjHitsPriorityState* stateA;
    ObjHitsPriorityState* stateB;
    u32 sphereBufferIndex;
    ObjModel* model;
    u8 result;
    u32 mask;
    stateA = (ObjHitsPriorityState*)objA->anim.hitReactState;
    stateB = (ObjHitsPriorityState*)objB->anim.hitReactState;
    if (attA != NULL) {
        attStateA = (ObjHitsPriorityState*)attA->anim.hitReactState;
    } else {
        attStateA = NULL;
    }
    if (attB != NULL) {
        attStateB = (ObjHitsPriorityState*)attB->anim.hitReactState;
    } else {
        attStateB = NULL;
    }
    result = 0;
    if ((stateA->objectHitMask != 0) && (stateA->suppressOutgoingHits == 0)) {
        if (objA->anim.classId == OBJECT_CLASS_PLAYER) {
            model = (ObjModel*)objA->anim.banks[objA->anim.bankIndex];
            sphereBufferIndex = (model->bufferFlags >> 2) & 1;
            if ((stateA->flags & OBJHITS_PRIORITY_STATE_HITBOX_BUFFER_CACHED) != 0) {
                memcpy(model->hitVolumeSphereBuffers[sphereBufferIndex], gObjHitsPrimaryHitboxScratchBuffers[0],
                       model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
                memcpy(model->hitVolumeSphereBuffers[sphereBufferIndex ^ 1], gObjHitsPrimaryHitboxScratchBuffers[1],
                       model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
            } else {
                memcpy(gObjHitsPrimaryHitboxScratchBuffers[0], model->hitVolumeSphereBuffers[sphereBufferIndex],
                       model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
                memcpy(gObjHitsPrimaryHitboxScratchBuffers[1], model->hitVolumeSphereBuffers[sphereBufferIndex ^ 1],
                       model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
            }
            if (attA != NULL) {
                model = (ObjModel*)attA->anim.banks[attA->anim.bankIndex];
                sphereBufferIndex = (model->bufferFlags >> 2) & 1;
                if ((stateA->flags & OBJHITS_PRIORITY_STATE_HITBOX_BUFFER_CACHED) != 0) {
                    memcpy(model->hitVolumeSphereBuffers[sphereBufferIndex], gObjHitsSecondaryHitboxScratchBuffers[0],
                           model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
                    memcpy(model->hitVolumeSphereBuffers[sphereBufferIndex ^ 1],
                           gObjHitsSecondaryHitboxScratchBuffers[1],
                           model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
                } else {
                    memcpy(gObjHitsSecondaryHitboxScratchBuffers[0], model->hitVolumeSphereBuffers[sphereBufferIndex],
                           model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
                    memcpy(gObjHitsSecondaryHitboxScratchBuffers[1],
                           model->hitVolumeSphereBuffers[sphereBufferIndex ^ 1],
                           model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
                    stateA->flags |= OBJHITS_PRIORITY_STATE_HITBOX_BUFFER_CACHED;
                }
            }
        }
        mask = stateA->objectHitMask >> 4;
        if (mask != 0) {
            result = ObjHits_CheckHitVolumes(objA, objB, objA, 1, 0, mask, stateA->skeletonHitMask >> 4);
        }
        if (((attA != NULL) && (result == 0)) && (mask = stateA->objectHitMask & 0xf, mask != 0)) {
            result = ObjHits_CheckHitVolumes(attA, objB, objA, 1, 0, mask, stateA->skeletonHitMask & 0xf);
        }
        if ((result == 0) && (objA->anim.classId == OBJECT_CLASS_PLAYER)) {
            ObjHits_OnPlayerHitVolumeMiss(objA, objB, attA, stateA, attStateA, dt);
        }
    }
    result = 0;
    if (((stateB->sourceMask & 0x80) == 0) && (stateB->objectHitMask != 0) && (stateB->suppressOutgoingHits == 0)) {
        if (objB->anim.classId == OBJECT_CLASS_PLAYER) {
            model = (ObjModel*)objB->anim.banks[objB->anim.bankIndex];
            sphereBufferIndex = (model->bufferFlags >> 2) & 1;
            if ((stateB->flags & OBJHITS_PRIORITY_STATE_HITBOX_BUFFER_CACHED) != 0) {
                memcpy(model->hitVolumeSphereBuffers[sphereBufferIndex], gObjHitsPrimaryHitboxScratchBuffers[0],
                       model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
                memcpy(model->hitVolumeSphereBuffers[sphereBufferIndex ^ 1], gObjHitsPrimaryHitboxScratchBuffers[1],
                       model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
            } else {
                memcpy(gObjHitsPrimaryHitboxScratchBuffers[0], model->hitVolumeSphereBuffers[sphereBufferIndex],
                       model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
                memcpy(gObjHitsPrimaryHitboxScratchBuffers[1], model->hitVolumeSphereBuffers[sphereBufferIndex ^ 1],
                       model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
            }
            if (attB != NULL) {
                model = (ObjModel*)attB->anim.banks[attB->anim.bankIndex];
                sphereBufferIndex = (model->bufferFlags >> 2) & 1;
                if ((stateB->flags & OBJHITS_PRIORITY_STATE_HITBOX_BUFFER_CACHED) != 0) {
                    memcpy(model->hitVolumeSphereBuffers[sphereBufferIndex], gObjHitsSecondaryHitboxScratchBuffers[0],
                           model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
                    memcpy(model->hitVolumeSphereBuffers[sphereBufferIndex ^ 1],
                           gObjHitsSecondaryHitboxScratchBuffers[1],
                           model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
                } else {
                    memcpy(gObjHitsSecondaryHitboxScratchBuffers[0], model->hitVolumeSphereBuffers[sphereBufferIndex],
                           model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
                    memcpy(gObjHitsSecondaryHitboxScratchBuffers[1],
                           model->hitVolumeSphereBuffers[sphereBufferIndex ^ 1],
                           model->file->hitVolumeCount * sizeof(ObjModelHitSphere));
                    stateB->flags |= OBJHITS_PRIORITY_STATE_HITBOX_BUFFER_CACHED;
                }
            }
        }
        mask = stateB->objectHitMask >> 4;
        if (mask != 0) {
            result = ObjHits_CheckHitVolumes(objB, objA, objB, 1, 0, mask, stateB->skeletonHitMask >> 4);
        }
        if (((attB != NULL) && (result == 0)) && (mask = stateB->objectHitMask & 0xf, mask != 0)) {
            result = ObjHits_CheckHitVolumes(attB, objA, objB, 1, 0, mask, stateB->skeletonHitMask & 0xf);
        }
        if ((result == 0) && (objB->anim.classId == OBJECT_CLASS_PLAYER)) {
            ObjHits_OnPlayerHitVolumeMiss(objB, objA, attB, stateB, attStateB, dt);
        }
    }
}
void ObjHits_RegisterActiveHitVolumeObject(GameObject* obj) {
    int index;

    index = 0;
    while (index < OBJHITS_ACTIVE_HIT_VOLUME_OBJECT_COUNT && gObjHitsActiveHitVolumeObjects[index] != NULL) {
        index += 1;
    }
    if (index == OBJHITS_ACTIVE_HIT_VOLUME_OBJECT_COUNT) {
        gObjHitsActiveHitVolumeObjects[0] = obj;
        return;
    }
    gObjHitsActiveHitVolumeObjects[index] = obj;
    return;
}

void ObjHits_ApplyPairResponse(GameObject* objA, GameObject* objB, f32 x, f32 y, f32 z, int flag) {
    ObjAnimComponent* animA;
    ObjAnimComponent* animB;
    ObjHitsPriorityState* stateA;
    ObjHitsPriorityState* stateB;
    f32 localAx;
    f32 localAy;
    f32 localAz;
    f32 localBx;
    f32 localBy;
    f32 localBz;
    int angleA;
    int angleB;
    u32 angle;
    f32 cosVal;
    f32 cosSq;
    f32 weightA;
    f32 weightB;
    f32 sum;
    f32 blend;
    f32 invBlend;

    ObjContact_DispatchCallbacks(objA, objB);
    animA = &objA->anim;
    animB = &objB->anim;
    stateA = (ObjHitsPriorityState*)animA->hitReactState;
    stateB = (ObjHitsPriorityState*)animB->hitReactState;
    stateA->flags |= OBJHITS_PRIORITY_STATE_PAIR_RESPONSE_APPLIED;
    stateB->flags |= OBJHITS_PRIORITY_STATE_PAIR_RESPONSE_APPLIED;
    stateA->hitObject = objB;
    stateB->hitObject = objA;
    if (animA->parent != NULL) {
        Obj_TransformWorldVectorToLocal(x, y, z, &localAx, &localAy, &localAz, animA->parent);
    } else {
        localAx = x;
        localAy = y;
        localAz = z;
    }
    if (animB->parent != NULL) {
        Obj_TransformWorldVectorToLocal(x, y, z, &localBx, &localBy, &localBz, animB->parent);
    } else {
        localBx = x;
        localBy = y;
        localBz = z;
    }
    if ((animA->classId == OBJECT_CLASS_PLAYER) && (stateA->lateralResponseWeight != 0) &&
        ((stateB->flags & OBJHITS_PRIORITY_STATE_IMMOVABLE) == 0)) {
        animA->localPosX -= localAx;
        animA->localPosY -= localAy;
        animA->localPosZ -= localAz;
        if (flag != 0) {
            animA->worldPosX -= x;
            animA->worldPosY -= y;
            animA->worldPosZ -= z;
        } else {
            Obj_TransformLocalPointToWorld(animA->localPosX, animA->localPosY, animA->localPosZ, &animA->worldPosX,
                                           &animA->worldPosY, &animA->worldPosZ, animA->parent);
        }
    } else if ((animB->classId == OBJECT_CLASS_PLAYER) && (stateB->lateralResponseWeight != 0) &&
               ((stateA->flags & OBJHITS_PRIORITY_STATE_IMMOVABLE) == 0)) {
        animB->localPosX += localBx;
        animB->localPosY += localBy;
        animB->localPosZ += localBz;
        if (flag != 0) {
            animB->worldPosX += x;
            animB->worldPosY += y;
            animB->worldPosZ += z;
        } else {
            Obj_TransformLocalPointToWorld(animB->localPosX, animB->localPosY, animB->localPosZ, &animB->worldPosX,
                                           &animB->worldPosY, &animB->worldPosZ, animB->parent);
        }
    } else if (stateB->lateralResponseWeight == 0) {
        if (stateA->lateralResponseWeight != 0) {
            animA->localPosX -= localAx;
            animA->localPosY -= localAy;
            animA->localPosZ -= localAz;
            if (flag != 0) {
                animA->worldPosX -= x;
                animA->worldPosY -= y;
                animA->worldPosZ -= z;
            } else {
                Obj_TransformLocalPointToWorld(animA->localPosX, animA->localPosY, animA->localPosZ, &animA->worldPosX,
                                               &animA->worldPosY, &animA->worldPosZ, animA->parent);
            }
        }
    } else if (stateA->lateralResponseWeight == 0) {
        if (stateB->lateralResponseWeight != 0) {
            animB->localPosX += localBx;
            animB->localPosY += localBy;
            animB->localPosZ += localBz;
            if (flag != 0) {
                animB->worldPosX += x;
                animB->worldPosY += y;
                animB->worldPosZ += z;
            } else {
                Obj_TransformLocalPointToWorld(animB->localPosX, animB->localPosY, animB->localPosZ, &animB->worldPosX,
                                               &animB->worldPosY, &animB->worldPosZ, animB->parent);
            }
        }
    } else {
        angle = getAngle(-x, -z) & 0xffff;
        angleA = animA->rotX - angle;
        if (angleA > 0x8000) {
            angleA -= 0xffff;
        }
        if (angleA < -0x8000) {
            angleA += 0xffff;
        }
        angleB = animB->rotX - (int)((angle + 0x8000) & 0xffff);
        if (angleB > 0x8000) {
            angleB -= 0xffff;
        }
        if (angleB < -0x8000) {
            angleB += 0xffff;
        }
        cosVal = mathCosf((3.1415927f * angleA) / 32768.0f);
        cosSq = cosVal * cosVal;
        weightA = stateA->lateralResponseWeight * cosSq + stateA->axialResponseWeight * (1.0f - cosSq);
        cosVal = mathCosf((3.1415927f * angleB) / 32768.0f);
        cosSq = cosVal * cosVal;
        weightB = stateB->lateralResponseWeight * cosSq + stateB->axialResponseWeight * (1.0f - cosSq);
        if (weightA < weightB * gObjHitsResponseDominanceRatio) {
            weightA = 0.0f;
        } else if (weightB < weightA * gObjHitsResponseDominanceRatio) {
            weightB = 0.0f;
        }
        sum = weightA + weightB;
        if (sum > 0.0f) {
            blend = weightB / sum;
        } else {
            blend = 0.0f;
        }
        animA->localPosX = animA->localPosX - localAx * blend;
        animA->localPosY = animA->localPosY - localAy * blend;
        animA->localPosZ = animA->localPosZ - localAz * blend;
        Obj_TransformLocalPointToWorld(animA->localPosX, animA->localPosY, animA->localPosZ, &animA->worldPosX,
                                       &animA->worldPosY, &animA->worldPosZ, animA->parent);
        invBlend = 1.0f - blend;
        animB->localPosX = localBx * invBlend + animB->localPosX;
        animB->localPosY = localBy * invBlend + animB->localPosY;
        animB->localPosZ = localBz * invBlend + animB->localPosZ;
        Obj_TransformLocalPointToWorld(animB->localPosX, animB->localPosY, animB->localPosZ, &animB->worldPosX,
                                       &animB->worldPosY, &animB->worldPosZ, animB->parent);
    }
}

static inline f32 ObjHits_SweepPointDistance(GameObject* otherObject, ObjHitsPriorityState* sweepState, f32 moveX,
                                             f32 moveY, f32 moveZ, f32 fraction) {
    return sqrtf(SQUARE((fraction * moveZ + sweepState->worldPosZ) - otherObject->anim.worldPosZ) +
                 (SQUARE((fraction * moveX + sweepState->worldPosX) - otherObject->anim.worldPosX) +
                  SQUARE((fraction * moveY + sweepState->worldPosY) - otherObject->anim.worldPosY)));
}

void ObjHits_DetectObjectPair(GameObject* objA, GameObject* objB) {
    ObjHitsPriorityState* stateA;
    Vec storedSeparation;
    Vec toOther;
    int integerDistance;
    f32 sweepValue;
    f32 distance;
    f32 combinedRadius;
    f32 radiusA;
    f32 offsetX;
    f32 offsetY;
    f32 offsetZ;
    f32 radiusB;
    f32 spanHeightA;
    f32 spanHeightB;
    f32 value;
    ObjHitsPriorityState* stateB;
    f32 movementX;
    char hasVerticalSpan;
    int clampedDistance;
    f32 movementY;
    f32 movementZ;

    stateA = (ObjHitsPriorityState*)objA->anim.hitReactState;
    stateB = (ObjHitsPriorityState*)objB->anim.hitReactState;
    if (stateA->activeHitboxMode != 0 || stateB->activeHitboxMode != 0) {
        return;
    }
    offsetX = objB->anim.worldPosX - objA->anim.worldPosX;
    spanHeightB = objB->anim.worldPosY;
    spanHeightA = objA->anim.worldPosY;
    offsetY = spanHeightB - spanHeightA;
    offsetZ = objB->anim.worldPosZ - objA->anim.worldPosZ;
    radiusA = stateA->primaryRadius;
    radiusB = stateB->primaryRadius;
    hasVerticalSpan = 0;
    if (((stateB->shapeFlags & OBJHITBOX_SHAPE_VERTICAL_SPAN) != 0) ||
        ((stateA->shapeFlags & OBJHITBOX_SHAPE_VERTICAL_SPAN) != 0)) {
        if (offsetY > 0.0f) {
            if ((stateA->shapeFlags & OBJHITBOX_SHAPE_VERTICAL_SPAN) != 0) {
                spanHeightA += stateA->primaryCapsuleOffsetB;
            } else {
                spanHeightA += radiusA;
            }
            if ((stateB->shapeFlags & OBJHITBOX_SHAPE_VERTICAL_SPAN) != 0) {
                value = spanHeightB + stateB->primaryCapsuleOffsetA;
            } else {
                value = spanHeightB - radiusB;
            }
            if (value > spanHeightA) {
                return;
            }
        } else {
            if ((stateB->shapeFlags & OBJHITBOX_SHAPE_VERTICAL_SPAN) != 0) {
                spanHeightB += stateB->primaryCapsuleOffsetB;
            } else {
                spanHeightB += radiusB;
            }
            if ((stateA->shapeFlags & OBJHITBOX_SHAPE_VERTICAL_SPAN) != 0) {
                value = spanHeightA + stateA->primaryCapsuleOffsetA;
            } else {
                value = spanHeightA - radiusA;
            }
            if (value > spanHeightB) {
                return;
            }
        }
        offsetY = 0.0f;
        hasVerticalSpan = 1;
    }
    distance = offsetX * offsetX + offsetY * offsetY + offsetZ * offsetZ;
    if (distance) {
        distance = sqrtf(distance);
    }
    integerDistance = (int)(f32)(int)distance;
    clampedDistance = integerDistance;
    if (integerDistance > OBJHITS_PAIR_DISTANCE_LIMIT) {
        clampedDistance = OBJHITS_PAIR_DISTANCE_LIMIT;
    }
    if (clampedDistance <= stateA->nearestPairDistance) {
        stateA->nearestPairDistance = clampedDistance;
    }
    if (integerDistance > OBJHITS_PAIR_DISTANCE_LIMIT) {
        integerDistance = OBJHITS_PAIR_DISTANCE_LIMIT;
    }
    if (integerDistance <= stateB->nearestPairDistance) {
        stateB->nearestPairDistance = integerDistance;
    }
    if ((stateB->flags & OBJHITS_PRIORITY_STATE_ENABLED) != 0) {
        combinedRadius = radiusB + radiusA;
        movementX = objA->anim.worldPosX - stateA->worldPosX;
        movementY = objA->anim.worldPosY - stateA->worldPosY;
        movementZ = objA->anim.worldPosZ - stateA->worldPosZ;
        if (hasVerticalSpan != 0) {
            movementY = 0.0f;
        }
        /* Reused below as the closest-point fraction along A's movement. */
        sweepValue = movementX * movementX + movementY * movementY + movementZ * movementZ;
        if (sweepValue > 1.0f) {
            toOther.x = objB->anim.worldPosX - stateA->worldPosX;
            toOther.z = objB->anim.worldPosZ - stateA->worldPosZ;
            toOther.y = objB->anim.worldPosY - stateA->worldPosY;
            sweepValue = (movementX * toOther.x + movementY * toOther.y + movementZ * toOther.z) / sweepValue;
            if ((sweepValue >= 0.0f) && (sweepValue <= 1.0f)) {
                distance = ObjHits_SweepPointDistance(objB, stateA, movementX, movementY, movementZ, sweepValue);
            }
        }
        if ((distance < combinedRadius) && (distance > 0.0f)) {
            ObjHits_RecordObjectHit(objB, objA, stateA->objectPairPriority, stateA->objectPairHitVolume, 0);
            ObjHits_RecordObjectHit(objA, objB, stateB->objectPairPriority, stateB->objectPairHitVolume, 0);
            if (((stateB->flags & OBJHITS_PRIORITY_STATE_NO_SEPARATION_RESPONSE) == 0) &&
                ((stateA->flags & OBJHITS_PRIORITY_STATE_NO_SEPARATION_RESPONSE) == 0)) {
                storedSeparation.x = stateB->worldPosX - stateA->worldPosX;
                storedSeparation.y = stateB->worldPosY - stateA->worldPosY;
                storedSeparation.z = stateB->worldPosZ - stateA->worldPosZ;
                if (hasVerticalSpan != 0) {
                    storedSeparation.y = 0.0f;
                }
                value = sqrtf(storedSeparation.x * storedSeparation.x + storedSeparation.y * storedSeparation.y +
                              storedSeparation.z * storedSeparation.z);
                if (value > 0.0f) {
                    offsetX = storedSeparation.x / value;
                    offsetY = storedSeparation.y / value;
                    offsetZ = storedSeparation.z / value;
                } else {
                    offsetX /= distance;
                    offsetY /= distance;
                    offsetZ /= distance;
                }
                offsetX *= (combinedRadius - distance);
                offsetY *= (combinedRadius - distance);
                offsetZ *= (combinedRadius - distance);
                ObjHits_ApplyPairResponse(objA, objB, offsetX, offsetY, offsetZ, 0);
            }
        }
    }
}

void ObjHits_CheckSkeletonPair(GameObject* objA, GameObject* objB, ObjHitsSkeletonHit* hits, void* scratchB,
                               void* scratchC, void* scratchD, void* scratchE, int depth) {
    ObjModel* model;
    f32 inverseDistanceSum;
    ObjHitsPriorityState* objAState;
    u8 shapeFlags;
    int hasHits;
    f32 ratio;
    f32 responseX;
    f32 responseY;
    f32 responseZ;
    ObjHitsSkeletonHit* bestHit;
    ObjHitsPriorityState* objBState;
    Vec point;
    f32 response[3];
    Vec point3D;
    Vec pointXZ;

    objBState = ObjAnim_GetPriorityHitState(&objB->anim);
    objAState = ObjAnim_GetPriorityHitState(&objA->anim);
    if (*(s8*)&objAState->resetHitboxMode != 0 || *(s8*)&objBState->resetHitboxMode != 0 ||
        objBState->activeHitboxMode != 0 || objAState->activeHitboxMode != 0) {
        return;
    }
    model = ObjHits_GetActiveModel(objA);
    shapeFlags = objBState->shapeFlags;
    if ((shapeFlags & OBJHITBOX_SHAPE_SKELETON_3D) != 0) {
        point.x = objB->anim.worldPosX - playerMapOffsetX;
        point.y = objB->anim.worldPosY;
        point.z = objB->anim.worldPosZ - playerMapOffsetZ;
        point3D = point;
        hasHits = ObjHits_CollectSkeletonHits3D(&point3D.x, objBState->primaryRadius, model->skeletonJointData, model,
                                                hits, &bestHit, &inverseDistanceSum);
        if (hasHits != 0) {
            ratio = (objB->anim.hitboxScale * objB->anim.rootMotionScale) /
                    (objA->anim.hitboxScale * objA->anim.rootMotionScale);

            ObjHits_CalcSkeletonResponse3D(
                &point.x, objBState->primaryRadius, objB, hits, model->skeletonJointData, model->file, bestHit,
                (ratio < 0.0f) ? 0.0f : ((ratio > 1.0f) ? 1.0f : ratio), inverseDistanceSum, response);
            response[0] = ((responseX = response[0]) < -10.0f) ? -10.0f : ((responseX > 10.0f) ? 10.0f : responseX);
            responseY = response[1];
            response[1] = (responseY < -10.0f) ? -10.0f : ((responseY > 10.0f) ? 10.0f : responseY);
            responseZ = response[2];
            response[2] = (responseZ < -10.0f) ? -10.0f : ((responseZ > 10.0f) ? 10.0f : responseZ);
            ObjHits_ApplyPairResponse(objA, objB, response[0], response[1], (f32)(f64)response[2], 0);
        }
    } else if ((shapeFlags & OBJHITBOX_SHAPE_VERTICAL_SPAN) != 0) {
        point.x = objB->anim.worldPosX - playerMapOffsetX;
        point.y = objB->anim.worldPosY;
        point.z = objB->anim.worldPosZ - playerMapOffsetZ;
        pointXZ = point;
        hasHits = ObjHits_CollectSkeletonHitsXZ(&pointXZ.x, objBState->primaryRadius, model->skeletonJointData, model,
                                                hits, &bestHit, point.y + objBState->primaryCapsuleOffsetB,
                                                point.y + objBState->primaryCapsuleOffsetA, &inverseDistanceSum);
        if (hasHits != 0) {
            ratio = (objB->anim.hitboxScale * objB->anim.rootMotionScale) /
                    (objA->anim.hitboxScale * objB->anim.rootMotionScale);

            ObjHits_CalcSkeletonResponseXZ(
                &point.x, objBState->primaryRadius, objB, hits, model->skeletonJointData, model->file, bestHit,
                (ratio < 0.0f) ? 0.0f : ((ratio > 1.0f) ? 1.0f : ratio), inverseDistanceSum, response);
            response[0] = ((responseX = response[0]) < -10.0f) ? -10.0f : ((responseX > 10.0f) ? 10.0f : responseX);
            responseY = response[1];
            response[1] = (responseY < -10.0f) ? -10.0f : ((responseY > 10.0f) ? 10.0f : responseY);
            responseZ = response[2];
            response[2] = (responseZ < -10.0f) ? -10.0f : ((responseZ > 10.0f) ? 10.0f : responseZ);
            ObjHits_ApplyPairResponse(objA, objB, response[0], response[1], (f32)(f64)response[2], 0);
        }
    } else if (((shapeFlags & OBJHITS_SHAPE_SKELETON) != 0) && (depth < 1)) {
        ObjHits_CheckSkeletonPair(objB, objA, hits, scratchB, scratchC, scratchD, scratchE, depth + 1);
    }
}

void ObjHits_CheckTrackContact(GameObject* objA, GameObject* objB) {
    int hitMask;
    u8 contact;
    ObjHitsPriorityState* stateA;
    ObjHitsPriorityState* stateB;
    int pointCount;
    TrackQueryBounds bounds;
    TrackHitResults hitResults;
    Vec endPoints[6];
    Vec startPoints[6];
    f32 fallbackRadius;

    stateA = (ObjHitsPriorityState*)objA->anim.hitReactState;
    hitMask = objB == objA ? stateA->objectHitMask >> 4 : stateA->objectHitMask & 0xf;
    if ((hitMask != 0) && (stateA->suppressOutgoingHits == 0)) {
        stateB = (ObjHitsPriorityState*)objB->anim.hitReactState;
        if ((stateB->secondaryShapeFlags & OBJHITS_SHAPE_MODEL_HIT_VOLUMES) != 0) {
            u32 linkedSphereIndex;
            u32 sphereBits;
            ObjModel* model;
            int volumeIndex;
            ModelFileHeader* modelFile;
            ObjModelHitSphere* currentSpheres;
            ObjModelHitSphere* previousSpheres;

            model = (ObjModel*)objB->anim.banks[objB->anim.bankIndex];
            modelFile = model->file;
            sphereBits = model->bufferFlags >> 2 & 1;
            currentSpheres = (ObjModelHitSphere*)model->hitVolumeSphereBuffers[sphereBits];
            previousSpheres = (ObjModelHitSphere*)model->hitVolumeSphereBuffers[sphereBits ^ 1];
            pointCount = 0;
            for (volumeIndex = 0; volumeIndex < (int)(u32)modelFile->hitVolumeCount; volumeIndex++) {
                if ((volumeIndex == ((ModelHitSphereDef*)modelFile->hitVolumes)[volumeIndex].sphereIndex) &&
                    ((hitMask & 1 << ((ModelHitSphereDef*)modelFile->hitVolumes)[volumeIndex].maskBit) != 0)) {
                    sphereBits = ((ModelHitSphereDef*)modelFile->hitVolumes)[volumeIndex].linkedSpheres;
                    if (sphereBits != 0) {
                        for (; (u16)sphereBits != 0; sphereBits = (u16)((sphereBits & 0xffff) << 4)) {
                            linkedSphereIndex = (((u16)sphereBits & 0xf000) >> 0xc) + volumeIndex & 0xffff;
                            if (pointCount < TRACK_HIT_MAX_POINTS) {
                                endPoints[pointCount].x = playerMapOffsetX + currentSpheres[linkedSphereIndex].pos[0];
                                endPoints[pointCount].y = currentSpheres[linkedSphereIndex].pos[1];
                                endPoints[pointCount].z = playerMapOffsetZ + currentSpheres[linkedSphereIndex].pos[2];
                                startPoints[pointCount].x =
                                    playerMapOffsetX + previousSpheres[linkedSphereIndex].pos[0];
                                startPoints[pointCount].y = previousSpheres[linkedSphereIndex].pos[1];
                                startPoints[pointCount].z =
                                    playerMapOffsetZ + previousSpheres[linkedSphereIndex].pos[2];
                                hitResults.radii[pointCount] = currentSpheres[linkedSphereIndex].radius;
                                hitResults.surfaceTypes[pointCount] = -1;
                                hitResults.queryTypes[pointCount] = 7;
                                pointCount += 1;
                            }
                        }
                    } else {
                        if (pointCount < TRACK_HIT_MAX_POINTS) {
                            endPoints[pointCount].x = playerMapOffsetX + currentSpheres[volumeIndex].pos[0];
                            endPoints[pointCount].y = currentSpheres[volumeIndex].pos[1];
                            endPoints[pointCount].z = playerMapOffsetZ + currentSpheres[volumeIndex].pos[2];
                            startPoints[pointCount].x = playerMapOffsetX + previousSpheres[volumeIndex].pos[0];
                            startPoints[pointCount].y = previousSpheres[volumeIndex].pos[1];
                            startPoints[pointCount].z = playerMapOffsetZ + previousSpheres[volumeIndex].pos[2];
                            hitResults.radii[pointCount] = currentSpheres[volumeIndex].radius;
                            hitResults.surfaceTypes[pointCount] = -1;
                            hitResults.queryTypes[pointCount] = 7;
                            pointCount += 1;
                        }
                    }
                }
            }
        } else {
            endPoints[0].x = objA->anim.worldPosX;
            endPoints[0].y = objA->anim.worldPosY;
            endPoints[0].z = objA->anim.worldPosZ;
            startPoints[0].x = objA->anim.previousWorldPosX;
            startPoints[0].y = objA->anim.previousWorldPosY;
            startPoints[0].z = objA->anim.previousWorldPosZ;
            fallbackRadius = (f32)(u32)(objA)->anim.modelInstance->fallbackHitSphereRadius;
            if (fallbackRadius < 0.1f) {
                fallbackRadius = 0.1f;
            }
            hitResults.radii[0] = fallbackRadius;
            hitResults.surfaceTypes[0] = -1;
            hitResults.queryTypes[0] = 7;
            pointCount = 1;
        }
        if (pointCount != 0) {
            hitDetect_calcSweptSphereBounds(&bounds, &startPoints[0].x, &endPoints[0].x, hitResults.radii, pointCount);
            trackIntersectBroadphase(objB, &bounds, stateB->trackContactMask, 1);
            contact = trackGetIntersect(objB, &startPoints[0].x, &endPoints[0].x, pointCount, &hitResults, 0);
            if (contact != 0) {
                if ((contact & 1) != 0) {
                    pointCount = 0;
                } else if ((contact & 2) != 0) {
                    pointCount = 1;
                } else if ((contact & 4) != 0) {
                    pointCount = 2;
                } else {
                    pointCount = 3;
                }
                stateB->contactHitVolume = hitResults.surfaceTypes[pointCount];
                stateB->contactPosX = endPoints[pointCount].x;
                stateB->contactPosY = endPoints[pointCount].y;
                stateB->contactPosZ = endPoints[pointCount].z;
                if (hitResults.objects[pointCount] != NULL) {
                    stateB->contactFlags |= OBJHITS_CONTACT_FLAG_KIND_NONZERO;
                } else {
                    stateB->contactFlags |= OBJHITS_CONTACT_FLAG_KIND0;
                }
            }
        }
    }
}

static inline void ObjHits_ResetFrameContacts(ObjHitsPriorityState* state) {
    state->flags &= ~OBJHITS_PRIORITY_STATE_PAIR_RESPONSE_APPLIED;
    state->contactFlags = 0;
    state->contactHitVolume = -1;
    state->hitObject = NULL;
}

void ObjHits_Update(int objectCount) {
    ObjHitsSweepEntry** entrySlotBase;
    int slotIndex;
    ObjHitsSweepEntry* nextEntry;
    int hitVolumeIndex;
    GameObject* obj;
    GameObject* candAttachedObj;
    ObjHitsPriorityState* objState;
    ObjHitsSweepEntry** entrySlot;
    int candidateIndex;
    int slotCount;
    ObjHitsSweepEntry* entry;
    GameObject* candObj;
    GameObject** objectList;
    GameObject* listAttachedObj;
    GameObject* attachedObj;
    ObjHitsPriorityState* candState;
    ObjHitsPriorityState* attachedState;
    GameObject* listObj;
    int currentIndex;
    u8 skeletonScratchB[1036];
    u8 skeletonScratchC[1040];
    ObjHitsSkeletonHit skeletonHits[OBJHITS_SKELETON_HIT_CAPACITY + 2];
    u8 skeletonScratchD[100];
    u8 skeletonScratchE[100];
    ObjHitsSweepEntry* sweepEntries;
    int listCount;
    int startIndex;
    ObjHitsSweepEntry* candidateEntry;
    f32 axisDiff;
    f32 diff;

    objectList = ObjList_GetObjects(&startIndex, &listCount);
    sweepEntries = gObjHitsSweepEntries;
    sweepEntries->minX = -36288576.0f;
    sweepEntries->maxX = -36288576.0f;
    gObjHitsSweepEntryPtrs[0] = sweepEntries;
    slotCount = 1;
    nextEntry = &sweepEntries[1];
    entrySlotBase = &gObjHitsSweepEntryPtrs[1];
    entrySlot = entrySlotBase;
    for (; objectCount > 0; objectCount--) {
        {
            ObjHitsPriorityState* listState;

            listObj = *objectList;
            listState = (ObjHitsPriorityState*)listObj->anim.hitReactState;
            if (listState != NULL) {
                if (((listState->flags &
                      (OBJHITS_PRIORITY_STATE_ENABLED | OBJHITS_PRIORITY_STATE_NO_SEPARATION_RESPONSE)) != 0) &&
                    (listState->shapeFlags != 8) && (slotCount < OBJHITS_SWEEP_ENTRY_CAPACITY)) {
                    *entrySlot = nextEntry;
                    (*entrySlot)->obj = listObj;
                    (*entrySlot)->minX = listObj->anim.worldPosX - listState->sweepRadiusX;
                    nextEntry++;
                    entrySlot++;
                    gObjHitsSweepEntryPtrs[slotCount++]->maxX = listObj->anim.worldPosX + listState->sweepRadiusX;
                }
                ObjHits_ResetFrameContacts(listState);
                listAttachedObj = listObj->childObjs[0];
                if ((listAttachedObj != 0) && (listAttachedObj->anim.classId == 0x2d)) {
                    attachedState = (ObjHitsPriorityState*)listAttachedObj->anim.hitReactState;
                    ObjHits_ResetFrameContacts(attachedState);
                }
            }
            objectList++;
        }
    }
    ObjHits_SortSweepEntries(gObjHitsSweepEntryPtrs, slotCount);
    currentIndex = 1;
    slotIndex = 1;
    entrySlot = entrySlotBase;
    for (; slotIndex < slotCount; entrySlot++, slotIndex++) {
        entry = *entrySlot;
        obj = entry->obj;
        objState = (ObjHitsPriorityState*)obj->anim.hitReactState;
        attachedObj = obj->childObjs[0];
        if ((attachedObj != 0) &&
            ((ObjAnim_GetPriorityHitState(&attachedObj->anim) == NULL) ||
             ((ObjAnim_GetPriorityHitState(&attachedObj->anim)->flags & OBJHITS_PRIORITY_STATE_ENABLED) == 0))) {
            attachedObj = 0;
        }
        if ((objState->flags & 4) != 0) {
            ObjHitsSweepEntry** skipSlot;
            candidateIndex = currentIndex;
            skipSlot = &gObjHitsSweepEntryPtrs[currentIndex];
            for (; (entry->minX > (*skipSlot)->maxX) && (candidateIndex < slotCount); candidateIndex++) {
                skipSlot++;
            }
            currentIndex = candidateIndex;
            while ((candidateIndex < slotCount) &&
                   ((*entrySlot)->maxX > gObjHitsSweepEntryPtrs[candidateIndex]->minX)) {
                candidateEntry = gObjHitsSweepEntryPtrs[candidateIndex];
                if ((*entrySlot)->minX > candidateEntry->maxX) {
                    candidateIndex++;
                    continue;
                }
                {
                    candObj = candidateEntry->obj;
                    candState = (ObjHitsPriorityState*)candObj->anim.hitReactState;
                    if ((slotIndex != candidateIndex) && (obj->anim.parent != candObj)) {
                        diff = obj->anim.worldPosZ - candObj->anim.worldPosZ;
                        diff = (diff > 0.0f) ? diff : -diff;
                        if (diff < objState->primaryRadiusXZ + candState->primaryRadiusXZ) {
                            diff = obj->anim.worldPosY - candObj->anim.worldPosY;
                            diff = (diff > 0.0f) ? diff : -diff;
                            if ((diff < objState->primaryRadiusY + candState->primaryRadiusY) &&
                                ((objState->flags & OBJHITS_PRIORITY_STATE_POSITION_DIRTY) == 0) &&
                                ((candState->flags & OBJHITS_PRIORITY_STATE_POSITION_DIRTY) == 0) &&
                                (((candState->flags & 4) == 0) || (slotIndex >= candidateIndex)) &&
                                ((obj->anim.modelInstance->runtimeSourceHitMask & candState->targetMask) != 0) &&
                                ((candObj->anim.modelInstance->runtimeSourceHitMask & objState->targetMask) != 0)) {
                                if ((candState->shapeFlags & OBJHITS_SHAPE_SKELETON) != 0) {
                                    ObjHits_CheckSkeletonPair(candObj, obj, skeletonHits, skeletonScratchB,
                                                              skeletonScratchC, skeletonScratchD, skeletonScratchE, 0);
                                } else if ((objState->shapeFlags & OBJHITS_SHAPE_SKELETON) != 0) {
                                    ObjHits_CheckSkeletonPair(obj, candObj, skeletonHits, skeletonScratchB,
                                                              skeletonScratchC, skeletonScratchD, skeletonScratchE, 0);
                                } else if ((objState->shapeFlags == OBJHITS_SHAPE_MODEL_HIT_VOLUMES) ||
                                           (candState->shapeFlags == OBJHITS_SHAPE_MODEL_HIT_VOLUMES)) {
                                    if ((objState->lateralResponseWeight != 0) ||
                                        (candState->lateralResponseWeight != 0)) {
                                        ObjHits_CheckHitVolumes(obj, candObj, obj, 0, 1, 0xffffffff, 0);
                                    }
                                } else if ((objState->lateralResponseWeight != 0) ||
                                           (candState->lateralResponseWeight != 0)) {
                                    ObjHits_DetectObjectPair(obj, candObj);
                                }
                            }
                        }
                        if (diff < objState->secondaryRadiusXZ + candState->secondaryRadiusXZ) {
                            axisDiff = (obj->anim.worldPosY - candObj->anim.worldPosY > 0.0f)
                                           ? obj->anim.worldPosY - candObj->anim.worldPosY
                                           : -(obj->anim.worldPosY - candObj->anim.worldPosY);
                            if ((axisDiff < objState->secondaryRadiusY + candState->secondaryRadiusY) &&
                                ((objState->flags & OBJHITS_PRIORITY_STATE_HIT_EXCLUDED) == 0) &&
                                ((candState->flags & OBJHITS_PRIORITY_STATE_HIT_EXCLUDED) == 0) &&
                                ((objState->sourceMask & candState->targetMask) != 0) &&
                                (((candState->sourceMask & 0x80) != 0) ||
                                 ((candState->sourceMask & objState->targetMask) != 0))) {
                                candAttachedObj = candObj->childObjs[0];
                                if ((candAttachedObj != 0) &&
                                    ((ObjAnim_GetPriorityHitState(&candAttachedObj->anim) == NULL) ||
                                     ((ObjAnim_GetPriorityHitState(&candAttachedObj->anim)->flags &
                                       OBJHITS_PRIORITY_STATE_ENABLED) == 0))) {
                                    candAttachedObj = 0;
                                }
                                ObjHits_CheckObjectHitVolumes(obj, candObj, attachedObj, candAttachedObj, timeDelta);
                            }
                        }
                    }
                }
                candidateIndex++;
            }
        }
    }
    for (slotIndex = 1, entrySlot = entrySlotBase; slotIndex < slotCount; entrySlot++, slotIndex++) {
        obj = (*entrySlot)->obj;
        if ((((ObjHitsPriorityState*)obj->anim.hitReactState)->flags & OBJHITS_PRIORITY_STATE_TRACK_CONTACT) != 0) {
            ObjHits_CheckTrackContact(obj, obj);
            attachedObj = obj->childObjs[0];
            if (attachedObj != 0) {
                ObjHits_CheckTrackContact(obj, attachedObj);
            }
        }
    }
    for (slotIndex = 1; slotIndex < slotCount; entrySlotBase++, slotIndex++) {
        obj = (*entrySlotBase)->obj;
        objState = (ObjHitsPriorityState*)obj->anim.hitReactState;
        objState->localPosX = obj->anim.localPosX;
        objState->localPosY = obj->anim.localPosY;
        objState->localPosZ = obj->anim.localPosZ;
        if (obj->anim.parent != NULL) {
            Obj_TransformLocalPointToWorld(objState->localPosX, objState->localPosY, objState->localPosZ,
                                           &objState->worldPosX, &objState->worldPosY, &objState->worldPosZ,
                                           obj->anim.parent);
        } else {
            objState->worldPosX = obj->anim.localPosX;
            objState->worldPosY = obj->anim.localPosY;
            objState->worldPosZ = obj->anim.localPosZ;
        }
        objState->activeHitboxMode = 0;
        objState->flags &= ~OBJHITS_PRIORITY_STATE_HITBOX_BUFFER_CACHED;
        if (((objState->priorityHitCount != 0) ||
             ((objState->flags & OBJHITS_PRIORITY_STATE_PAIR_RESPONSE_APPLIED) != 0)) &&
            ((objState->flags & OBJHITS_PRIORITY_STATE_POSITION_DIRTY) == 0) && ((objState->flags & 0x4000) == 0)) {
            obj->anim.velocityX = oneOverTimeDelta * (obj->anim.localPosX - obj->anim.previousLocalPosX);
            obj->anim.velocityZ = oneOverTimeDelta * (obj->anim.localPosZ - obj->anim.previousLocalPosZ);
        }
    }
    ((int*)(int)gObjHitsActiveHitVolumeObjects)[hitVolumeIndex = 0] = 0;
    ((int*)(int)gObjHitsActiveHitVolumeObjects)[++hitVolumeIndex] = 0;
    ((int*)(int)gObjHitsActiveHitVolumeObjects)[++hitVolumeIndex] = 0;
    ((int*)(int)gObjHitsActiveHitVolumeObjects)[++hitVolumeIndex] = 0;
    ((int*)(int)gObjHitsActiveHitVolumeObjects)[++hitVolumeIndex] = 0;
}

char sObjHitsTooManyHitSpheresWarning[] = "HIT VOLUMES: an object has too many hit spheres\n";

f32 gObjHitsResponseDominanceRatio = 0.4f;
char sObjHitReactResetString[7] = "reset\n";

const StaffCollisionColorArgs gObjHitReactEffectColorArgs = {8, 0xB4, 0xF0, 0xFF};

u32 ObjHitReact_Update(GameObject* obj, ObjHitReactEntry* reactionEntryTable, u32 reactionEntryCount, u32 reactionState,
                       float* reactionStepScale) {
    ObjAnimDef* animDef;
    ObjAnimComponent* objAnim;
    int moveEnded;
    int priorityHitType;
    ObjHitReactEntry* reactionEntry;
    StaffCollisionInterface** staffCollisionResource;
    bool isSfxPlaying;
    PartFxSpawnParams hitEffectParams;
    StaffCollisionColorArgs hitEffectColor;
    int hitSphereIndex;
    ModelHitSphereDef* hitSphereDefRow;

    objAnim = &obj->anim;
    hitEffectColor = gObjHitReactEffectColorArgs;
    if ((reactionState & OBJHITREACT_REACTION_STATE_MASK) != OBJHITREACT_REACTION_STATE_INACTIVE) {
        OSReport(sObjHitReactHitstateFrameString, objAnim->currentMoveProgress);
        moveEnded = ObjAnim_AdvanceCurrentMove(obj, (double)*reactionStepScale, (double)timeDelta, NULL);
        if (moveEnded != 0) {
            OSReport(sObjHitReactResetString);
            reactionState = OBJHITREACT_REACTION_STATE_INACTIVE;
        }
    }
    priorityHitType = ObjHits_GetPriorityHitWithPosition(
        (GameObject*)(obj), 0, &hitSphereIndex, 0, &hitEffectParams.posX, &hitEffectParams.posY, &hitEffectParams.posZ);
    if (priorityHitType != 0) {
        ObjAnimBank* bank = ObjAnim_GetActiveBank(objAnim);
        hitEffectParams.posX += playerMapOffsetX;
        hitEffectParams.posZ += playerMapOffsetZ;
        hitEffectParams.scale = 1.0f;
        hitEffectParams.rotZ = 0;
        hitEffectParams.rotY = 0;
        hitEffectParams.rotX = 0;
        animDef = bank->animDef;
        hitSphereDefRow = (ModelHitSphereDef*)animDef->hitReactTable;
        hitSphereIndex = hitSphereDefRow[hitSphereIndex].sphereIndex;
        if (hitSphereIndex >= (int)(reactionEntryCount & OBJHITREACT_ENTRY_COUNT_MASK)) {
            OSReport(sObjHitReactSphereOverflowString, hitSphereIndex);
            hitSphereIndex = 0;
        }
        reactionEntry = &reactionEntryTable[hitSphereIndex];
        if (priorityHitType != OBJHITREACT_COLLISION_SKIP_REACTION) {
            if ((reactionEntry->primaryHitSfxId > OBJHITREACT_NO_SFX_ID) &&
                (isSfxPlaying = Sfx_IsPlayingFromObject(obj, (u16)reactionEntry->primaryHitSfxId), !isSfxPlaying)) {
                Sfx_PlayFromObject(obj, reactionEntry->primaryHitSfxId);
            }
            if ((reactionEntry->secondaryHitSfxId > OBJHITREACT_NO_SFX_ID) &&
                (isSfxPlaying = Sfx_IsPlayingFromObject(obj, (u16)reactionEntry->secondaryHitSfxId), !isSfxPlaying)) {
                Sfx_PlayFromObject(obj, reactionEntry->secondaryHitSfxId);
            }
            if (reactionEntry->hitEffectMode == OBJHITREACT_HIT_FX_MODE_EFFECT) {
                staffCollisionResource =
                    Resource_Acquire(OBJHITREACT_HIT_EFFECT_ID, OBJHITREACT_HIT_EFFECT_RESOURCE_COUNT);
                (*staffCollisionResource)
                    ->spawn(OBJHITREACT_HIT_EFFECT_PARENT_NONE, OBJHITREACT_HIT_EFFECT_MODE, &hitEffectParams,
                            OBJHITREACT_HIT_EFFECT_SPAWN_FLAGS, OBJHITREACT_HIT_EFFECT_NO_SOURCE, &hitEffectColor);
                if (staffCollisionResource != NULL) {
                    Resource_Release(staffCollisionResource);
                }
            } else {
                objDoHitParticleFx(obj, 0.014f, &hitEffectParams, OBJHITREACT_ALT_EFFECT_COUNT, NULL);
            }
        }
        if (((reactionState & OBJHITREACT_REACTION_STATE_MASK) == OBJHITREACT_REACTION_STATE_INACTIVE) &&
            (reactionEntry->reactionMoveId > OBJHITREACT_NO_REACTION_ANIM)) {
            ObjAnim_SetCurrentMove(obj, reactionEntry->reactionMoveId, 0.0f, 0);
            *reactionStepScale = reactionEntry->reactionStepScale;
            reactionState = OBJHITREACT_REACTION_STATE_ACTIVE;
        }
    }
    return reactionState;
}

void ObjHitReact_ResetActiveObjects(int objectCount) {
    ObjHitReactState* hitState;
    ObjAnimComponent* objAnim;
    ObjAnimComponent** objectListCursor;
    int stateActive;
    int resetPending;
    int objectListCount;
    int startIndex;

    objectListCursor = (ObjAnimComponent**)ObjList_GetObjects(&startIndex, &objectListCount);
    gObjHitReactResetObjectCount = 0;
    while (objectCount > 0) {
        objAnim = *objectListCursor;
        hitState = objAnim->hitReactState;
        if (hitState != NULL) {
            stateActive = hitState->flags & OBJHITS_PRIORITY_STATE_ENABLED;
            if (stateActive != 0) {
                resetPending = hitState->shapeFlags & OBJHITREACT_SHAPE_RESET_UPDATE;
                if (resetPending != 0) {
                    if (gObjHitReactResetObjectCount < OBJHITREACT_MAX_RESET_OBJECTS) {
                        gObjHitReactResetObjects[gObjHitReactResetObjectCount++] = objAnim;
                    }
                    hitState->activeHit = 0;
                    hitState->flags = (s16)(hitState->flags & ~OBJHITS_PRIORITY_STATE_PAIR_RESPONSE_APPLIED);
                    hitState->nearestPairDistance = OBJHITS_PAIR_DISTANCE_LIMIT;
                }
            }
        }
        objectListCursor += 1;
        objectCount += -1;
    }
}

u8* ObjHitbox_AllocRotatedBounds(ObjAnimComponent* objAnim, u8* arena) {
    ObjHitboxTransformState* transformState;

    transformState = (ObjHitboxTransformState*)roundUpTo4((size_t)arena);
    objAnim->hitboxTransformState = transformState;
    if (objAnim->hitboxTransformState != NULL) {
        objAnim->hitboxTransformState->activeMatrixIndex = 0;
        objAnim->hitboxTransformState->resetFrames = OBJHITBOX_ROTATED_BOUNDS_RESET_FRAMES;
        objAnim->hitboxTransformState->contactObjectCount = 0;
        ObjHitbox_UpdateRotatedBounds(objAnim, 1);
        ObjHitbox_UpdateRotatedBounds(objAnim, 1);
    }
    return (u8*)transformState + sizeof(ObjHitboxTransformState);
}

void ObjHitReact_LoadMoveEntries(ObjAnimComponent* objAnim, ObjAnimBank* bank, int objType, ObjHitReactState* hitState,
                                 int moveId, int async) {
    int moveEntryWordIndex;
    s16* moveEntryTable;
    s16* moveEntry;
    s16 entryByteOffset;

    moveEntryTable = (s16*)objAnim->modelInstance->hitReactMoveTable;
    hitState->activeEntryByteCount = 0;
    if (moveEntryTable != NULL) {
        for (moveEntryWordIndex = 0, moveEntry = moveEntryTable;
             ((ObjHitReactMoveEntry*)moveEntry)->moveId != OBJHITREACT_MOVE_ID_END;
             moveEntry += OBJHITREACT_MOVE_ENTRY_SHORT_COUNT,
            moveEntryWordIndex += OBJHITREACT_MOVE_ENTRY_SHORT_COUNT) {
            if (moveId == ((ObjHitReactMoveEntry*)moveEntry)->moveId) {
                moveEntry = &moveEntryTable[moveEntryWordIndex];
                entryByteOffset = ((ObjHitReactMoveEntry*)moveEntry)->firstEntryByteOffset;
                hitState->activeEntryByteCount = ((ObjHitReactMoveEntry*)moveEntry)->entryByteCount;
                if (hitState->activeEntryByteCount > hitState->entryBufferByteCapacity) {
                    hitState->activeEntryByteCount = hitState->entryBufferByteCapacity;
                }
                if (async == 0) {
                    getTabEntry(hitState->entries, OBJHITREACT_ENTRY_TAB_FILE_ID, entryByteOffset,
                                hitState->activeEntryByteCount);
                    return;
                }
                fileLoadToBufferOffset(OBJHITREACT_ENTRY_TAB_FILE_ID, hitState->entries, entryByteOffset,
                                       hitState->activeEntryByteCount);
                return;
            }
        }
    }
    return;
}

u8* ObjHitReact_InitState(int objType, ObjAnimBank* bank, ObjHitReactState* hitState, u8* entryArena,
                          ObjAnimComponent* objAnim) {
    ObjHitReactEntry* entries;

    if (bank == NULL) {
        return entryArena;
    }
    hitState->entryBufferByteCapacity = OBJHITREACT_ENTRY_ARENA_BYTES;
    entries = (ObjHitReactEntry*)roundUpTo8((size_t)entryArena);
    hitState->entries = entries;
    entryArena = (u8*)entries + hitState->entryBufferByteCapacity;
    hitState->activeHitboxMode = OBJHITREACT_ACTIVE_HITBOX_MODE;
    if ((hitState->shapeFlags & OBJHITS_SHAPE_RESET_MODE_MASK) != 0) {
        hitState->resetHitboxMode = OBJHITREACT_RESET_HITBOX_MODE;
    }
    ObjHitReact_LoadMoveEntries(objAnim, bank, objType, hitState, 0, 1);
    return entryArena;
}

char sObjHitReactHitstateFrameString[] = "hitstate frame=%f\n";
char sObjHitReactSphereOverflowString[] = "objHitReact.c: sphere overflow! %d\n";

static inline void ObjHits_InvalidateObjectWorkSlots(GameObject* object) {
    int slotIndex;
    ObjHitsPriorityWorkSlot* workSlot;

    for (slotIndex = 0; (s16)slotIndex < OBJHITS_PRIORITY_WORK_SLOT_COUNT; slotIndex++) {
        workSlot = &gObjHitsPriorityHitStates[slotIndex];
        if ((workSlot->active != 0) && (workSlot->object == object)) {
            workSlot->active = 0;
        }
    }
}

void ObjHitbox_SetStateIndex(GameObject* object, ObjHitReactState* hitStatePtr, int stateIndex) {
    ObjHitsPriorityState* priorityState;
    int modelCount;

    modelCount = object->anim.modelInstance->modelCount;
    if (stateIndex >= modelCount) {
        stateIndex = modelCount - 1;
    } else if (stateIndex < 0) {
        stateIndex = 0;
    }
    priorityState = (ObjHitsPriorityState*)hitStatePtr;
    if (priorityState->stateIndex == stateIndex) {
        return;
    }
    ObjHits_InvalidateObjectWorkSlots(object);
    priorityState->stateIndex = stateIndex;
    return;
}

void ObjHits_SetTargetMask(GameObject* obj, u8 targetMask) {
    ObjHitsPriorityState* hitState;

    hitState = (ObjHitsPriorityState*)obj->anim.hitReactState;
    if (hitState == 0) {
        return;
    }
    hitState->targetMask = targetMask;
    return;
}

void ObjHitbox_SetSphereRadius(ObjAnimComponent* obj, s16 radius) {
    ObjHitsPriorityState* hitState = (ObjHitsPriorityState*)obj->hitReactState;

    if (hitState != 0) {
        if ((hitState->shapeFlags & OBJHITS_SHAPE_SPHERE) != 0) {
            hitState->primaryRadius = radius;
            hitState->primaryRadiusSquared = (float)(s32)hitState->primaryRadius * (float)(s32)hitState->primaryRadius;
            hitState->primaryRadiusY = obj->hitboxScale * obj->rootMotionScale;
            if ((float)(s32)hitState->primaryRadius > hitState->primaryRadiusY) {
                hitState->primaryRadiusY = (float)(s32)hitState->primaryRadius;
            }
            hitState->primaryRadiusXZ = obj->hitboxScale * obj->rootMotionScale;
            if ((float)(s32)hitState->primaryRadius > hitState->primaryRadiusXZ) {
                hitState->primaryRadiusXZ = (float)(s32)hitState->primaryRadius;
            }
        }

        if ((hitState->secondaryShapeFlags & OBJHITS_SHAPE_SPHERE) != 0) {
            hitState->secondaryRadius = radius;
            hitState->secondaryRadiusY = obj->hitboxScale * obj->rootMotionScale;
            if ((float)(s32)hitState->primaryRadius > hitState->secondaryRadiusY) {
                hitState->secondaryRadiusY = (float)(s32)hitState->secondaryRadius;
            }
            hitState->secondaryRadiusXZ = obj->hitboxScale * obj->rootMotionScale;
            if ((float)(s32)hitState->primaryRadius > hitState->secondaryRadiusXZ) {
                hitState->secondaryRadiusXZ = (float)(s32)hitState->secondaryRadius;
            }
        }

        hitState->sweepRadiusX = hitState->primaryRadiusXZ;
        if (hitState->secondaryRadiusXZ > hitState->sweepRadiusX) {
            hitState->sweepRadiusX = hitState->secondaryRadiusXZ;
        }
    }
    return;
}

void ObjHitbox_SetCapsuleBounds(ObjAnimComponent* obj, s16 radius, s16 verticalMin, s16 verticalMax) {
    ObjHitsPriorityState* hitState;
    float absMin;
    float absMax;
    s32 absVal;
    s16 r16 = radius;
    s16 vmin = verticalMin;
    s16 vmax = verticalMax;

    hitState = (ObjHitsPriorityState*)obj->hitReactState;
    if (hitState != 0) {
        if ((hitState->shapeFlags & OBJHITS_SHAPE_CAPSULE) != 0) {
            hitState->primaryCapsuleOffsetA = vmin;
            hitState->primaryCapsuleOffsetB = vmax;
            hitState->primaryRadius = r16;
            hitState->primaryRadiusSquared = (float)(s32)hitState->primaryRadius * (float)(s32)hitState->primaryRadius;
            hitState->nearestPairDistance = OBJHITS_PAIR_DISTANCE_LIMIT;
            hitState->primaryRadiusY = obj->hitboxScale * obj->rootMotionScale;
            absVal = vmin;
            if (absVal < 0) {
                absVal = -absVal;
            }
            absMin = (float)absVal;
            absVal = vmax;
            if (absVal < 0) {
                absVal = -absVal;
            }
            absMax = (float)absVal;
            if (absMin > absMax) {
                absMax = absMin;
            }
            if (absMax > hitState->primaryRadiusY) {
                hitState->primaryRadiusY = absMax;
            }
            hitState->primaryRadiusXZ = obj->hitboxScale * obj->rootMotionScale;
            if ((float)(s32)hitState->primaryRadius > hitState->primaryRadiusXZ) {
                hitState->primaryRadiusXZ = (float)(s32)hitState->primaryRadius;
            }
        }
        if ((hitState->secondaryShapeFlags & OBJHITS_SHAPE_CAPSULE) != 0) {
            hitState->secondaryCapsuleOffsetA = vmin;
            hitState->secondaryCapsuleOffsetB = vmax;
            hitState->secondaryRadius = r16;
            hitState->secondaryRadiusY = obj->hitboxScale * obj->rootMotionScale;
            absVal = vmin;
            if (absVal < 0) {
                absVal = -absVal;
            }
            absMin = (float)absVal;
            absVal = vmax;
            if (absVal < 0) {
                absVal = -absVal;
            }
            absMax = (float)absVal;
            if (absMin > absMax) {
                absMax = absMin;
            }
            if (absMax > hitState->secondaryRadiusY) {
                hitState->secondaryRadiusY = absMax;
            }
            hitState->secondaryRadiusXZ = obj->hitboxScale * obj->rootMotionScale;
            if ((float)(s32)hitState->primaryRadius > hitState->secondaryRadiusXZ) {
                hitState->secondaryRadiusXZ = (float)(s32)hitState->secondaryRadius;
            }
        }
        hitState->sweepRadiusX = hitState->primaryRadiusXZ;
        if (hitState->secondaryRadiusXZ > hitState->sweepRadiusX) {
            hitState->sweepRadiusX = hitState->secondaryRadiusXZ;
        }
    }
    return;
}

void ObjHits_ClearHitVolumes(ObjAnimComponent* obj) {
    ObjHitsPriorityState* hitState = (ObjHitsPriorityState*)obj->hitReactState;
    hitState->hitVolumePriority = 0;
    hitState->hitVolumeId = 0;
    hitState->objectHitMask = 0;
    hitState->skeletonHitMask = 0;
}

void ObjHits_SetHitVolumeMasks(ObjAnimComponent* obj, int hitVolume, int hitType, int sourceMask) {
    ObjHitsPriorityState* hitState = (ObjHitsPriorityState*)obj->hitReactState;
    hitState->hitVolumePriority = hitVolume;
    hitState->hitVolumeId = hitType;

    if (sourceMask == 0) {
        return;
    }

    hitState->objectHitMask = sourceMask << 4;
    hitState->skeletonHitMask = sourceMask << 4;
}

void ObjHits_SetHitVolumeSlot(ObjAnimComponent* obj, int hitVolume, int hitType, int sourceSlot) {
    ObjHitsPriorityState* hitState = (ObjHitsPriorityState*)obj->hitReactState;

    if (hitState == 0) {
        return;
    }

    hitState->hitVolumePriority = hitVolume;
    hitState->hitVolumeId = hitType;

    if (sourceSlot == -1) {
        return;
    }

    hitState->objectHitMask = 1 << (sourceSlot + 4);
    hitState->skeletonHitMask = 1 << (sourceSlot + 4);
}

void ObjHits_ClearSourceMask(ObjAnimComponent* obj, int sourceMask) {
    ObjHitsPriorityState* hitState = (ObjHitsPriorityState*)obj->hitReactState;
    hitState->sourceMask &= ~sourceMask;
}

void ObjHits_SetSourceMask(ObjAnimComponent* obj, u8 sourceMask) {
    ObjHitsPriorityState* hitState = (ObjHitsPriorityState*)obj->hitReactState;
    hitState->sourceMask |= sourceMask;
}

void ObjHits_ClearFlags(ObjAnimComponent* obj, int flags) {
    ObjHitsPriorityState* hitState = (ObjHitsPriorityState*)obj->hitReactState;
    hitState->flags &= ~flags;
}

void ObjHits_SetFlags(ObjAnimComponent* obj, int flags) {
    ObjHitsPriorityState* hitState = (ObjHitsPriorityState*)obj->hitReactState;
    hitState->flags |= flags;
}

void ObjHits_MarkObjectPositionDirty(ObjAnimComponent* obj) {
    ObjHitsPriorityState* hitState = (ObjHitsPriorityState*)obj->hitReactState;
    hitState->flags |= OBJHITS_PRIORITY_STATE_POSITION_DIRTY;
}

void ObjHits_SyncObjectPositionIfDirty(GameObject* obj) {
    ObjHitsPriorityState* hitState;
    s16 flags;

    hitState = (ObjHitsPriorityState*)obj->anim.hitReactState;
    if (hitState == 0) {
        return;
    }
    flags = hitState->flags;
    if ((flags & OBJHITS_PRIORITY_STATE_POSITION_DIRTY) == 0) {
        return;
    }
    hitState->flags = (s16)(flags & ~OBJHITS_PRIORITY_STATE_POSITION_DIRTY);
    hitState->localPosX = obj->anim.localPosX;
    hitState->localPosY = obj->anim.localPosY;
    hitState->localPosZ = obj->anim.localPosZ;
    hitState->worldPosX = obj->anim.worldPosX;
    hitState->worldPosY = obj->anim.worldPosY;
    hitState->worldPosZ = obj->anim.worldPosZ;
    return;
}

void ObjHits_DisableObject(GameObject* obj) {
    ObjHitsPriorityState* hitState;

    hitState = (ObjHitsPriorityState*)obj->anim.hitReactState;
    if (hitState == 0) {
        return;
    }
    hitState->flags = (s16)(hitState->flags & ~OBJHITS_PRIORITY_STATE_ENABLED);
    return;
}

void ObjHits_EnableObject(GameObject* obj) {
    ObjHitsPriorityState* hitState;
    s16 flags;

    hitState = (ObjHitsPriorityState*)obj->anim.hitReactState;
    if (hitState == 0) {
        return;
    }
    flags = hitState->flags;
    if ((flags & OBJHITS_PRIORITY_STATE_ENABLED) != 0) {
        return;
    }
    hitState->flags = (s16)(flags | OBJHITS_PRIORITY_STATE_ENABLED);
    hitState->localPosX = obj->anim.localPosX;
    hitState->localPosY = obj->anim.localPosY;
    hitState->localPosZ = obj->anim.localPosZ;
    hitState->worldPosX = obj->anim.worldPosX;
    hitState->worldPosY = obj->anim.worldPosY;
    hitState->worldPosZ = obj->anim.worldPosZ;
    return;
}

int ObjHits_IsObjectEnabled(ObjAnimComponent* obj) {
    return ((ObjHitsPriorityState*)obj->hitReactState)->flags & OBJHITS_PRIORITY_STATE_ENABLED;
}

void ObjHits_SyncObjectPosition(GameObject* obj) {
    ObjHitsPriorityState* hitState;

    hitState = (ObjHitsPriorityState*)obj->anim.hitReactState;
    if (hitState == 0) {
        return;
    }
    hitState->localPosX = obj->anim.localPosX;
    hitState->localPosY = obj->anim.localPosY;
    hitState->localPosZ = obj->anim.localPosZ;
    hitState->worldPosX = obj->anim.worldPosX;
    hitState->worldPosY = obj->anim.worldPosY;
    hitState->worldPosZ = obj->anim.worldPosZ;
    return;
}

u8* ObjHits_AllocObjectState(GameObject* obj, u8* arena) {
    u8* stateArena;
    ObjHitsPriorityState* hitState;

    stateArena = (u8*)roundUpTo4((size_t)arena);
    obj->anim.hitReactState = (ObjHitReactState*)stateArena;
    hitState = (ObjHitsPriorityState*)obj->anim.hitReactState;
    ObjHits_RefreshObjectState(obj);
    hitState->activeHitboxMode = OBJHITS_ACTIVE_HITBOX_MODE;
    if ((hitState->shapeFlags & OBJHITS_SHAPE_RESET_MODE_MASK) != 0) {
        hitState->resetHitboxMode = OBJHITS_RESET_HITBOX_MODE;
    }
    return stateArena + sizeof(ObjHitsPriorityState);
}

void ObjHits_RefreshObjectState(GameObject* object) {
    ObjAnimComponent* obj;
    ObjHitsPriorityState* hitState;
    ObjAnimBank* activeBank;
    short capsuleOffsetA;
    short capsuleOffsetB;

    obj = &object->anim;
    hitState = (ObjHitsPriorityState*)obj->hitReactState;
    if (hitState != 0) {
        hitState->flags = obj->modelInstance->hitboxFlags;
        hitState->shapeFlags = obj->modelInstance->primaryHitboxShapeFlags;
        if ((hitState->shapeFlags & OBJHITS_SHAPE_SKELETON) != 0) {
            activeBank = ObjAnim_GetActiveBank(obj);
            if (((activeBank->animDef->flags & OBJANIM_DEF_FLAG_SKELETON_HITBOXES) == 0) ||
                (*(void**)(((int*)activeBank) + 5) == 0)) {
                hitState->shapeFlags &= ~OBJHITS_SHAPE_SKELETON;
            }
        }
        hitState->lateralResponseWeight = obj->modelInstance->lateralResponseWeight;
        hitState->axialResponseWeight = obj->modelInstance->axialResponseWeight;
        hitState->primaryRadius = obj->modelInstance->primaryHitboxRadius;
        hitState->primaryCapsuleOffsetA = obj->modelInstance->primaryCapsuleOffsetA;
        hitState->primaryCapsuleOffsetB = obj->modelInstance->primaryCapsuleOffsetB;
        hitState->stateIndex = (s8)(int)obj->modelInstance->hitboxStateIndex;
        hitState->nearestPairDistance = OBJHITS_PAIR_DISTANCE_LIMIT;
        hitState->primaryRadiusSquared = (float)(s32)hitState->primaryRadius * (float)(s32)hitState->primaryRadius;
        hitState->secondaryShapeFlags = obj->modelInstance->secondaryHitboxShapeFlags;
        hitState->secondaryRadius = obj->modelInstance->secondaryHitboxRadius;
        hitState->secondaryCapsuleOffsetA = obj->modelInstance->secondaryCapsuleOffsetA;
        hitState->secondaryCapsuleOffsetB = obj->modelInstance->secondaryCapsuleOffsetB;
        hitState->primaryRadiusY = obj->hitboxScale * obj->rootMotionScale;
        if ((hitState->shapeFlags & OBJHITS_SHAPE_CAPSULE) != 0) {
            capsuleOffsetA = (hitState->primaryCapsuleOffsetA < 0) ? -hitState->primaryCapsuleOffsetA
                                                                   : hitState->primaryCapsuleOffsetA;
            capsuleOffsetB = (hitState->primaryCapsuleOffsetB < 0) ? -hitState->primaryCapsuleOffsetB
                                                                   : hitState->primaryCapsuleOffsetB;
            if (capsuleOffsetA > capsuleOffsetB) {
                capsuleOffsetB = capsuleOffsetA;
            }
            if ((float)(s32)capsuleOffsetB > hitState->primaryRadiusY) {
                hitState->primaryRadiusY = (float)(s32)capsuleOffsetB;
            }
        } else if ((hitState->shapeFlags & OBJHITS_SHAPE_SPHERE) != 0) {
            if ((float)(s32)hitState->primaryRadius > hitState->primaryRadiusY) {
                hitState->primaryRadiusY = (float)(s32)hitState->primaryRadius;
            }
        }
        hitState->primaryRadiusXZ = obj->hitboxScale * obj->rootMotionScale;
        if (((hitState->shapeFlags & OBJHITS_SHAPE_CAPSULE) != 0) ||
            ((hitState->shapeFlags & OBJHITS_SHAPE_SPHERE) != 0)) {
            if ((float)(s32)hitState->primaryRadius > hitState->primaryRadiusXZ) {
                hitState->primaryRadiusXZ = (float)(s32)hitState->primaryRadius;
            }
        }
        hitState->secondaryRadiusY = obj->hitboxScale * obj->rootMotionScale;
        if ((hitState->secondaryShapeFlags & OBJHITS_SHAPE_CAPSULE) != 0) {
            capsuleOffsetA = (hitState->secondaryCapsuleOffsetA < 0) ? -hitState->secondaryCapsuleOffsetA
                                                                     : hitState->secondaryCapsuleOffsetA;
            capsuleOffsetB = (hitState->secondaryCapsuleOffsetB < 0) ? -hitState->secondaryCapsuleOffsetB
                                                                     : hitState->secondaryCapsuleOffsetB;
            if (capsuleOffsetA > capsuleOffsetB) {
                capsuleOffsetB = capsuleOffsetA;
            }
            if ((float)(s32)capsuleOffsetB > hitState->secondaryRadiusY) {
                hitState->secondaryRadiusY = (float)(s32)capsuleOffsetB;
            }
        } else if ((hitState->secondaryShapeFlags & OBJHITS_SHAPE_SPHERE) != 0) {
            if ((float)(s32)hitState->secondaryRadius > hitState->secondaryRadiusY) {
                hitState->secondaryRadiusY = (float)(s32)hitState->secondaryRadius;
            }
        }
        hitState->secondaryRadiusXZ = obj->hitboxScale * obj->rootMotionScale;
        if (((hitState->secondaryShapeFlags & OBJHITS_SHAPE_CAPSULE) != 0) ||
            ((hitState->secondaryShapeFlags & OBJHITS_SHAPE_SPHERE) != 0)) {
            if ((float)(s32)hitState->secondaryRadius > hitState->secondaryRadiusXZ) {
                hitState->secondaryRadiusXZ = (float)(s32)hitState->secondaryRadius;
            }
        }
        hitState->sweepRadiusX = hitState->primaryRadiusXZ;
        if (hitState->secondaryRadiusXZ > hitState->sweepRadiusX) {
            hitState->sweepRadiusX = hitState->secondaryRadiusXZ;
        }
        hitState->sourceMask = obj->modelInstance->sourceHitMask;
        hitState->targetMask = obj->modelInstance->targetHitMask;
    }
    return;
}

int ObjHits_RecordObjectHit(GameObject* obj, GameObject* hitObj, s8 priority, int hitVolume, s8 sphereIndex) {
    ObjAnimComponent* sourceObj;
    ObjAnimComponent* targetObj;
    ObjHitsPriorityState* hitState;
    int hitSlot;
    u8 hitVolumeId;

    if (priority == '\0') {
        return 0;
    }
    sourceObj = (ObjAnimComponent*)obj;
    targetObj = (ObjAnimComponent*)hitObj;
    hitState = (ObjHitsPriorityState*)sourceObj->hitReactState;
    if ((hitState->flags & OBJHITS_PRIORITY_STATE_ENABLED) == 0) {
        return 0;
    }
    if ((targetObj != NULL) && (targetObj->hitReactState != NULL)) {
        ((ObjHitsPriorityState*)targetObj->hitReactState)->lastHitObject = (u32)obj;
    }
    hitSlot = 0;
    hitVolumeId = hitVolume;
    while (hitSlot < hitState->priorityHitCount) {
        if ((void*)hitState->hitObjects[hitSlot] == (void*)hitObj) {
            if (hitState->priorities[hitSlot] > priority) {
                hitState->sphereIndices[hitSlot] = sphereIndex;
                hitState->priorities[hitSlot] = priority;
                hitState->hitVolumes[hitSlot] = hitVolumeId;
                hitState->hitPosX[hitSlot] = sourceObj->localPosX;
                hitState->hitPosY[hitSlot] = sourceObj->localPosY;
                hitState->hitPosZ[hitSlot] = sourceObj->localPosZ;
            }
            hitSlot = hitState->priorityHitCount + 1;
        }
        hitSlot += 1;
    }
    if ((hitSlot == hitState->priorityHitCount) && (hitState->priorityHitCount < OBJHITS_PRIORITY_HIT_COUNT)) {
        hitState->sphereIndices[hitState->priorityHitCount] = sphereIndex;
        hitState->priorities[hitState->priorityHitCount] = priority;
        hitState->hitVolumes[hitState->priorityHitCount] = hitVolumeId;
        hitState->hitObjects[hitState->priorityHitCount] = (int)hitObj;
        hitState->hitPosX[hitState->priorityHitCount] = sourceObj->localPosX;
        hitState->hitPosY[hitState->priorityHitCount] = sourceObj->localPosY;
        hitState->hitPosZ[hitState->priorityHitCount] = sourceObj->localPosZ;
        hitState->priorityHitCount++;
    }
    return 1;
}

int ObjHits_RecordPositionHit(GameObject* obj, GameObject* hitObj, s8 priority, int hitVolume, s8 sphereIndex,
                              f32 hitPosX, f32 hitPosY, f32 hitPosZ) {
    ObjAnimComponent* sourceObj;
    ObjAnimComponent* targetObj;
    ObjHitsPriorityState* hitState;
    int hitSlot;
    u8 hitVolumeId;

    if (priority == 0) {
        return 0;
    }
    sourceObj = (ObjAnimComponent*)obj;
    targetObj = (ObjAnimComponent*)hitObj;
    hitState = (ObjHitsPriorityState*)sourceObj->hitReactState;
    if ((hitState->flags & OBJHITS_PRIORITY_STATE_ENABLED) == 0) {
        return 0;
    }
    if ((targetObj != NULL) && (targetObj->hitReactState != NULL)) {
        ((ObjHitsPriorityState*)targetObj->hitReactState)->lastHitObject = (u32)obj;
    }
    hitSlot = 0;
    hitVolumeId = hitVolume;
    while (hitSlot < hitState->priorityHitCount) {
        if ((void*)hitState->hitObjects[hitSlot] == (void*)hitObj) {
            if (hitState->priorities[hitSlot] > priority) {
                hitState->sphereIndices[hitSlot] = sphereIndex;
                hitState->priorities[hitSlot] = priority;
                hitState->hitVolumes[hitSlot] = hitVolumeId;
                hitState->hitPosX[hitSlot] = hitPosX;
                hitState->hitPosY[hitSlot] = hitPosY;
                hitState->hitPosZ[hitSlot] = hitPosZ;
            }
            hitSlot = hitState->priorityHitCount + 1;
        }
        hitSlot += 1;
    }
    if ((hitSlot == hitState->priorityHitCount) && (hitState->priorityHitCount < OBJHITS_PRIORITY_HIT_COUNT)) {
        hitState->sphereIndices[hitState->priorityHitCount] = sphereIndex;
        hitState->priorities[hitState->priorityHitCount] = priority;
        hitState->hitVolumes[hitState->priorityHitCount] = hitVolumeId;
        hitState->hitObjects[hitState->priorityHitCount] = (int)hitObj;
        hitState->hitPosX[hitState->priorityHitCount] = hitPosX;
        hitState->hitPosY[hitState->priorityHitCount] = hitPosY;
        hitState->hitPosZ[hitState->priorityHitCount] = hitPosZ;
        hitState->priorityHitCount++;
    }
    return 1;
}

void ObjHits_AddContactObject(GameObject* obj, GameObject* contactObj) {
    int contactObjectIndex;
    int contactObjectCount;
    int contactOffset;
    int i;
    int storeState;
    int transformState;

    transformState = *(int*)((int)obj + OBJHITBOX_TRANSFORM_STATE_OFFSET);
    if ((u32)transformState == 0) {
        return;
    }
    contactObjectCount = (int)*(char*)(transformState + OBJHITBOX_STATE_CONTACT_OBJECT_COUNT_OFFSET);
    if (contactObjectCount >= OBJHITBOX_CONTACT_OBJECT_COUNT) {
        return;
    }
    contactOffset = 0;
    for (i = 0; i < contactObjectCount; i++) {
        u32 entryObj = *(u32*)(transformState + contactOffset + OBJHITBOX_STATE_CONTACT_OBJECTS_OFFSET);
        if (entryObj == (u32)contactObj) {
            return;
        }
        contactOffset += 4;
    }
    storeState = *(int*)((u8*)obj + OBJHITBOX_TRANSFORM_STATE_OFFSET);
    contactObjectIndex = (*(char*)(transformState + OBJHITBOX_STATE_CONTACT_OBJECT_COUNT_OFFSET))++;
    *(int*)(storeState + OBJHITBOX_STATE_CONTACT_OBJECTS_OFFSET + contactObjectIndex * 4) = (int)contactObj;
}

int ObjHits_GetPriorityHitWithPosition(GameObject* obj, GameObject** outHitObject, int* outSphereIndex,
                                       u32* outHitVolume, float* outHitPosX, float* outHitPosY, float* outHitPosZ) {
    u8 hitPriority;
    int hitCount;
    ObjHitsPriorityState* hitState;
    int hitSlot;
    u8 bestPriority;
    s8 bestHitSlot;

    hitState = *(ObjHitsPriorityState**)&obj->anim.hitReactState;
    if (hitState == 0) {
        return 0;
    }
    hitCount = hitState->priorityHitCount;
    if (hitCount != 0) {
        bestPriority = OBJHITS_PRIORITY_INVALID;
        bestHitSlot = -1;
        for (hitSlot = 0; hitSlot < hitCount; hitSlot++) {
            hitPriority = hitState->priorities[hitSlot];
            if ((s8)hitPriority < (s8)bestPriority) {
                bestPriority = hitPriority;
                bestHitSlot = hitSlot;
            }
        }
        if (bestHitSlot != -1) {
            if (outHitObject != NULL) {
                *outHitObject = (GameObject*)hitState->hitObjects[bestHitSlot];
            }

            if (outSphereIndex != 0x0) {
                *outSphereIndex = hitState->sphereIndices[bestHitSlot];
            }

            if (outHitVolume != 0x0) {
                *outHitVolume = hitState->hitVolumes[bestHitSlot];
            }

            if (outHitPosX != (float*)0x0) {
                *outHitPosX = hitState->hitPosX[bestHitSlot];
                *outHitPosY = hitState->hitPosY[bestHitSlot];
                *outHitPosZ = hitState->hitPosZ[bestHitSlot];
            }

            return (s8)bestPriority;
        }
    }
    return 0;
}

int ObjHits_GetPriorityHit(GameObject* obj, GameObject** outHitObject, int* outSphereIndex, u32* outHitVolume) {
    u8 hitPriority;
    int hitCount;
    ObjHitsPriorityState* hitState;
    int hitSlot;
    u8 bestPriority;
    s8 bestHitSlot;

    hitState = *(ObjHitsPriorityState**)&obj->anim.hitReactState;
    if (hitState == 0) {
        return 0;
    }
    hitCount = hitState->priorityHitCount;
    if (hitCount != 0) {
        bestPriority = OBJHITS_PRIORITY_INVALID;
        bestHitSlot = -1;
        for (hitSlot = 0; hitSlot < hitCount; hitSlot++) {
            hitPriority = hitState->priorities[hitSlot];
            if ((s8)hitPriority < (s8)bestPriority) {
                bestPriority = hitPriority;
                bestHitSlot = hitSlot;
            }
        }
        if (bestHitSlot != -1) {
            if (outHitObject != 0x0) {
                *outHitObject = (GameObject*)hitState->hitObjects[bestHitSlot];
            }
            if (outSphereIndex != 0x0) {
                *outSphereIndex = hitState->sphereIndices[bestHitSlot];
            }
            if (outHitVolume != 0x0) {
                *outHitVolume = hitState->hitVolumes[bestHitSlot];
            }
            return (int)(s8)bestPriority;
        }
    }
    return 0;
}

void ObjHitReact_UpdateResetObjects(void) {
    ObjAnimComponent* obj;
    int objectIndex;
    int objectOffset;

    objectIndex = 0;
    objectOffset = 0;
    for (; objectIndex < gObjHitReactResetObjectCount; objectIndex = objectIndex + 1) {
        obj = gObjHitReactResetObjects[objectIndex];
        if (((obj->modelInstance->flags & OBJDEF_FLAG_HITBOX_GROUP) == 0) &&
            (obj->activeHitboxMode != OBJHITREACT_DISABLED_HITBOX_MODE)) {
            Obj_UpdateObject((GameObject*)obj);
        }
        objectOffset += 4;
    }
    objectOffset = 0;
    for (; objectOffset < gObjHitReactResetObjectCount; objectOffset = objectOffset + 1) {
        ObjHitbox_UpdateRotatedBounds(gObjHitReactResetObjects[objectOffset], 1);
    }
    return;
}

void ObjHits_ResetWorkBuffers(void) {
    int slotIndex;

    for (slotIndex = 0; slotIndex < OBJHITS_PRIORITY_WORK_SLOT_COUNT; slotIndex++) {
        gObjHitsPriorityHitStates[slotIndex].active = 0;
    }
    gObjHitReactResetObjectCount = 0;
}

ObjAnimComponent** ObjHitReact_GetResetObjects(int* outObjectCount) {
    *outObjectCount = gObjHitReactResetObjectCount;
    return gObjHitReactResetObjects;
}

void ObjHits_InitWorkBuffers(void) {
    int hitVolumeIndex;

    gObjHitReactResetObjects =
        (ObjAnimComponent**)mmAlloc(OBJHITREACT_MAX_RESET_OBJECTS * sizeof(ObjAnimComponent*), 0xe, 0);
    gObjHitsPriorityHitStates = mmAlloc(OBJHITS_PRIORITY_WORK_SLOT_COUNT * sizeof(ObjHitsPriorityWorkSlot), 0xe, 0);
    gObjHitsWorkBuffer = mmAlloc(0x1900, 0xe, 0);
    gObjHitsPrimaryHitboxScratchBuffers[0] = mmAlloc(0x400, 0xe, 0);
    gObjHitsPrimaryHitboxScratchBuffers[1] = mmAlloc(0x400, 0xe, 0);
    gObjHitsSecondaryHitboxScratchBuffers[0] = mmAlloc(0x400, 0xe, 0);
    gObjHitsSecondaryHitboxScratchBuffers[1] = mmAlloc(0x400, 0xe, 0);
    gObjHitsPriorityHitTickDelta = 2.0f;
    ((int*)(int)gObjHitsActiveHitVolumeObjects)[hitVolumeIndex = 0] = 0;
    ((int*)(int)gObjHitsActiveHitVolumeObjects)[++hitVolumeIndex] = 0;
    ((int*)(int)gObjHitsActiveHitVolumeObjects)[++hitVolumeIndex] = 0;
    ((int*)(int)gObjHitsActiveHitVolumeObjects)[++hitVolumeIndex] = 0;
    ((int*)(int)gObjHitsActiveHitVolumeObjects)[++hitVolumeIndex] = 0;
    return;
}

ObjHitsContactScratchEntry gObjHitsContactScratch[OBJHITS_CONTACT_SCRATCH_COUNT];
ObjHitsSweepEntry gObjHitsSweepEntries[OBJHITS_SWEEP_ENTRY_CAPACITY];

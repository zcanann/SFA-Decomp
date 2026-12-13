/*
 * WCTrexStatu (DLL 658). The two statues beside the Walled City boss door
 * display the gold and silver teeth when the player places them.
 */
#include "dlls/objects/658_WCTrexStatu.h"

#include "game/objects/object.h"
#include "main/dll/partfx_interface.h"
#include "main/gamebits.h"
#include "main/mapEventTypes.h"
#include "main/object_render.h"
#include "main/objseq.h"
#include "main/objtexture.h"
#include "main/vecmath.h"

enum WCTrexStatueModel {
    WCTREXSTATU_MODEL_GOLD_TOOTH = 0,
    WCTREXSTATU_MODEL_SILVER_TOOTH = 1,
};

static inline void wctrexstatu_showTooth(GameObject* obj) {
    ObjTextureRuntimeSlot* texture = objFindTexture(obj, 0, 0);

    if (texture != NULL) {
        texture->frameFixed = 1 << 8;
    }
    obj->userData1 = 1;
}

int wctrexstatu_animEventCallback(GameObject* obj, int unused, ObjSeqState* seq) {
    int i;

    for (i = 0; i < seq->eventCount; i++) {
        if (seq->eventIds[i] == 1) {
            wctrexstatu_showTooth(obj);
        }
    }

    return 0;
}

int wctrexstatu_getExtraSize(void) {
    return 0;
}

int wctrexstatu_getObjectTypeId(GameObject* obj) {
    WCTrexStatueSetup* setup = (WCTrexStatueSetup*)obj->anim.placementData;
    int modelIndex = setup->modelIndex;

    if (modelIndex >= obj->anim.modelInstance->modelCount) {
        modelIndex = 0;
    }

    return (modelIndex << 11) | 0x0400;
}

void wctrexstatu_free(void) {
}

void wctrexstatu_render(GameObject* obj, int p2, int p3, int p4, int p5, s8 visible) {
    if (visible == 0) {
        return;
    }

    objRenderModelAndHitVolumes(obj, p2, p3, p4, p5, 1.0f);
}

void wctrexstatu_hitDetect(GameObject* obj) {
    if (obj->userData1 != 0 && randomGetRange(0, 5) == 0) {
        if (obj->anim.bankIndex == WCTREXSTATU_MODEL_GOLD_TOOTH) {
            (*gPartfxInterface)->spawnEffect(obj, 0x73F, NULL, PARTFXFLAG_2, -1, obj);
        } else {
            (*gPartfxInterface)->spawnEffect(obj, 0x740, NULL, PARTFXFLAG_2, -1, obj);
        }
    }
}

void wctrexstatu_update(void) {
}

void wctrexstatu_init(GameObject* obj, WCTrexStatueSetup* setup, int initFlags) {
    obj->animEventCallback = wctrexstatu_animEventCallback;
    obj->anim.bankIndex = setup->modelIndex;
    if (obj->anim.bankIndex >= obj->anim.modelInstance->modelCount) {
        obj->anim.bankIndex = 0;
    }

    obj->anim.rotX = setup->rotXByte << 8;
    if (initFlags == 0 && (*gMapEventInterface)->getMapAct(obj->anim.mapEventSlot) == 2) {
        obj->anim.localPosY += 30.0f;
    }

    if (mainGetBit(setup->toothUsedBit) != 0) {
        wctrexstatu_showTooth(obj);
    }
}

void wctrexstatu_release(void) {
}

void wctrexstatu_initialise(void) {
}

ObjectDescriptor gWCTrexStatuObjDescriptor = {
    0,
    0,
    0,
    OBJECT_DESCRIPTOR_FLAGS_10_SLOTS,
    wctrexstatu_initialise,
    wctrexstatu_release,
    0,
    (ObjectDescriptorCallback)wctrexstatu_init,
    wctrexstatu_update,
    (ObjectDescriptorCallback)wctrexstatu_hitDetect,
    (ObjectDescriptorCallback)wctrexstatu_render,
    wctrexstatu_free,
    (ObjectDescriptorCallback)wctrexstatu_getObjectTypeId,
    wctrexstatu_getExtraSize,
};

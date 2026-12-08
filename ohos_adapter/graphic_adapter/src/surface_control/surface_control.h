/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef SURFACE_CONTROL_SURFACE_CONTROL_H_
#define SURFACE_CONTROL_SURFACE_CONTROL_H_

#include <atomic>
#include <memory>
#include <refbase.h>
#include <string>
#include <vector>
#include <mutex>

#include "common/rs_common_def.h"
#include "rs_trace.h"
#include "surface_buffer.h"
#include "surface_type.h"
#include "transaction/rs_render_service_client.h"
#include "ui/rs_surface_node.h"
#include "ui/rs_ui_director.h"
#include "unique_fd.h"

struct NativeWindow;
namespace OHOS {
class SurfaceBuffer;
} // namespace OHOS

namespace OHOS::NWeb {
class RSNode;
class RSProxyNode;
class RSSurfaceNode;
class RSUIContext;

struct SurfaceRect {
    float x = 0.0f;
    float y = 0.0f;
    float w = 0.0f;
    float h = 0.0f;
};

class RSC_EXPORT SurfaceControl : public RefBase {
public:
    using BufferReleaseCallback = std::function<void(int releaseFenceFd)>;
    explicit SurfaceControl(std::shared_ptr<OHOS::Rosen::RSSurfaceNode> surfaceNode,
        std::shared_ptr<OHOS::Rosen::RSNode> parentNode, bool isRootSurface, uint64_t rosenWebNodeId, bool inProcess);
    ~SurfaceControl() override;
    SurfaceControl(const SurfaceControl&) = delete;
    SurfaceControl& operator=(const SurfaceControl&) = delete;
    SurfaceControl(SurfaceControl&&) = delete;
    SurfaceControl& operator=(SurfaceControl&&) = delete;

    static sptr<SurfaceControl> CreateFromWindow(uint64_t rosenWebId, const char* name,
        std::shared_ptr<OHOS::Rosen::RSUIContext> uiContext, bool in_process);
    static sptr<SurfaceControl> Create(const char* name,
        std::shared_ptr<OHOS::Rosen::RSUIContext> uiContext, bool in_process);
    static void SetConnectToRenderObject(OHOS::sptr<OHOS::IRemoteObject> connectToRender);
    static OHOS::sptr<OHOS::IRemoteObject> GetConnectToRenderObject();
    static void AddDelegateContainerNodeOnClient(uint64_t parentNodeId,
        const std::shared_ptr<Rosen::RSSurfaceNode>& surfaceNode);
    static void RemoveDelegateContainerNodeOnClient(uint64_t parentNodeId);

    void SetParent(SurfaceControl* newParent);
    void SetVisibility(bool visibility);
    void SetZOrder(int32_t zOrder);
    void SetBuffer(sptr<SurfaceBuffer> buffer, UniqueFd fenceFd, const BufferReleaseCallback& callback);
    void SetBounds(float x, float y, float w, float h, bool isRotate);
    void SetPivot(float x, float y);
    void SetBufferTransform(GraphicTransformType transform);
    void SetDamageRegion(std::vector<Rect> rects);
    void SetBufferAlpha(float alpha);
    void SetBackgroundColor(float red, float green, float blue, float alpha);
    void SetHardwareEnableHint(bool enable);
    void SetSrcRect(float x, float y, float w, float h);
    void SetDisplayRect(float x, float y, float w, float h, bool isRotate);
    bool IsRootSurface() const;
    void ClearBufferQueueCache(bool cleanAll);
    uint64_t GetRosenWebNodeId() const { return rosenWebNodeId_; }
    bool IsInProcess() const { return inProcess_; }
    bool GetStagedBounds(SurfaceRect& rect) const;
    std::string GetName() const;

private:
    void SetBoundsInner(float x, float y, float w, float h, bool isRotate);

    std::shared_ptr<Rosen::ModifierNG::RSModifier> pivotModifier_;
    std::shared_ptr<Rosen::ModifierNG::RSModifier> visibilityModifier_;
    std::shared_ptr<Rosen::ModifierNG::RSModifier> boundsModifier_;
    std::shared_ptr<Rosen::ModifierNG::RSModifier> bufferAlphaModifier_;
    std::shared_ptr<OHOS::Rosen::RSSurfaceNode> surfaceNode_ = nullptr;
    std::shared_ptr<OHOS::Rosen::RSNode> parentNode_ = nullptr;
    bool isRootSurface_ = false;
    uint64_t rosenWebNodeId_ = 0;
    bool inProcess_ = false;
    int32_t zOrder_ = -1;
    bool isFirstSetBounds_ = true;

    static inline std::mutex rsUiContextMutex_;
    static inline OHOS::sptr<OHOS::IRemoteObject> connectToRender_ = nullptr;
    static std::map<uint64_t, std::shared_ptr<OHOS::Rosen::RSSurfaceNode>> delegateContainerNodeMap_;
};
} // namespace OHOS::NWeb

#endif // SURFACE_CONTROL_SURFACE_CONTROL_H_
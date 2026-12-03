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

#include "surface_control.h"
#include "aafwk_browser_client_adapter_impl.h"
#include <algorithm>
#include <charconv>
#include "feature/delegate_composite/rs_delegate_composite_listener.h"
#include <iostream>
#include "ipc_callbacks/rs_delegate_composite_callback.h"
#include "modifier_ng/geometry/rs_bounds_modifier.h"
#include "modifier_ng/geometry/rs_transform_modifier.h"
#include "modifier_ng/appearance/rs_visibility_modifier.h"
#include "modifier_ng/appearance/rs_alpha_modifier.h"
#include <mutex>
#include "nweb_log.h"
#include "surface_buffer.h"
#include "surface_transaction.h"
#include "surface/window.h"
#include "native_window.h"
#include "transaction/rs_interfaces.h"
#include "ui/rs_display_node.h"
#include "ui/rs_proxy_node.h"
#include "ui/rs_surface_node.h"
#include "ui/rs_ui_context_manager.h"
#include "ui/rs_ui_director.h"
#include "web_surface_registry.h"

using namespace OHOS::Rosen;

namespace OHOS {
namespace NWeb {
std::map<uint64_t, std::shared_ptr<Rosen::RSSurfaceNode>> SurfaceControl::delegateContainerNodeMap_;
static inline std::mutex g_delegateContainerNodeMutex;

namespace {
#define CHECK_NULL_POINTER(ptr) \
    do { \
        if (!(ptr)) { \
            WVLOG_E(#ptr " is null pointer"); \
            return; \
        } \
    } while (0)

#define API_COMPATIBLE_VERSION 18 // compatible with RS version 1.8, set by surface node

class RSSurfaceNodeReleaseBufferWorker {
public:
    static std::shared_ptr<RSSurfaceNodeReleaseBufferWorker> GetInstance();
    explicit RSSurfaceNodeReleaseBufferWorker(OHOS::sptr<OHOS::IRemoteObject> connectToRender);
    ~RSSurfaceNodeReleaseBufferWorker();

    void RegisterNode(std::shared_ptr<Rosen::RSSurfaceNode> nodePtr);
    void UnRegisterNode(std::shared_ptr<Rosen::RSSurfaceNode> nodePtr);

private:
    void RegisterReleaseBufferListener();
    void UnRegisterReleaseBufferListener();
    static void OnReleaseBufferCallback(std::queue<OnCompletedRet> queue);
    std::shared_ptr<Rosen::RSSurfaceNode> LocalGetNodeById(NodeId id);
    std::mutex mutex;
    std::unordered_map<NodeId, std::weak_ptr<Rosen::RSSurfaceNode>> surfaceNodeMap_;
    sptr<IRemoteObject> connectToRender_ = nullptr;
};

std::shared_ptr<Rosen::RSSurfaceNode> CreateSurfaceNode(
    const char* name, std::shared_ptr<Rosen::RSUIContext> uiContext, RSSurfaceNodeType type, bool isWindow)
{
    RSSurfaceNodeConfig config = {
        .SurfaceNodeName = name,
        .isSync = true,
    };
    auto surfaceNode = Rosen::RSSurfaceNode::Create(config, type, isWindow, false, uiContext);
    if (surfaceNode) {
        surfaceNode->SetApiCompatibleVersion(API_COMPATIBLE_VERSION);
        surfaceNode->SetHardwareEnabled(true);
        surfaceNode->SetFrameGravity(Gravity::RESIZE);
        WVLOG_I("CreateSurfaceNode success. name: %{public}s", name);
        return surfaceNode;
    }

    WVLOG_E("CreateSurfaceNode fail: %{public}s", name);
    return nullptr;
}

uint32_t ToARGB(float red, float green, float blue, float alpha)
{
    red = std::clamp(red, 0.0f, 1.0f);
    green = std::clamp(green, 0.0f, 1.0f);
    blue = std::clamp(blue, 0.0f, 1.0f);
    alpha = std::clamp(alpha, 0.0f, 1.0f);

    constexpr uint8_t channelMax = 255;
    constexpr uint8_t alphaShift = 24;
    constexpr uint8_t redShift = 16;
    constexpr uint8_t greenShift = 8;
    constexpr uint8_t blueShift = 0;

    return static_cast<uint32_t>(alpha * channelMax) << alphaShift |
           static_cast<uint32_t>(red * channelMax) << redShift |
           static_cast<uint32_t>(green * channelMax) << greenShift |
           static_cast<uint32_t>(blue * channelMax) << blueShift;
}
} // namespace

void SurfaceControl::SetConnectToRenderObject(OHOS::sptr<OHOS::IRemoteObject> connectToRender)
{
    std::lock_guard<std::mutex> lock(rsUiContextMutex_);
    SurfaceControl::connectToRender_ = connectToRender;
}

OHOS::sptr<OHOS::IRemoteObject> SurfaceControl::GetConnectToRenderObject()
{
    std::lock_guard<std::mutex> lock(rsUiContextMutex_);
    return SurfaceControl::connectToRender_;
}

sptr<SurfaceControl> SurfaceControl::CreateFromWindow(uint64_t rosenWebId, const char* name,
    std::shared_ptr<OHOS::Rosen::RSUIContext> uiContext, bool inProcess)
{
    if (!uiContext) {
        WVLOG_E("DelegateTag UIContext is nullptr");
        return nullptr;
    }
    if (rosenWebId == 0) {
        WVLOG_E("DelegateTag rosenWebId is invalid");
        return nullptr;
    }

    ScopedTransaction scopedTransaction(uiContext, inProcess);
    auto surfaceNode = CreateSurfaceNode(name, uiContext, RSSurfaceNodeType::SELF_DRAWING_NODE, true);
    if (!surfaceNode) {
        WVLOG_E("CreateSurfaceNode failed");
        return nullptr;
    }

    if (inProcess) {
        auto parentNode = WebDelegateSurfaceRegistry::Instance().GetSurfaceRsNode(rosenWebId);
        if (!parentNode) {
            WVLOG_E("DelegateTag get parentNode failed, id=%{public}" PRIu64, rosenWebId);
            return nullptr;
        }
        parentNode->OHOS::Rosen::RSNode::AddChild(surfaceNode, -1);
        WVLOG_I("DelegateTag CreateFromWindow success at main process, nodeId: %{public}" PRIu64, rosenWebId);
    } else {
        AafwkBrowserClientAdapterImpl::GetInstance().UpdateDelegateContainerNode(rosenWebId, surfaceNode, true);
        WVLOG_I("DelegateTag CreateFromWindow success at gpu process, nodeId: %{public}" PRIu64, rosenWebId);
    }

    return sptr<SurfaceControl>::MakeSptr(
        std::move(surfaceNode), std::shared_ptr<OHOS::Rosen::RSNode>(), true, rosenWebId, inProcess);
}

sptr<SurfaceControl> SurfaceControl::Create(const char* name,
    std::shared_ptr<OHOS::Rosen::RSUIContext> uiContext, bool inProcess)
{
    if (!uiContext) {
        WVLOG_E("DelegateTag UIContext is nullptr");
        return nullptr;
    }
    ScopedTransaction scopedTransaction(uiContext, inProcess);
    auto surfaceNode = CreateSurfaceNode(name, uiContext, RSSurfaceNodeType::SELF_DRAWING_NODE, false);
    if (!surfaceNode) {
        WVLOG_E("DelegateTag CreateSurfaceNode failed");
        return nullptr;
    }
    return sptr<SurfaceControl>::MakeSptr(
        std::move(surfaceNode), std::shared_ptr<OHOS::Rosen::RSNode>(), false, 0, inProcess);
}

SurfaceControl::SurfaceControl(std::shared_ptr<Rosen::RSSurfaceNode> surfaceNode,
    std::shared_ptr<OHOS::Rosen::RSNode> parentNode, bool isRootSurface, uint64_t rosenWebNodeId, bool inProcess)
    : surfaceNode_(std::move(surfaceNode)), parentNode_(std::move(parentNode)), isRootSurface_(isRootSurface),
      rosenWebNodeId_(rosenWebNodeId), inProcess_(inProcess)
{
    if (surfaceNode_) {
        surfaceNode_->SetDelegateMode(true);
        SetPivot(0, 0);
        auto instance = RSSurfaceNodeReleaseBufferWorker::GetInstance();
        if (instance != nullptr) {
            instance->RegisterNode(surfaceNode_);
        }
    } else {
        WVLOG_E("Constructor surfaceNode_ is nullptr");
    }

    if (!parentNode_) {
        WVLOG_I("Constructor parentNode_ is nullptr");
    }
}

SurfaceControl::~SurfaceControl()
{
    auto instance = RSSurfaceNodeReleaseBufferWorker::GetInstance();
    if (instance != nullptr) {
        instance->UnRegisterNode(surfaceNode_);
    }

    if (IsRootSurface()) {
        auto rosenWebId = GetRosenWebNodeId();
        auto surfaceNodeId = surfaceNode_ ? surfaceNode_->GetId() : 0;
        if (IsInProcess()) {
            auto parentNode = WebDelegateSurfaceRegistry::Instance().GetSurfaceRsNode(rosenWebId);
            if (!parentNode) {
                WVLOG_E("DelegateTag get parentNode failed, id=%{public}llu",
                    static_cast<unsigned long long>(rosenWebId));
                return;
            }
            parentNode->OHOS::Rosen::RSNode::RemoveChild(surfaceNode_);
            WVLOG_I("DelegateTag remove container node at main, rosenWebId: %{public}llu, surfaceNodeId: %{public}llu",
                static_cast<unsigned long long>(rosenWebId), static_cast<unsigned long long>(surfaceNodeId));
        } else {
            AafwkBrowserClientAdapterImpl::GetInstance().UpdateDelegateContainerNode(rosenWebId, nullptr, false);
            WVLOG_I("DelegateTag remove container node at gpu, rosenWebId: %{public}llu, surfaceNodeId: %{public}llu",
                static_cast<unsigned long long>(rosenWebId), static_cast<unsigned long long>(surfaceNodeId));
        }
    } else {
        if (parentNode_) {
            parentNode_->OHOS::Rosen::RSNode::RemoveChild(surfaceNode_);
        }
    }
}

void SurfaceControl::SetParent(SurfaceControl* newParent)
{
    if (parentNode_) {
        parentNode_->OHOS::Rosen::RSNode::RemoveChild(surfaceNode_);
    }
    if (newParent && newParent->surfaceNode_) {
        // -1 means index.
        newParent->surfaceNode_->OHOS::Rosen::RSNode::AddChild(surfaceNode_, -1);
        parentNode_ = newParent->surfaceNode_;
    } else {
        WVLOG_W("NewParent is nullptr or surfaceNode_ is nullptr");
    }
}

void SurfaceControl::SetVisibility(bool visibility)
{
    CHECK_NULL_POINTER(surfaceNode_);
    RS_TRACE_NAME_FMT("SurfaceControl:%s, node:[name: %s, id: %" PRIu64 "], visibility=%d",
        __func__, surfaceNode_->GetName().c_str(), surfaceNode_->GetId(), visibility);
    surfaceNode_->SetVisible(visibility);

    if (visibilityModifier_) {
        surfaceNode_->RemoveModifier(visibilityModifier_);
    }
    auto modifier = std::make_shared<Rosen::ModifierNG::RSVisibilityModifier>();
    modifier->SetVisible(visibility);
    surfaceNode_->AddModifier(modifier);
    visibilityModifier_ = modifier;
}

void SurfaceControl::SetZOrder(int32_t zOrder)
{
    CHECK_NULL_POINTER(surfaceNode_);
    auto parent = surfaceNode_->GetParent();
    if (parent == nullptr) {
        WVLOG_E("DelegateTag parent is nullptr, set zOrder failed");
        return;
    }
    if (zOrder_ == zOrder) {
        return;
    }
    WVLOG_I("DelegateTag update zOrder: %{public}d", zOrder);
    RS_TRACE_NAME_FMT("SurfaceControl:%s, node:[name: %s, id: %" PRIu64 "], zOrder=%d",
        __func__, surfaceNode_->GetName().c_str(), surfaceNode_->GetId(), zOrder);
    zOrder_ = zOrder;
    parent->MoveChild(surfaceNode_, zOrder);
}

void SurfaceControl::SetBuffer(sptr<SurfaceBuffer> buffer, UniqueFd fenceFd, const BufferReleaseCallback& callback)
{
    CHECK_NULL_POINTER(surfaceNode_);
    CHECK_NULL_POINTER(buffer);
    RS_TRACE_NAME_FMT("SurfaceControl:%s, node:[name: %s, id: %" PRIu64 "], bufferSeqNum=%u",
        __func__, surfaceNode_->GetName().c_str(), surfaceNode_->GetId(), buffer->GetSeqNum());
    surfaceNode_->SetBuffer(std::move(buffer), std::move(fenceFd), callback);
}

void SurfaceControl::SetSrcRect(float x, float y, float w, float h)
{
    CHECK_NULL_POINTER(surfaceNode_);
    RS_TRACE_NAME_FMT("SurfaceControl:%s, node:[name: %s, id: %" PRIu64 "], SrcRect[x:%.2f, y:%.2f, w:%.2f, h:%.2f]",
        __func__, surfaceNode_->GetName().c_str(), surfaceNode_->GetId(), x, y, w, h);
    surfaceNode_->SetDelegateSrcRect(x, y, w, h);
}

void SurfaceControl::SetBoundsInner(float x, float y, float w, float h, bool isRotate)
{
    CHECK_NULL_POINTER(surfaceNode_);
    if (isFirstSetBounds_ || !isRotate) {
        isFirstSetBounds_ = false;
        if (boundsModifier_) {
            surfaceNode_->RemoveModifier(boundsModifier_);
        }
        auto modifier = std::make_shared<Rosen::ModifierNG::RSBoundsModifier>();
        modifier->SetBounds({x, y, w, h});
        surfaceNode_->AddModifier(modifier);
        boundsModifier_ = modifier;
    } else {
        if (boundsModifier_) {
            surfaceNode_->RemoveModifier(boundsModifier_);
        }
    }
    surfaceNode_->SetBounds(x, y, w, h);
}

void SurfaceControl::SetDisplayRect(float x, float y, float w, float h, bool isRotate)
{
    CHECK_NULL_POINTER(surfaceNode_);
    RS_TRACE_NAME_FMT("SurfaceControl:%s, node:[name: %s, id: %" PRIu64 "], rect[x:%.2f, y:%.2f, w:%.2f, h:%.2f]",
        __func__, surfaceNode_->GetName().c_str(), surfaceNode_->GetId(), x, y, w, h);
    SetBoundsInner(x, y, w, h, isRotate);
    surfaceNode_->SetDelegateDstRect(x, y, w, h);
}

bool SurfaceControl::GetStagedBounds(SurfaceRect& rect) const
{
    if (surfaceNode_ == nullptr) {
        return false;
    }
    auto bounds = surfaceNode_->GetStagingProperties().GetBounds();
    rect.x = bounds.x_;
    rect.y = bounds.y_;
    rect.w = bounds.z_;
    rect.h = bounds.w_;
    if (rect.w <= 0.0f || rect.h <= 0.0f) {
        WVLOG_E("DelegateTag get staged bounds failed, name=%{public}s", surfaceNode_->GetName().c_str());
        return false;
    }
    return true;
}

std::string SurfaceControl::GetName() const
{
    return surfaceNode_ ? surfaceNode_->GetName() : std::string();
}

void SurfaceControl::SetBounds(float x, float y, float w, float h, bool isRotate)
{
    CHECK_NULL_POINTER(surfaceNode_);
    if (surfaceNode_->GetName().find("delegate_container") == std::string::npos) {
        RS_TRACE_NAME_FMT("Skip SetBounds: name: %s", surfaceNode_->GetName().c_str());
        return;
    }
    if (w <= 0.0f || h <= 0.0f) {
        WVLOG_E("Invalid bounds, x: %.2f, y: %.2f, w: %.2f, h: %.2f", x, y, w, h);
        return;
    }
    RS_TRACE_NAME_FMT("SurfaceControl:%s, node:[name: %s, id: %" PRIu64 "], bounds[x:%.2f, y:%.2f, w:%.2f, h:%.2f]",
        __func__, surfaceNode_->GetName().c_str(), surfaceNode_->GetId(), x, y, w, h);
    SetBoundsInner(x, y, w, h, isRotate);
    surfaceNode_->SetDelegateDstRect(x, y, w, h);
}

void SurfaceControl::SetPivot(float x, float y)
{
    CHECK_NULL_POINTER(surfaceNode_);
    RS_TRACE_NAME_FMT("SurfaceControl:%s, node:[name: %s, id: %" PRIu64 "], pivot=[x:%.2f, y:%.2f]",
        __func__, surfaceNode_->GetName().c_str(), surfaceNode_->GetId(), x, y);
    surfaceNode_->SetPivot(x, y);

    if (pivotModifier_) {
        surfaceNode_->RemoveModifier(pivotModifier_);
    }
    auto modifier = std::make_shared<Rosen::ModifierNG::RSTransformModifier>();
    modifier->SetPivot({x, y});
    surfaceNode_->AddModifier(modifier);
    pivotModifier_ = modifier;
}

void SurfaceControl::SetBufferTransform(GraphicTransformType transform)
{
    CHECK_NULL_POINTER(surfaceNode_);
    RS_TRACE_NAME_FMT("SurfaceControl:%s, node:[name: %s, id: %" PRIu64 "], transform=%d",
        __func__, surfaceNode_->GetName().c_str(), surfaceNode_->GetId(), static_cast<int32_t>(transform));
    surfaceNode_->SetBufferTransform(transform);
}

void SurfaceControl::SetDamageRegion(std::vector<Rect> rects)
{
    CHECK_NULL_POINTER(surfaceNode_);
    surfaceNode_->SetDamageRegion(rects);
}

void SurfaceControl::SetBufferAlpha(float alpha)
{
    CHECK_NULL_POINTER(surfaceNode_);
    if (alpha < 0.0f) {
        WVLOG_E("Invalid alpha: %.2f", alpha);
        return;
    }
    RS_TRACE_NAME_FMT("SurfaceControl:%s, node:[name: %s, id: %" PRIu64 "], alpha=%.2f",
        __func__, surfaceNode_->GetName().c_str(), surfaceNode_->GetId(), alpha);
    surfaceNode_->SetAlpha(alpha);

    if (bufferAlphaModifier_) {
        surfaceNode_->RemoveModifier(bufferAlphaModifier_);
    }
    auto modifier = std::make_shared<Rosen::ModifierNG::RSAlphaModifier>();
    modifier->SetAlpha(alpha);
    surfaceNode_->AddModifier(modifier);
    bufferAlphaModifier_ = modifier;
}

void SurfaceControl::SetBackgroundColor(float red, float green, float blue, float alpha)
{
    CHECK_NULL_POINTER(surfaceNode_);
    RS_TRACE_NAME_FMT("SurfaceControl::SetBackgroundColor: [r:%f, g:%f, b:%f, a:%f], nodeId=%llu",
        red, green, blue, alpha, surfaceNode_->GetId());
    surfaceNode_->SetBackgroundColor(ToARGB(red, green, blue, alpha));
}

void SurfaceControl::SetHardwareEnableHint(bool enable)
{
    CHECK_NULL_POINTER(surfaceNode_);
    RS_TRACE_NAME_FMT("SurfaceControl:%s, node:[name: %s, id: %" PRIu64 "], enable=%d",
        __func__, surfaceNode_->GetName().c_str(), surfaceNode_->GetId(), enable);
    surfaceNode_->SetHardwareEnableHint(enable);
}

bool SurfaceControl::IsRootSurface() const
{
    return isRootSurface_;
}

void SurfaceControl::ClearBufferQueueCache(bool cleanAll)
{
    WVLOG_I("SurfaceControl::ClearBufferQueueCache: %{public}d", cleanAll);
    CHECK_NULL_POINTER(surfaceNode_);
    RS_TRACE_NAME_FMT("SurfaceControl:%s, node:[name: %s, id: %" PRIu64 "], cleanAll=%d",
        __func__, surfaceNode_->GetName().c_str(), surfaceNode_->GetId(), cleanAll);
    surfaceNode_->CleanBuffer(cleanAll);
}

void SurfaceControl::AddDelegateContainerNodeOnClient(uint64_t parentNodeId,
    const std::shared_ptr<Rosen::RSSurfaceNode>& surfaceNode)
{
    if (parentNodeId == 0) {
        WVLOG_E("DelegateTag parentNodeId invalid");
        return;
    }

    if (surfaceNode == nullptr) {
        WVLOG_E("DelegateTag surfaceNode is nullptr");
        return;
    }

    auto parentNode = WebDelegateSurfaceRegistry::Instance().GetSurfaceRsNode(parentNodeId);
    if (!parentNode) {
        WVLOG_E("DelegateTag get parentNode failed, id=[%{public}" PRIu64 "]", parentNodeId);
        return;
    }
    auto rsUIContext = parentNode->GetRSUIContext();
    if (rsUIContext == nullptr) {
        WVLOG_E("DelegateTag rsUIContext is nullptr");
        return;
    }
    ScopedTransaction scopedTransaction(rsUIContext, true);

    parentNode->OHOS::Rosen::RSNode::AddChild(surfaceNode, -1);
    {
        std::lock_guard<std::mutex> lock(g_delegateContainerNodeMutex);
        delegateContainerNodeMap_[parentNodeId] = surfaceNode;
    }

    RS_TRACE_NAME_FMT("Add delegate container node success");
    WVLOG_I("DelegateTag add rosenWebId: %{public}" PRIu64 ", containerNodeId: %{public}" PRIu64 "",
        parentNodeId, surfaceNode->GetId());
}

void SurfaceControl::RemoveDelegateContainerNodeOnClient(uint64_t parentNodeId)
{
    if (parentNodeId == 0) {
        WVLOG_E("DelegateTag parentNodeId invalid");
        return;
    }

    auto parentNode = WebDelegateSurfaceRegistry::Instance().GetSurfaceRsNode(parentNodeId);
    if (!parentNode) {
        WVLOG_E("DelegateTag get parentNode failed, id=[%{public}" PRIu64 "]", parentNodeId);
        return;
    }
    auto rsUIContext = parentNode->GetRSUIContext();
    if (rsUIContext == nullptr) {
        WVLOG_E("DelegateDebug rsUIContext is nullptr");
        return;
    }
    ScopedTransaction scopedTransaction(rsUIContext, true);

    std::shared_ptr<Rosen::RSSurfaceNode> containerNode;
    {
        std::lock_guard<std::mutex> lock(g_delegateContainerNodeMutex);
        auto iter = delegateContainerNodeMap_.find(parentNodeId);
        if (iter != delegateContainerNodeMap_.end()) {
            containerNode = std::move(iter->second);
            delegateContainerNodeMap_.erase(iter);
        }
    }

    if (containerNode) {
        WVLOG_I("DelegateTag remove rosenWebId: %{public}" PRIu64 ", containerNodeId: %{public}" PRIu64,
            parentNodeId, containerNode->GetId());
        parentNode->RemoveChild(containerNode);
    }
}

RSSurfaceNodeReleaseBufferWorker::RSSurfaceNodeReleaseBufferWorker(OHOS::sptr<OHOS::IRemoteObject> connectToRender)
{
    RS_TRACE_NAME("RSSurfaceNodeReleaseBufferWorker::RSSurfaceNodeReleaseBufferWorker");
    connectToRender_ = connectToRender;
    RegisterReleaseBufferListener();
}

RSSurfaceNodeReleaseBufferWorker::~RSSurfaceNodeReleaseBufferWorker()
{
    RS_TRACE_NAME("RSSurfaceNodeReleaseBufferWorker::~RSSurfaceNodeReleaseBufferWorker");
    UnRegisterReleaseBufferListener();
}

std::shared_ptr<RSSurfaceNodeReleaseBufferWorker> RSSurfaceNodeReleaseBufferWorker::GetInstance()
{
    static std::shared_ptr<RSSurfaceNodeReleaseBufferWorker> instance =
        std::make_shared<RSSurfaceNodeReleaseBufferWorker>(SurfaceControl::GetConnectToRenderObject());
    return instance;
}

void RSSurfaceNodeReleaseBufferWorker::RegisterNode(std::shared_ptr<Rosen::RSSurfaceNode> nodePtr)
{
    if (!nodePtr) {
        return;
    }

    std::lock_guard<std::mutex> lock(mutex);
    NodeId id = nodePtr->GetId();
    auto [itr, inserted] = surfaceNodeMap_.emplace(id, Rosen::RSSurfaceNode::WeakPtr(nodePtr));
    if (!inserted) {
        return;
    }
    RS_TRACE_NAME_FMT("RegisterNode surfaceNodeMap_ size=%u, id=%llu", surfaceNodeMap_.size(), id);
}

void RSSurfaceNodeReleaseBufferWorker::UnRegisterNode(std::shared_ptr<Rosen::RSSurfaceNode> nodePtr)
{
    if (!nodePtr) {
        return;
    }

    std::lock_guard<std::mutex> lock(mutex);
    NodeId id = nodePtr->GetId();
    size_t erasedCount = surfaceNodeMap_.erase(id);
    bool findit = (erasedCount > 0);
    RS_TRACE_NAME_FMT("UnregisterNode surfaceNodeMap_ size=%u, findit=%d, nodeId=%llu",
        surfaceNodeMap_.size(), findit, id);
}

std::shared_ptr<Rosen::RSSurfaceNode> RSSurfaceNodeReleaseBufferWorker::LocalGetNodeById(NodeId id)
{
    std::lock_guard<std::mutex> lock(mutex);
    RS_TRACE_NAME_FMT("find surfaceNodeMap_ size=%u", surfaceNodeMap_.size());
    auto itr = surfaceNodeMap_.find(id);
    if (itr != surfaceNodeMap_.end()) {
        return itr->second.lock();
    }
    return nullptr;
}

void RSSurfaceNodeReleaseBufferWorker::OnReleaseBufferCallback(std::queue<OnCompletedRet> queue)
{
    auto instance = GetInstance();
    if (instance == nullptr) {
        return;
    }

    while (queue.size() != 0) {
        OnCompletedRet ret = queue.front();
        std::shared_ptr<Rosen::RSSurfaceNode> node = instance->LocalGetNodeById(ret.nodeId);
        RS_TRACE_NAME_FMT("OnReleaseBufferCallback hasNode=%d nodeId=%llu clientPid=%d bufferSeqNum=%u",
            node != nullptr, ret.nodeId, ret.clientPid, ret.bufferSeqNum);
        if (node) {
            node->ReleaseBuffer(ret.bufferSeqNum, ret.releaseFence);
        }
        queue.pop();
    }
}

void RSSurfaceNodeReleaseBufferWorker::RegisterReleaseBufferListener()
{
    auto& listener = SurfaceNodeBufferReleaseListener::GetInstance();
    listener.SetConnectToRender(connectToRender_);
    listener.RegisterReleaseBufferCallBack(OnReleaseBufferCallback);
}

void RSSurfaceNodeReleaseBufferWorker::UnRegisterReleaseBufferListener()
{
    SurfaceNodeBufferReleaseListener::GetInstance().UnRegisterReleaseBufferCallBack();
}
} // namespace NWeb
} // namespace OHOS
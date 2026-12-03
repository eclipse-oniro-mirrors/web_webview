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

#include "surface_transaction.h"
#include "aafwk_browser_client_adapter_impl.h"
#include <algorithm>
#include <charconv>
#include <optional>
#include <utility>
#include <unique_fd.h>
#include "parameters.h"
#include "transaction/rs_transaction.h"
#include "surface_buffer.h"
#include "interface/oh_surface_control.h"
#include "rs_trace.h"
#include "nweb_log.h"
#include "surface_transaction_helper.h"
#include "common/rs_optional_trace.h"
#include "surface/window.h"
#include "native_window.h"

using namespace OHOS::Rosen;

namespace OHOS {
namespace NWeb {
const std::string DELEGATE_CONNECT_TO_RENDER = "delegate_connect_to_render";
const std::string DELEGATE_NODE_ID = "delegate_node_id";

void SurfaceTransaction::OnCompleteCallBack(uint64_t timestamp, uint64_t srcId, std::queue<uint64_t> seqNums)
{
    RS_TRACE_NAME_FMT("SurfaceTransaction::OnCompleteCallBack, timestamp=%llu, srcId=%llu, seqNums size=%u",
        timestamp, srcId, seqNums.size());

    while (!seqNums.empty()) {
        uint64_t seqNum = seqNums.front();
        seqNums.pop();
        auto cb = SurfaceTransactionCallBackHelper::GetInstance().GetCallBack(srcId, seqNum);
        if (!cb) {
            RS_OPTIONAL_TRACE_NAME_FMT("error: not find callback:srcId=%llu, seqNum=%llu", srcId, seqNum);
            WVLOG_E("DelegateTag: OnCompleteCallback fail, not find callback, srcId=%" PRIu64
                ", seqNum=%" PRIu64, srcId, seqNum);
            continue;
        }
        cb(timestamp);
        RS_OPTIONAL_TRACE_NAME_FMT("find callback srcId=%llu, seqNum=%llu", srcId, seqNum);
    }

    SurfaceTransactionCallBackHelper::GetInstance().DfxInfo();
}

SurfaceTransaction::SurfaceTransaction(OHNativeWindow* nativeWindow)
{
    if (nativeWindow == nullptr || nativeWindow->surface == nullptr) {
        WVLOG_E("DelegateTag: window or surface is nullptr");
        return;
    }

    auto parseUint64 = [](std::string_view str, uint64_t& outVal) -> bool {
        auto [ptr, ec] = std::from_chars(str.data(), str.data() + str.size(), outVal);
        return (ec == std::errc{}) && (ptr == str.data() + str.size());
    };

    const auto& surface = nativeWindow->surface;
    std::string fetchedRSHandle = surface->GetUserData(DELEGATE_CONNECT_TO_RENDER);
    uint64_t handle = 0;
    if (fetchedRSHandle.empty() || !parseUint64(fetchedRSHandle, handle)) {
        WVLOG_E("DelegateTag invalid rs handle string: %{public}s", fetchedRSHandle.c_str());
        return;
    }

    sptr<IRemoteObject> rsHandle(reinterpret_cast<IRemoteObject*>(handle));
    if (rsHandle == nullptr) {
        WVLOG_E("DelegateTag: rsHandle is nullptr");
        return;
    }
    SurfaceControl::SetConnectToRenderObject(rsHandle);
    WVLOG_I("SurfaceTransaction set rsHandle success");

    rsUIDirector_ = OHOS::Rosen::RSUIDirector::Create(rsHandle);
    uiContext_ = rsUIDirector_ ? rsUIDirector_->GetRSUIContext() : nullptr;
    if (uiContext_ == nullptr) {
        WVLOG_E("DelegateTag: SurfaceTransaction uiContext_ is nullptr");
    }

    uint64_t nodeId = 0;
    std::string fetchedNodeId = surface->GetUserData(DELEGATE_NODE_ID);
    if (!fetchedNodeId.empty()) {
        if (parseUint64(fetchedNodeId, nodeId) && nodeId != 0) {
            rosenWebId_ = nodeId;
        } else {
            WVLOG_E("DelegateTag Failed to parse node id from string: %s", fetchedNodeId.c_str());
        }
    }

    listener_ = sptr<SurfaceTransactionListener>::MakeSptr(rsHandle);
    if (listener_) {
        listener_->RegisterCommandCompleteCallBack(SurfaceTransaction::OnCompleteCallBack);
    } else {
        WVLOG_E("DelegateTag: create SurfaceTransactionListener fail");
    }
}

SurfaceTransaction::~SurfaceTransaction()
{
    RS_TRACE_NAME_FMT("SurfaceTransaction::~SurfaceTransaction()");
    if (listener_) {
        SurfaceTransactionCallBackHelper::GetInstance().UnRegisterCallBack(listener_->GetUniqueId());
        listener_->UnRegisterCommandCompleteCallBack();
        listener_ = nullptr;
    }
}

void SurfaceTransaction::Commit()
{
    RS_TRACE_NAME_FMT("transactionCommands_ size:%u bufferCommands_ size:%u, uiContext:%d",
        transactionCommands_.size(), bufferCommands_.size(), uiContext_ != nullptr);
    if (!uiContext_) {
        WVLOG_E("DelegateTag: SurfaceTransaction::Commit fail, uiContext_ is invalid");
        return;
    }

    ScopedTransaction scopedTransaction(uiContext_, IsInProcess());
    if (listener_) {
        uint64_t seqNum = 0;
        std::unique_ptr<OHOS::Rosen::RSCommand> cmd = listener_->GetCommand(seqNum);
        if (cmd) {
            scopedTransaction.AddCommand(std::move(cmd));
            SurfaceTransactionCallBackHelper::GetInstance().RegisterCallBack(
                listener_->GetUniqueId(), seqNum, onCompleteCallback_);
        } else {
            WVLOG_E("DelegateTag: GetCommand fail");
        }
    } else {
        WVLOG_E("DelegateTag: SurfaceTransaction:: Commit err, listener is nullptr");
    }

    for (auto& command : transactionCommands_) {
        command();
    }
    transactionCommands_.clear();
    if (GetRotationTransaction() && IsRotationChanging()) {
        StretchVideoSurfacesBeforeAnimation();
        isRotate_ = true;
    } else {
        for (auto& command : boundsChangeCommands_) {
            command(false);
        }
        boundsChangeCommands_.clear();
    }

    for (auto& command : bufferCommands_) {
        command();
    }
    bufferCommands_.clear();
}

void SurfaceTransaction::RunRotationAnimation()
{
    std::shared_ptr<Rosen::RSTransaction> rotationTransaction = TakeRotationTransaction();
    if (!rotationTransaction) {
        return;
    }

    if (!uiContext_) {
        WVLOG_E("DelegateTag RunRotationAnimation uiContext_ is nullptr");
        return;
    }
    WVLOG_I("DelegateTag RunRotationAnimation id: %{public}" PRIu64, rosenWebId_);
    RS_TRACE_NAME_FMT("SurfaceTransaction::RunRotationAnimation rosenWebId: %llu", rosenWebId_);
    rotationTransaction->SetTransactionHandler(uiContext_->GetRSTransaction());
    rotationTransaction->Begin();
    RSAnimationTimingProtocol protocol;
    protocol.SetDuration(600); // 600ms animation time
    // animation curve: cubic [0.2, 0.0, 0.2, 1.0]
    auto curve = RSAnimationTimingCurve::CreateCubicCurve(0.2, 0.0, 0.2, 1.0);
    Rosen::RSNode::OpenImplicitAnimation(uiContext_, protocol, curve);
    for (auto& command : boundsChangeCommands_) {
        command(true);
    }
    boundsChangeCommands_.clear();
    Rosen::RSNode::CloseImplicitAnimation(uiContext_);
    rotationTransaction->Commit();

    containerBounds_ = SurfaceRectRecord {};
    childBounds_ = SurfaceRectRecord {};
    childVideoBounds_ = SurfaceRectRecord {};
}

SurfaceTransaction::SurfaceRectRecord* SurfaceTransaction::GetRectRecord(const std::string& name)
{
    if (name.find("container") != std::string::npos) {
        return &containerBounds_;
    }
    if (name.find("video") != std::string::npos) {
        return &childVideoBounds_;
    }
    return &childBounds_;
}

bool SurfaceTransaction::IsRotationChanging() const
{
    auto container = containerBounds_.surface.promote();
    if (!containerBounds_.valid || !container) {
        return false;
    }
    SurfaceRect staged;
    if (!container->GetStagedBounds(staged)) {
        return false;
    }
    const SurfaceRect& target = containerBounds_.rect;
    bool landscapeToPortrait = (staged.w > staged.h) && (target.h > target.w);
    bool portraitToLandscape = (staged.h > staged.w) && (target.w > target.h);
    return landscapeToPortrait || portraitToLandscape;
}

void SurfaceTransaction::StretchVideoSurfacesBeforeAnimation()
{
    if (!childBounds_.valid || !childVideoBounds_.valid) {
        return;
    }
    const SurfaceRect& uiTarget = childBounds_.rect;
    const SurfaceRect& videoTarget = childVideoBounds_.rect;
    if (uiTarget.w <= 0.0f || uiTarget.h <= 0.0f ||
        videoTarget.w <= 0.0f || videoTarget.h <= 0.0f) {
        WVLOG_E("DelegateTag invalid rect, ui[w:%{public}.2f h:%{public}.2f], video[w:%{public}.2f h:%{public}.2f]",
            uiTarget.w, uiTarget.h, videoTarget.w, videoTarget.h);
        return;
    }
    auto reference = childBounds_.surface.promote();
    auto videoSurface = childVideoBounds_.surface.promote();
    if (!reference || !videoSurface) {
        return;
    }

    SurfaceRect uiRect;
    if (!reference->GetStagedBounds(uiRect)) {
        return;
    }

    float newW = (videoTarget.w / uiTarget.w) * uiRect.w;
    float newH = (videoTarget.h / uiTarget.h) * uiRect.h;
    float newX = (videoTarget.x / uiTarget.w) * uiRect.w;
    float newY = (videoTarget.y / uiTarget.h) * uiRect.h;
    videoSurface->SetDisplayRect(newX, newY, newW, newH, false);
    WVLOG_I("DelegateTag stretch video: name=%{public}s to[%{public}.2f %{public}.2f %{public}.2f %{public}.2f]",
        videoSurface->GetName().c_str(), newX, newY, newW, newH);
}

void SurfaceTransaction::SetOnComplete(const OnCompleteCallback& callback)
{
    onCompleteCallback_ = callback;
}

void SurfaceTransaction::Reparent(SurfaceControl* surfaceControl, SurfaceControl* newParent)
{
    if (!surfaceControl) {
        WVLOG_E("surfaceControl is nullptr");
        return;
    }

    if (surfaceControl->IsRootSurface()) {
        AafwkBrowserClientAdapterImpl::GetInstance().UpdateDelegateContainerNode(
            surfaceControl->GetRosenWebNodeId(), nullptr, false);
        return;
    }

    transactionCommands_.push_back(
        [surface = sptr<SurfaceControl>(surfaceControl), parent = sptr<SurfaceControl>(newParent)] {
            if (surface) {
                surface->SetParent(parent.GetRefPtr());
            }
        });
}

void SurfaceTransaction::SetVisibility(SurfaceControl* surfaceControl, bool visibility)
{
    if (!surfaceControl) {
        WVLOG_E("surfaceControl is nullptr");
        return;
    }
    transactionCommands_.push_back([surface = sptr<SurfaceControl>(surfaceControl), visibility] {
        if (surface) {
            surface->SetVisibility(visibility);
        }
    });
}

void SurfaceTransaction::SetZOrder(SurfaceControl* surfaceControl, int32_t zOrder)
{
    if (!surfaceControl) {
        WVLOG_E("surfaceControl is nullptr");
        return;
    }
    transactionCommands_.push_back([surface = sptr<SurfaceControl>(surfaceControl), zOrder] {
        if (surface) {
            surface->SetZOrder(zOrder);
        }
    });
}

void SurfaceTransaction::SetBuffer(
    SurfaceControl* surfaceControl, SurfaceBuffer* buffer, int acquireFenceFd, const BufferReleaseCallback& callback)
{
    if (!surfaceControl) {
        WVLOG_E("surfaceControl is nullptr");
        return;
    }
    bufferCommands_.push_back(
        [surface = surfaceControl, surfaceBuffer = sptr<SurfaceBuffer>(buffer), acquireFenceFd, callback] {
            if (surface) {
                surface->SetBuffer(std::move(surfaceBuffer), UniqueFd(acquireFenceFd), callback);
            }
        });
}

void SurfaceTransaction::SetBounds(SurfaceControl* surfaceControl, float x, float y, float w, float h)
{
    if (!surfaceControl) {
        WVLOG_E("DelegateTag surfaceControl is nullptr");
        return;
    }
    auto* record = GetRectRecord(surfaceControl->GetName());
    record->surface = wptr<SurfaceControl>(surfaceControl);
    record->rect = { x, y, w, h };
    record->valid = true;

    RS_TRACE_NAME_FMT("SurfaceTransaction::SetBounds, [x:%.2f, y:%.2f, w:%.2f, h:%.2f]", x, y, w, h);
    boundsChangeCommands_.push_back([surface = sptr<SurfaceControl>(surfaceControl), x, y, w, h](bool isRotate) {
        if (surface) {
            surface->SetBounds(x, y, w, h, isRotate);
        }
    });
}

void SurfaceTransaction::SetPivot(SurfaceControl* surfaceControl, float x, float y)
{
    if (!surfaceControl) {
        WVLOG_E("surfaceControl is nullptr");
        return;
    }
    transactionCommands_.push_back([surface = sptr<SurfaceControl>(surfaceControl), x, y] {
        if (surface) {
            surface->SetPivot(x, y);
        }
    });
}

void SurfaceTransaction::SetBufferTransform(SurfaceControl* surfaceControl, GraphicTransformType transform)
{
    if (!surfaceControl) {
        WVLOG_E("surfaceControl is nullptr");
        return;
    }
    transactionCommands_.push_back([surface = surfaceControl, transform] {
        if (surface) {
            surface->SetBufferTransform(transform);
        }
    });
}

void SurfaceTransaction::SetDamageRegion(SurfaceControl* surfaceControl, const OH_Rect* rects, uint32_t count)
{
    static_assert(sizeof(Rect) == sizeof(OH_Rect), "Rect and OH_Rect sizes must be synchronized.");
    if (!surfaceControl) {
        WVLOG_E("surfaceControl is nullptr");
        return;
    }

    if (!rects) {
        WVLOG_E("rects is nullptr");
        return;
    }

    std::vector<Rect> damageRects;
    if (count > 0) {
        damageRects.resize(count);
        size_t totalSize = sizeof(Rect) * count;
        if (memcpy_s(damageRects.data(), totalSize, rects, totalSize) != EOK) {
            WVLOG_E("memcpy_s fail");
            return;
        }
    }
    transactionCommands_.push_back([surface = sptr<SurfaceControl>(surfaceControl),
                                    damageRects = std::move(damageRects)]() mutable {
        if (surface) {
            surface->SetDamageRegion(std::move(damageRects));
        }
    });
}

void SurfaceTransaction::SetBufferAlpha(SurfaceControl* surfaceControl, float alpha)
{
    if (!surfaceControl) {
        WVLOG_E("surfaceControl is nullptr");
        return;
    }
    transactionCommands_.push_back([surface = sptr<SurfaceControl>(surfaceControl), alpha] {
        if (surface) {
            surface->SetBufferAlpha(alpha);
        }
    });
}

void SurfaceTransaction::SetBackgroundColor(
    SurfaceControl* surfaceControl, float red, float green, float blue, float alpha)
{
    if (!surfaceControl) {
        WVLOG_E("surfaceControl is nullptr");
        return;
    }
    transactionCommands_.push_back([surface = sptr<SurfaceControl>(surfaceControl), red, green, blue, alpha] {
        if (surface) {
            surface->SetBackgroundColor(red, green, blue, alpha);
        }
    });
}

void SurfaceTransaction::SetHardwareEnableHint(SurfaceControl* surfaceControl, bool enable)
{
    if (!surfaceControl) {
        WVLOG_E("surfaceControl is nullptr");
        return;
    }
    transactionCommands_.push_back([surface = sptr<SurfaceControl>(surfaceControl), enable] {
        if (surface) {
            surface->SetHardwareEnableHint(enable);
        }
    });
}

void SurfaceTransaction::SetSrcRect(SurfaceControl* surfaceControl, float x, float y, float w, float h)
{
    if (!surfaceControl) {
        WVLOG_E("surfaceControl is nullptr");
        return;
    }
    RS_TRACE_NAME_FMT("SurfaceTransaction::SetSrcRect, [x:%.2f, y:%.2f, w:%.2f, h:%.2f]", x, y, w, h);
    transactionCommands_.push_back([surface = sptr<SurfaceControl>(surfaceControl), x, y, w, h] {
        if (surface) {
            surface->SetSrcRect(x, y, w, h);
        }
    });
}

void SurfaceTransaction::SetDisplayRect(SurfaceControl* surfaceControl, float x, float y, float w, float h)
{
    if (!surfaceControl) {
        WVLOG_E("surfaceControl is nullptr");
        return;
    }
    auto* record = GetRectRecord(surfaceControl->GetName());
    record->surface = wptr<SurfaceControl>(surfaceControl);
    record->rect = { x, y, w, h };
    record->valid = true;

    RS_TRACE_NAME_FMT("SurfaceTransaction::SetDisplayRect, [x:%.2f, y:%.2f, w:%.2f, h:%.2f]", x, y, w, h);
    boundsChangeCommands_.push_back([surface = sptr<SurfaceControl>(surfaceControl), x, y, w, h](bool isRotate) {
        if (surface) {
            surface->SetDisplayRect(x, y, w, h, isRotate);
        }
    });
}

void SurfaceTransaction::ClearBufferQueueCache(SurfaceControl* surfaceControl, bool cleanAll)
{
    if (!surfaceControl) {
        WVLOG_E("surfaceControl is nullptr");
        return;
    }
    RS_TRACE_NAME_FMT("SurfaceTransaction::ClearBufferQueueCache");
    surfaceControl->ClearBufferQueueCache(cleanAll);
}

std::shared_ptr<OHOS::Rosen::RSUIContext> SurfaceTransaction::GetRSUIContext()
{
    return uiContext_;
}

bool SurfaceTransaction::IsInProcess()
{
    return inProcess_;
}

void SurfaceTransaction::SetInProcess(bool inProcess)
{
    inProcess_ = inProcess;
}

void SurfaceTransaction::SetRotationTransaction(const std::shared_ptr<Rosen::RSTransaction>& rsTransaction)
{
    std::lock_guard<std::mutex> lock(rotationTransactionMutex_);
    rotationTransaction_ = rsTransaction;
}

std::shared_ptr<Rosen::RSTransaction> SurfaceTransaction::GetRotationTransaction() const
{
    std::lock_guard<std::mutex> lock(rotationTransactionMutex_);
    return rotationTransaction_;
}

std::shared_ptr<Rosen::RSTransaction> SurfaceTransaction::TakeRotationTransaction()
{
    std::lock_guard<std::mutex> lock(rotationTransactionMutex_);
    if (!isRotate_ || !rotationTransaction_) {
        return nullptr;
    }
    isRotate_ = false;
    return std::move(rotationTransaction_);
}

} // namespace NWeb
} // namespace OHOS

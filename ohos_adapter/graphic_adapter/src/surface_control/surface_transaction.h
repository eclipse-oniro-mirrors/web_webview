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

#ifndef SURFACE_CONTROL_SURFACE_TRANSACTION_H_
#define SURFACE_CONTROL_SURFACE_TRANSACTION_H_

#include <functional>
#include <mutex>
#include <set>
#include <utility>
#include <vector>

#include "common/rs_common_def.h"
#include "feature/delegate_composite/rs_delegate_composite_listener.h"
#include "ipc_callbacks/rs_delegate_composite_callback.h"
#include "surface_control.h"
#include "ui/rs_ui_context_manager.h"

namespace OHOS {
namespace Rosen {
class RSTransaction;
}
namespace NWeb {
struct OH_Rect;

class RSC_EXPORT SurfaceTransactionStats {
public:
    SurfaceTransactionStats() = default;
    ~SurfaceTransactionStats() = default;

private:
    SurfaceTransactionStats(const SurfaceTransactionStats&) = delete;
    SurfaceTransactionStats& operator=(const SurfaceTransactionStats&) = delete;
    SurfaceTransactionStats(SurfaceTransactionStats&&) = delete;
    SurfaceTransactionStats& operator=(SurfaceTransactionStats&&) = delete;
};

class ScopedTransaction {
public:
    explicit ScopedTransaction(const std::shared_ptr<OHOS::Rosen::RSUIContext>& uiContext, bool isClient)
        : transactionHandler_(uiContext ? uiContext->GetRSTransaction() : nullptr),
          isClient_(isClient)
    {
        if (!transactionHandler_) {
            RS_TRACE_NAME("ScopedTransaction init fail, transactionHandler_ is nullptr");
        }

        if (transactionHandler_ && isClient_) {
            transactionHandler_->Begin();
        }
    }

    ~ScopedTransaction()
    {
        if (!transactionHandler_) {
            RS_TRACE_NAME("~ScopedTransaction, transactionHandler_ is nullptr");
            return;
        }

        if (isClient_) {
            transactionHandler_->Commit();
        } else {
            transactionHandler_->FlushImplicitTransaction();
        }
        RS_TRACE_NAME("~ScopedTransaction commit success");
    }

    void AddCommand(std::unique_ptr<OHOS::Rosen::RSCommand> cmd)
    {
        if (transactionHandler_) {
            transactionHandler_->AddCommand(cmd, true);
        } else {
            RS_TRACE_NAME("ScopedTransaction AddCommand fail, transactionHandler_ is nullptr");
        }
    }

    ScopedTransaction(const ScopedTransaction&) = delete;
    ScopedTransaction& operator=(const ScopedTransaction&) = delete;
private:
    std::shared_ptr<OHOS::Rosen::RSTransactionHandler> transactionHandler_ = nullptr;
    bool isClient_ = false;
};

class RSC_EXPORT SurfaceTransaction {
public:
    using OnCompleteCallback = std::function<void(uint64_t timestamp)>;
    using BufferReleaseCallback = SurfaceControl::BufferReleaseCallback;

    SurfaceTransaction(OHNativeWindow* nativeWindow);
    ~SurfaceTransaction();

    void Commit();
    void SetOnComplete(const OnCompleteCallback& callback);
    void Reparent(SurfaceControl* surfaceControl, SurfaceControl* newParent);
    void SetVisibility(SurfaceControl* surfaceControl, bool visibility);
    void SetZOrder(SurfaceControl* surfaceControl, int32_t zOrder);
    void SetBuffer(SurfaceControl* surfaceControl, SurfaceBuffer* buffer, int acquireFenceFd,
        const BufferReleaseCallback& callback);
    void SetBounds(SurfaceControl* surfaceControl, float x, float y, float w, float h);
    void SetPivot(SurfaceControl* surfaceControl, float x, float y);
    void SetBufferTransform(SurfaceControl* surfaceControl, GraphicTransformType transform);
    void SetDamageRegion(SurfaceControl* surfaceControl, const OH_Rect* rects, uint32_t count);
    void SetBufferAlpha(SurfaceControl* surfaceControl, float alpha);
    void SetBackgroundColor(SurfaceControl* surfaceControl, float red, float green, float blue, float alpha);
    void SetHardwareEnableHint(SurfaceControl* surfaceControl, bool enable);
    void SetSrcRect(SurfaceControl* surfaceControl, float x, float y, float w, float h);
    void SetDisplayRect(SurfaceControl* surfaceControl, float x, float y, float w, float h);
    void ClearBufferQueueCache(SurfaceControl* surfaceControl, bool cleanAll);
    std::shared_ptr<OHOS::Rosen::RSUIContext> GetRSUIContext();
    bool IsInProcess();
    void SetInProcess(bool inProcess);
    void RunRotationAnimation();
    uint64_t GetRosenWebId() { return rosenWebId_; }
    void SetRotationTransaction(const std::shared_ptr<Rosen::RSTransaction>& rsTransaction);

private:
    SurfaceTransaction(const SurfaceTransaction&) = delete;
    SurfaceTransaction& operator=(const SurfaceTransaction&) = delete;
    SurfaceTransaction(SurfaceTransaction&&) = delete;
    SurfaceTransaction& operator=(SurfaceTransaction&&) = delete;
    static void OnCompleteCallBack(uint64_t timestamp, uint64_t srcId, std::queue<uint64_t> seqNums);
    void StretchVideoSurfacesBeforeAnimation();
    bool IsRotationChanging() const;
    std::shared_ptr<Rosen::RSTransaction> GetRotationTransaction() const;
    std::shared_ptr<Rosen::RSTransaction> TakeRotationTransaction();
    struct SurfaceRectRecord {
        wptr<SurfaceControl> surface;
        SurfaceRect rect;
        bool valid = false;
    };
    SurfaceRectRecord* GetRectRecord(const std::string& name);

    OnCompleteCallback onCompleteCallback_;
    std::vector<std::function<void()>> transactionCommands_;
    std::vector<std::function<void()>> bufferCommands_;
    std::vector<std::function<void(bool isRotate)>> boundsChangeCommands_;
    SurfaceRectRecord containerBounds_;
    SurfaceRectRecord childBounds_;
    SurfaceRectRecord childVideoBounds_;
    sptr<Rosen::SurfaceTransactionListener> listener_ = nullptr;
    std::shared_ptr<OHOS::Rosen::RSUIContext> uiContext_ = nullptr;
    std::shared_ptr<OHOS::Rosen::RSUIDirector> rsUIDirector_ = nullptr;
    bool inProcess_ = false;
    bool isRotate_ = false;
    uint64_t rosenWebId_ = 0;

    mutable std::mutex rotationTransactionMutex_;
    std::shared_ptr<Rosen::RSTransaction> rotationTransaction_ = nullptr;
};
} // namespace NWeb
} // namespace OHOS
#endif // SURFACE_CONTROL_SURFACE_TRANSACTION_H_
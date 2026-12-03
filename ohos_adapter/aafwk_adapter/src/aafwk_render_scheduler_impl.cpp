/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include "aafwk_render_scheduler_impl.h"

#include <cinttypes>

#include "ibrowser.h"
#include "ipc_types.h"
#include "nweb_log.h"
#include "parameters.h"
#include "transaction/rs_transaction.h"
#include "system_properties_adapter_impl.h"
#include "vsync_adapter_impl.h"
#include "../../graphic_adapter/src/surface_control/surface_transaction.h"
#include "../../graphic_adapter/src/surface_control/interface/oh_surface_control.h"

namespace OHOS::NWeb {
AafwkRenderSchedulerImpl::AafwkRenderSchedulerImpl(std::shared_ptr<AafwkRenderSchedulerHostAdapter> adapter)
    : renderSchedulerHostAdapter_(adapter)
{}

void AafwkRenderSchedulerImpl::NotifyBrowserFd(
    int32_t ipcFd, int32_t sharedFd, int32_t crashFd, sptr<IRemoteObject> browser)
{
    WVLOG_D("received browser fd.");
    if (renderSchedulerHostAdapter_ == nullptr) {
        WVLOG_E("renderSchedulerHostAdapter_ is nullptr.");
        return;
    }
    if (browser == nullptr) {
        WVLOG_D("NotifyBrowserFd for render process.");
        renderSchedulerHostAdapter_->NotifyBrowser(ipcFd, sharedFd, crashFd, nullptr);
    } else {
        sptr<IBrowser> browserHost = iface_cast<IBrowser>(browser);
        browserClientAdapter_ = std::make_shared<AafwkBrowserClientAdapterImpl>();
        AafwkBrowserClientAdapterImpl::GetInstance().browserHost_ = browserHost;
        renderSchedulerHostAdapter_->NotifyBrowser(ipcFd, sharedFd, crashFd, browserClientAdapter_);
        VSyncAdapterImpl::GetInstance().SetIsGPUProcess(true);
        static bool isEnabled = OHOS::system::GetBoolParameter("web.delegatedCompositing.enable", false);
        if (isEnabled) {
            static sptr<GpuServiceHost> gpuServiceHost = new GpuServiceHost();
            if (gpuServiceHost == nullptr) {
                WVLOG_E("DelegateTag new GpuServiceHost failed");
                return;
            }
            browserHost->RegisterGpuService(gpuServiceHost);
        }
    }
}

int GpuServiceHost::OnRemoteRequest(
    uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option)
{
    std::u16string descriptor = GpuServiceHost::GetDescriptor();
    std::u16string remoteDescriptor = data.ReadInterfaceToken();
    if (descriptor != remoteDescriptor) {
        WVLOG_E("DelegateTag local descriptor is not equal to remote");
        return ERR_INVALID_STATE;
    }
    if (code == static_cast<uint32_t>(IGpuService::Message::TRANSFER_RS_TRANSACTION)) {
        uint64_t rosenWebId = 0;
        if (!data.ReadUint64(rosenWebId)) {
            WVLOG_E("DelegateTag read rosenWebId failed");
            return ERR_INVALID_STATE;
        }
        bool hasTransaction = false;
        if (!data.ReadBool(hasTransaction)) {
            WVLOG_E("DelegateTag read transaction flag failed");
            return ERR_INVALID_STATE;
        }
        if (!hasTransaction) {
            WVLOG_I("DelegateTag received empty rsTransaction, rosenWebId = %{public}" PRIu64, rosenWebId);
            return ERR_NONE;
        }
        Rosen::RSTransaction* raw = data.ReadParcelable<Rosen::RSTransaction>();
        if (raw == nullptr) {
            WVLOG_E("DelegateTag unmarshall rs transaction failed");
            return ERR_INVALID_STATE;
        }
        std::shared_ptr<Rosen::RSTransaction> rsTransaction(raw);
        auto* surfaceTransaction = reinterpret_cast<SurfaceTransaction*>(
            SurfaceControlUtils::Transaction::GetSurfaceTransactionByRosenWebId(rosenWebId));
        if (surfaceTransaction != nullptr) {
            surfaceTransaction->SetRotationTransaction(rsTransaction);
            WVLOG_I("DelegateTag stored rs transaction rosenWebId = %{public}" PRIu64, rosenWebId);
        } else {
            WVLOG_E("DelegateTag no alive SurfaceTransaction bound to rosenWebId = %{public}" PRIu64, rosenWebId);
        }
        return ERR_NONE;
    }
    return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
}
} // namespace OHOS::NWeb

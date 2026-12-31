/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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
#include "web_message_port.h"
#include "../../../ohos_interface/ohos_glue/base/include/ark_web_errno.h"

#include <mutex>
#include <set>

namespace OHOS {
namespace NWeb {
namespace {
constexpr int INIT_ERROR = -2;
std::mutex g_webMessagePortMutex;
std::set<WebMessagePort*>& GetWebMessagePortRegistry()
{
    static std::set<WebMessagePort*> registry;
    return registry;
}
} // namespace
WebMessagePort::WebMessagePort(int32_t nwebId, std::string& port, bool isExtentionType)
    : nwebId_(nwebId), portHandle_(port), isExtentionType_(isExtentionType)
{
    std::lock_guard<std::mutex> lock(g_webMessagePortMutex);
    GetWebMessagePortRegistry().insert(this);
}

WebMessagePort::~WebMessagePort()
{
    std::lock_guard<std::mutex> lock(g_webMessagePortMutex);
    GetWebMessagePortRegistry().erase(this);
}

WebMessagePort* WebMessagePort::IncRefCountIfValid(int64_t addr)
{
    WebMessagePort* msgPort = reinterpret_cast<WebMessagePort*>(addr);
    if (msgPort == nullptr) {
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(g_webMessagePortMutex);
    if (GetWebMessagePortRegistry().find(msgPort) == GetWebMessagePortRegistry().end()) {
        WVLOG_E("web message port %{private}016llx is not a valid live message port",
            static_cast<unsigned long long>(addr));
        return nullptr;
    }
    msgPort->IncRefCount();
    return msgPort;
}

void WebMessagePort::Release(WebMessagePort* msgPort)
{
    if (msgPort == nullptr) {
        return;
    }
    bool needDelete = false;
    {
        std::lock_guard<std::mutex> lock(g_webMessagePortMutex);
        if (GetWebMessagePortRegistry().find(msgPort) == GetWebMessagePortRegistry().end()) {
            WVLOG_E("web message port %{private}016llx is not a valid live message port",
                reinterpret_cast<unsigned long long>(msgPort));
            return;
        }
        needDelete = msgPort->DecRefCount() <= 0;
        if (needDelete) {
            GetWebMessagePortRegistry().erase(msgPort);
        }
    }
    if (needDelete) {
        delete msgPort;
    }
}

ErrCode WebMessagePort::ClosePort()
{
    auto nweb_ptr = NWebHelper::Instance().GetNWeb(nwebId_);
    if (!nweb_ptr) {
        return INIT_ERROR;
    }

    nweb_ptr->ClosePort(portHandle_);
    portHandle_.clear();
    return NWebError::NO_ERROR;
}

ErrCode WebMessagePort::PostPortMessage(std::shared_ptr<NWebMessage> data, std::shared_ptr<NWebRomValue> value)
{
    auto nweb_ptr = NWebHelper::Instance().GetNWeb(nwebId_);
    if (!nweb_ptr) {
        return INIT_ERROR;
    }

    if (portHandle_.empty()) {
        WVLOG_E("can't post message, message port already closed");
        return NWebError::CAN_NOT_POST_MESSAGE;
    }
    nweb_ptr->PostPortMessageV2(portHandle_, value);
    if (ArkWebGetErrno() != RESULT_OK) {
        nweb_ptr->PostPortMessage(portHandle_, data);
    }
    return NWebError::NO_ERROR;
}

ErrCode WebMessagePort::SetPortMessageCallback(
    std::shared_ptr<NWebMessageValueCallback> callback)
{
    auto nweb_ptr = NWebHelper::Instance().GetNWeb(nwebId_);
    if (!nweb_ptr) {
        return INIT_ERROR;
    }

    if (portHandle_.empty()) {
        WVLOG_E("can't register message port callback event, message port already closed");
        return NWebError::CAN_NOT_REGISTER_MESSAGE_EVENT;
    }
    nweb_ptr->SetPortMessageCallback(portHandle_, callback);
    return NWebError::NO_ERROR;
}

std::string WebMessagePort::GetPortHandle() const
{
    return portHandle_;
}

} // namespace NWeb
} // namespace OHOS
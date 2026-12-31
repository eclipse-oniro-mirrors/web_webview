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

#include "nweb.h"
#include "nweb_log.h"
#include "web_resource_handler.h"

#include <mutex>
#include <set>

namespace OHOS {
namespace NWeb {

namespace {
std::recursive_mutex g_webResourceHandlerMutex;
std::set<WebResourceHandler*>& GetWebResourceHandlerRegistry()
{
    static std::set<WebResourceHandler*> registry;
    return registry;
}
} // namespace

WebResourceHandler::WebResourceHandler()
{
    std::lock_guard<std::recursive_mutex> lock(g_webResourceHandlerMutex);
    GetWebResourceHandlerRegistry().insert(this);
    WVLOG_D("create WebResourceHandler");
}

WebResourceHandler::WebResourceHandler(const ArkWeb_ResourceHandler* handler)
    : handler_(const_cast<ArkWeb_ResourceHandler*>(handler))
{
    std::lock_guard<std::recursive_mutex> lock(g_webResourceHandlerMutex);
    GetWebResourceHandlerRegistry().insert(this);
    WVLOG_D("create WebResourceHandler");
}

WebResourceHandler::~WebResourceHandler()
{
    std::lock_guard<std::recursive_mutex> lock(g_webResourceHandlerMutex);
    GetWebResourceHandlerRegistry().erase(this);
    WVLOG_D("~WebResourceHandler");
}

WebResourceHandler* WebResourceHandler::IncStrongRefIfValid(int64_t addr)
{
    WebResourceHandler* handler = reinterpret_cast<WebResourceHandler*>(addr);
    if (handler == nullptr) {
        return nullptr;
    }
    std::lock_guard<std::recursive_mutex> lock(g_webResourceHandlerMutex);
    if (GetWebResourceHandlerRegistry().find(handler) == GetWebResourceHandlerRegistry().end()) {
        WVLOG_E("web resource handler %{private}016llx is not a valid live handler",
            static_cast<unsigned long long>(addr));
        return nullptr;
    }
    handler->IncStrongRef(nullptr);
    return handler;
}

void WebResourceHandler::Release(WebResourceHandler* handler)
{
    if (handler == nullptr) {
        return;
    }
    std::lock_guard<std::recursive_mutex> lock(g_webResourceHandlerMutex);
    if (GetWebResourceHandlerRegistry().find(handler) == GetWebResourceHandlerRegistry().end()) {
        WVLOG_E("web resource handler %{private}016llx is not a valid live handler",
            reinterpret_cast<unsigned long long>(handler));
        return;
    }
    handler->DecStrongRef(handler);
}

int32_t WebResourceHandler::DidReceiveResponse(const ArkWeb_Response* response)
{
    if (isFinished_) {
        return ArkWeb_ErrorCode::ARKWEB_ERROR_UNKNOWN;
    }
    return OH_ArkWebResourceHandler_DidReceiveResponse(handler_, response);
}

int32_t WebResourceHandler::DidReceiveResponseBody(const uint8_t* buffer, int64_t buflen)
{
    if (isFinished_) {
        return ArkWeb_ErrorCode::ARKWEB_ERROR_UNKNOWN;
    }
    return OH_ArkWebResourceHandler_DidReceiveData(handler_, buffer, buflen);
}

int32_t WebResourceHandler::DidFinish()
{
    if (isFinished_) {
        return ArkWeb_ErrorCode::ARKWEB_ERROR_UNKNOWN;
    }
    int32_t ret = OH_ArkWebResourceHandler_DidFinish(handler_);
    if (ret == 0) {
        isFinished_ = true;
    }
    return ret;
}

int32_t WebResourceHandler::DidFailWithError(ArkWeb_NetError errorCode, bool completeIfNoResponse)
{
    if (isFinished_) {
        return ArkWeb_ErrorCode::ARKWEB_ERROR_UNKNOWN;
    }
    int32_t ret = OH_ArkWebResourceHandler_DidFailWithErrorV2(handler_, errorCode, completeIfNoResponse);
    if (ret == 0) {
        isFinished_ = true;
    }
    return ret;
}

int32_t WebResourceHandler::DidFailWithErrorInfo(ArkWeb_NetError errorCode,
    bool completeIfNoResponse, int32_t customErrorCode)
{
    if (isFinished_) {
        return ArkWeb_ErrorCode::ARKWEB_ERROR_UNKNOWN;
    }
    ArkWeb_ErrorInfo* errorInfo = nullptr;
    OH_ArkWeb_CreateErrorInfo(&errorInfo);
    if (!errorInfo) {
        return ArkWeb_ErrorCode::ARKWEB_ERROR_UNKNOWN;
    }
    OH_ArkWebErrorInfo_SetErrorCode(errorInfo, errorCode);
    OH_ArkWebErrorInfo_SetCompleteIfNoResponse(errorInfo, completeIfNoResponse);
    OH_ArkWebErrorInfo_SetCustomErrorCode(errorInfo, customErrorCode);
    int32_t ret = OH_ArkWebResourceHandler_DidFailWithErrorInfo(handler_, errorInfo);
    OH_ArkWeb_DestroyErrorInfo(errorInfo);
    if (ret == 0) {
        isFinished_ = true;
    }
    return ret;
}

void WebResourceHandler::DestoryArkWebResourceHandler()
{
    if (handler_) {
        OH_ArkWebResourceHandler_Destroy(handler_);
        handler_ = nullptr;
    }
}

} // namespace NWeb
} // namespace OHOS
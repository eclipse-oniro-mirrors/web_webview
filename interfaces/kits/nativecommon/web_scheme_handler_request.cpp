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

#include "web_scheme_handler_request.h"

#include "nweb.h"
#include "nweb_log.h"

#include <mutex>
#include <set>

namespace OHOS {
namespace NWeb {

namespace {
std::recursive_mutex g_webSchemeHandlerRequestMutex;
std::set<WebSchemeHandlerRequest*>& GetWebSchemeHandlerRequestRegistry()
{
    static std::set<WebSchemeHandlerRequest*> registry;
    return registry;
}
} // namespace

WebSchemeHandlerRequest::WebSchemeHandlerRequest()
{
    std::lock_guard<std::recursive_mutex> lock(g_webSchemeHandlerRequestMutex);
    GetWebSchemeHandlerRequestRegistry().insert(this);
    WVLOG_D("WebSchemeHandlerRequest::WebSchemeHandlerRequest");
}

WebSchemeHandlerRequest::WebSchemeHandlerRequest(const ArkWeb_ResourceRequest* request)
{
    {
        std::lock_guard<std::recursive_mutex> lock(g_webSchemeHandlerRequestMutex);
        GetWebSchemeHandlerRequestRegistry().insert(this);
    }
    OH_ArkWebResourceRequest_GetUrl(request, &url_);
    OH_ArkWebResourceRequest_GetMethod(request, &method_);
    OH_ArkWebResourceRequest_GetReferrer(request, &referrer_);
    isRedirect_ = OH_ArkWebResourceRequest_IsRedirect(request);
    isMainFrame_ = OH_ArkWebResourceRequest_IsMainFrame(request);
    hasGesture_ = OH_ArkWebResourceRequest_HasGesture(request);
    OH_ArkWebResourceRequest_GetHttpBodyStream(request, &stream_);
    requestResourceType_ = OH_ArkWebResourceRequest_GetResourceType(request);
    OH_ArkWebResourceRequest_GetFrameUrl(request, &frameUrl_);

    ArkWeb_RequestHeaderList* arkWebHeaderlist = nullptr;
    OH_ArkWebResourceRequest_GetRequestHeaders(request, &arkWebHeaderlist);
    if (!arkWebHeaderlist) {
        WVLOG_E("OH_ArkWebRequestHeaderList_Create failed");
        return;
    }
    int32_t size = OH_ArkWebRequestHeaderList_GetSize(arkWebHeaderlist);
    if (size <= 0) {
        WVLOG_E("OH_ArkWebRequestHeaderList_GetSize:%{public}d", size);
        return;
    }
    for (int32_t index = 0; index < size; index++) {
        char* key;
        char* value;
        OH_ArkWebRequestHeaderList_GetHeader(arkWebHeaderlist, index, &key, &value);
        if (!key || !value) {
            continue;
        }
        std::string strKey(key);
        std::string strValue(value);
        headerList_.emplace_back(std::make_pair(strKey, strValue));
        OH_ArkWeb_ReleaseString(key);
        OH_ArkWeb_ReleaseString(value);
    }
    OH_ArkWebRequestHeaderList_Destroy(arkWebHeaderlist);
}

WebSchemeHandlerRequest::~WebSchemeHandlerRequest()
{
    {
        std::lock_guard<std::recursive_mutex> lock(g_webSchemeHandlerRequestMutex);
        GetWebSchemeHandlerRequestRegistry().erase(this);
    }
    WVLOG_D("WebSchemeHandlerRequest::~WebSchemeHandlerRequest");
    OH_ArkWeb_ReleaseString(url_);
    OH_ArkWeb_ReleaseString(method_);
    OH_ArkWeb_ReleaseString(referrer_);
    OH_ArkWeb_ReleaseString(frameUrl_);
    if (stream_ && !streamConsumed_) {
        OH_ArkWebResourceRequest_DestroyHttpBodyStream(stream_);
        stream_ = nullptr;
    }
}

WebSchemeHandlerRequest* WebSchemeHandlerRequest::IncStrongRefIfValid(int64_t addr)
{
    WebSchemeHandlerRequest* handler = reinterpret_cast<WebSchemeHandlerRequest*>(addr);
    if (handler == nullptr) {
        return nullptr;
    }
    std::lock_guard<std::recursive_mutex> lock(g_webSchemeHandlerRequestMutex);
    if (GetWebSchemeHandlerRequestRegistry().find(handler) == GetWebSchemeHandlerRequestRegistry().end()) {
        WVLOG_E("web scheme handler request %{private}016llx is not a valid live handler",
            static_cast<unsigned long long>(addr));
        return nullptr;
    }
    handler->IncStrongRef(nullptr);
    return handler;
}

void WebSchemeHandlerRequest::Release(WebSchemeHandlerRequest* handler)
{
    if (handler == nullptr) {
        return;
    }
    std::lock_guard<std::recursive_mutex> lock(g_webSchemeHandlerRequestMutex);
    if (GetWebSchemeHandlerRequestRegistry().find(handler) == GetWebSchemeHandlerRequestRegistry().end()) {
        WVLOG_E("web scheme handler request %{private}016llx is not a valid live handler",
            reinterpret_cast<unsigned long long>(handler));
        return;
    }
    handler->DecStrongRef(handler);
}

char* WebSchemeHandlerRequest::GetRequestUrl()
{
    return url_;
}

char* WebSchemeHandlerRequest::GetMethod()
{
    return method_;
}

char* WebSchemeHandlerRequest::GetReferrer()
{
    return referrer_;
}

bool WebSchemeHandlerRequest::IsRedirect()
{
    return isRedirect_;
}

bool WebSchemeHandlerRequest::IsMainFrame()
{
    return isMainFrame_;
}

bool WebSchemeHandlerRequest::HasGesture()
{
    return hasGesture_;
}

const WebHeaderList& WebSchemeHandlerRequest::GetHeader()
{
    return headerList_;
}

ArkWeb_HttpBodyStream* WebSchemeHandlerRequest::GetHttpBodyStream()
{
    if (stream_) {
        streamConsumed_ = true;
    }
    return stream_;
}

int32_t WebSchemeHandlerRequest::GetRequestResourceType()
{
    return requestResourceType_;
}

char* WebSchemeHandlerRequest::GetFrameUrl()
{
    return frameUrl_;
}

} // namespace NWeb
} // namespace OHOS
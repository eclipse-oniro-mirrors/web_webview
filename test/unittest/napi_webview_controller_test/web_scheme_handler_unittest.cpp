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

#include <cstdint>
#include <gtest/gtest.h>
#include <new>
#include <string>
#include <vector>

#include "napi/native_api.h"
#include "napi/native_common.h"
#include "napi/native_node_api.h"
#include "napi_web_scheme_handler_request.h"
#include "web_scheme_handler.h"

using namespace testing;
using namespace OHOS;
using namespace OHOS::NWeb;

namespace {
constexpr uintptr_t MOCK_ENV_ADDR = 0x1;
constexpr uintptr_t MOCK_RESULT_ADDR = 0x20;
constexpr uintptr_t MOCK_OBJECT_ADDR = 0x21;
constexpr uintptr_t MOCK_CALLBACK_REF_ADDR = 0x30;
constexpr uintptr_t MOCK_SCOPE_ADDR = 0x50;
constexpr uintptr_t MOCK_LOOP_ADDR = 0x60;
constexpr uintptr_t MOCK_SCHEME_HANDLER_ADDR = 0x70;

struct WrapRecord {
    napi_finalize finalizeCb = nullptr;
    void* nativeObject = nullptr;
};

int g_callFunctionCount = 0;
napi_status g_callFunctionStatus = napi_ok;
bool g_mockBoolValue = false;
int g_wrapCallCount = 0;
int g_failWrapOnCall = -1;
std::vector<WrapRecord> g_wrapRecords;
int g_definePropertiesCount = 0;
int g_createReferenceCount = 0;
int g_deleteReferenceCount = 0;
napi_status g_createReferenceStatus = napi_ok;
uv_work_t* g_capturedWork = nullptr;
uv_after_work_cb g_capturedAfterWorkCb = nullptr;
int g_queueWorkStatus = 0;
void* g_userData = nullptr;

void ResetMockState()
{
    g_callFunctionCount = 0;
    g_callFunctionStatus = napi_ok;
    g_mockBoolValue = false;
    g_wrapCallCount = 0;
    g_failWrapOnCall = -1;
    g_wrapRecords.clear();
    g_definePropertiesCount = 0;
    g_createReferenceCount = 0;
    g_deleteReferenceCount = 0;
    g_createReferenceStatus = napi_ok;
    g_capturedWork = nullptr;
    g_capturedAfterWorkCb = nullptr;
    g_queueWorkStatus = 0;
    g_userData = nullptr;
}
} // namespace

// ===== napi 函数桩（链接期优先于 libace_napi.so） =====
napi_status napi_open_handle_scope(napi_env env, napi_handle_scope* result)
{
    if (result != nullptr) {
        *result = reinterpret_cast<napi_handle_scope>(MOCK_SCOPE_ADDR);
    }
    return napi_ok;
}

napi_status napi_close_handle_scope(napi_env env, napi_handle_scope scope)
{
    return napi_ok;
}

napi_status napi_create_reference(napi_env env, napi_value value, uint32_t initialRefcount, napi_ref* result)
{
    g_createReferenceCount++;
    if (g_createReferenceStatus != napi_ok) {
        return g_createReferenceStatus;
    }
    if (result != nullptr) {
        *result = reinterpret_cast<napi_ref>(MOCK_CALLBACK_REF_ADDR);
    }
    return napi_ok;
}

napi_status napi_delete_reference(napi_env env, napi_ref ref)
{
    g_deleteReferenceCount++;
    return napi_ok;
}

napi_status napi_get_reference_value(napi_env env, napi_ref ref, napi_value* result)
{
    if (result != nullptr) {
        *result = reinterpret_cast<napi_value>(MOCK_RESULT_ADDR);
    }
    return napi_ok;
}

napi_status napi_create_object(napi_env env, napi_value* result)
{
    if (result != nullptr) {
        *result = reinterpret_cast<napi_value>(MOCK_OBJECT_ADDR);
    }
    return napi_ok;
}

napi_status napi_call_function(
    napi_env env, napi_value recv, napi_value func, size_t argc, const napi_value* argv, napi_value* result)
{
    g_callFunctionCount++;
    if (result != nullptr) {
        *result = reinterpret_cast<napi_value>(MOCK_RESULT_ADDR);
    }
    return g_callFunctionStatus;
}

napi_status napi_wrap(napi_env env, napi_value jsObject, void* nativeObject, napi_finalize finalizeCb,
    void* finalizeHint, napi_ref* result)
{
    int callIndex = g_wrapCallCount++;
    if (g_failWrapOnCall >= 0 && callIndex == g_failWrapOnCall) {
        return napi_invalid_arg;
    }
    g_wrapRecords.push_back({finalizeCb, nativeObject});
    return napi_ok;
}

napi_status napi_get_uv_event_loop(napi_env env, struct uv_loop_s** loop)
{
    if (loop != nullptr) {
        *loop = reinterpret_cast<uv_loop_s*>(MOCK_LOOP_ADDR);
    }
    return napi_ok;
}

napi_status napi_typeof(napi_env env, napi_value value, napi_valuetype* result)
{
    if (result != nullptr) {
        *result = napi_boolean;
    }
    return napi_ok;
}

napi_status napi_get_value_bool(napi_env env, napi_value value, bool* result)
{
    if (result != nullptr) {
        *result = g_mockBoolValue;
    }
    return napi_ok;
}

extern "C" int uv_queue_work_with_qos_internal(uv_loop_t* loop, uv_work_t* req, uv_work_cb work_cb,
    uv_after_work_cb after_work_cb, uv_qos_t qos, const char* task_name)
{
    if (g_queueWorkStatus != 0) {
        return g_queueWorkStatus;
    }
    g_capturedWork = req;
    g_capturedAfterWorkCb = after_work_cb;
    return 0;
}

// ===== OH_ArkWeb 接口桩（仅覆盖被测路径） =====
extern "C" {
void OH_ArkWeb_CreateSchemeHandler(ArkWeb_SchemeHandler** schemeHandler)
{
    if (schemeHandler != nullptr) {
        *schemeHandler = reinterpret_cast<ArkWeb_SchemeHandler*>(MOCK_SCHEME_HANDLER_ADDR);
    }
}

void OH_ArkWeb_DestroySchemeHandler(ArkWeb_SchemeHandler* schemeHandler)
{
}

int32_t OH_ArkWebSchemeHandler_SetOnRequestStart(
    ArkWeb_SchemeHandler* schemeHandler, ArkWeb_OnRequestStart onRequestStart)
{
    return 0;
}

int32_t OH_ArkWebSchemeHandler_SetOnRequestStop(
    ArkWeb_SchemeHandler* schemeHandler, ArkWeb_OnRequestStop onRequestStop)
{
    return 0;
}

int32_t OH_ArkWebSchemeHandler_SetFromEts(ArkWeb_SchemeHandler* schemeHandler, bool isFromEts)
{
    return 0;
}

int32_t OH_ArkWebResourceRequest_SetUserData(ArkWeb_ResourceRequest* resourceRequest, void* userData)
{
    g_userData = userData;
    return 0;
}

void* OH_ArkWebResourceRequest_GetUserData(const ArkWeb_ResourceRequest* resourceRequest)
{
    return g_userData;
}

void OH_ArkWebResourceRequest_GetUrl(const ArkWeb_ResourceRequest* resourceRequest, char** url)
{
    if (url != nullptr) {
        *url = nullptr;
    }
}

void OH_ArkWebResourceRequest_GetMethod(const ArkWeb_ResourceRequest* resourceRequest, char** method)
{
    if (method != nullptr) {
        *method = nullptr;
    }
}

void OH_ArkWebResourceRequest_GetReferrer(const ArkWeb_ResourceRequest* resourceRequest, char** referrer)
{
    if (referrer != nullptr) {
        *referrer = nullptr;
    }
}

bool OH_ArkWebResourceRequest_IsRedirect(const ArkWeb_ResourceRequest* resourceRequest)
{
    return false;
}

bool OH_ArkWebResourceRequest_IsMainFrame(const ArkWeb_ResourceRequest* resourceRequest)
{
    return false;
}

bool OH_ArkWebResourceRequest_HasGesture(const ArkWeb_ResourceRequest* resourceRequest)
{
    return false;
}

void OH_ArkWebResourceRequest_GetHttpBodyStream(
    const ArkWeb_ResourceRequest* resourceRequest, ArkWeb_HttpBodyStream** httpBodyStream)
{
    if (httpBodyStream != nullptr) {
        *httpBodyStream = nullptr;
    }
}

int32_t OH_ArkWebResourceRequest_GetResourceType(const ArkWeb_ResourceRequest* resourceRequest)
{
    return -1;
}

void OH_ArkWebResourceRequest_GetFrameUrl(const ArkWeb_ResourceRequest* resourceRequest, char** frameUrl)
{
    if (frameUrl != nullptr) {
        *frameUrl = nullptr;
    }
}

void OH_ArkWebResourceRequest_GetRequestHeaders(
    const ArkWeb_ResourceRequest* resourceRequest, ArkWeb_RequestHeaderList** requestHeaderList)
{
    if (requestHeaderList != nullptr) {
        *requestHeaderList = nullptr;
    }
}

void OH_ArkWebResourceRequest_DestroyHttpBodyStream(ArkWeb_HttpBodyStream* httpBodyStream)
{
}

void OH_ArkWeb_ReleaseString(char* string)
{
}

int32_t OH_ArkWebRequestHeaderList_GetSize(const ArkWeb_RequestHeaderList* requestHeaderList)
{
    return 0;
}

void OH_ArkWebRequestHeaderList_GetHeader(
    const ArkWeb_RequestHeaderList* requestHeaderList, int32_t index, char** key, char** value)
{
    if (key != nullptr) {
        *key = nullptr;
    }
    if (value != nullptr) {
        *value = nullptr;
    }
}

void OH_ArkWebRequestHeaderList_Destroy(ArkWeb_RequestHeaderList* requestHeaderList)
{
}
} // extern "C"

namespace OHOS {
namespace NWeb {
napi_status NapiWebSchemeHandlerRequest::DefineProperties(napi_env env, napi_value* object)
{
    g_definePropertiesCount++;
    return napi_ok;
}

napi_status NapiWebResourceHandler::DefineProperties(napi_env env, napi_value* object)
{
    g_definePropertiesCount++;
    return napi_ok;
}

class WebSchemeHandlerTest : public testing::Test {
public:
    void SetUp() override
    {
        ResetMockState();
    }

    void TearDown() override
    {
        ResetMockState();
    }

protected:
    napi_env GetMockEnv() const
    {
        return reinterpret_cast<napi_env>(MOCK_ENV_ADDR);
    }

    napi_value GetMockCallback() const
    {
        return reinterpret_cast<napi_value>(MOCK_RESULT_ADDR);
    }
};

TEST_F(WebSchemeHandlerTest, RequestStart_RequestWrapFailed_ReleasesRequestAndResourceHandler)
{
    WebSchemeHandler handler(GetMockEnv());
    handler.PutRequestStart(GetMockEnv(), GetMockCallback());
    ASSERT_EQ(g_createReferenceCount, 1);

    auto* resourceRequest = reinterpret_cast<ArkWeb_ResourceRequest*>(0x1000);
    auto* resourceHandler = reinterpret_cast<const ArkWeb_ResourceHandler*>(0x2000);
    bool intercept = true;
    g_failWrapOnCall = 0;

    handler.RequestStart(resourceRequest, resourceHandler, &intercept);

    EXPECT_EQ(g_wrapCallCount, 1);
    EXPECT_TRUE(g_wrapRecords.empty());
    EXPECT_EQ(g_callFunctionCount, 0);
    ASSERT_NE(g_userData, nullptr);
    EXPECT_EQ(WebResourceHandler::IncStrongRefIfValid(reinterpret_cast<int64_t>(g_userData)), nullptr);
}

TEST_F(WebSchemeHandlerTest, RequestStart_ResourceWrapFailed_ReleasesResourceHandler)
{
    WebSchemeHandler handler(GetMockEnv());
    handler.PutRequestStart(GetMockEnv(), GetMockCallback());

    auto* resourceRequest = reinterpret_cast<ArkWeb_ResourceRequest*>(0x1000);
    auto* resourceHandler = reinterpret_cast<const ArkWeb_ResourceHandler*>(0x2000);
    bool intercept = true;
    g_failWrapOnCall = 1;

    handler.RequestStart(resourceRequest, resourceHandler, &intercept);

    EXPECT_EQ(g_wrapCallCount, 2);
    ASSERT_EQ(g_wrapRecords.size(), 1u);
    EXPECT_EQ(g_callFunctionCount, 0);
    ASSERT_NE(g_userData, nullptr);
    EXPECT_EQ(WebResourceHandler::IncStrongRefIfValid(reinterpret_cast<int64_t>(g_userData)), nullptr);

    auto* requestWrapper = static_cast<WebSchemeHandlerRequest*>(g_wrapRecords[0].nativeObject);
    ASSERT_NE(requestWrapper, nullptr);
    int64_t requestAddr = reinterpret_cast<int64_t>(requestWrapper);
    EXPECT_EQ(WebSchemeHandlerRequest::IncStrongRefIfValid(requestAddr), requestWrapper);
    WebSchemeHandlerRequest::Release(requestWrapper);
    g_wrapRecords[0].finalizeCb(GetMockEnv(), requestWrapper, nullptr);
    EXPECT_EQ(WebSchemeHandlerRequest::IncStrongRefIfValid(requestAddr), nullptr);
}

TEST_F(WebSchemeHandlerTest, RequestStart_Success_KeepsBothReferencesBalanced)
{
    WebSchemeHandler handler(GetMockEnv());
    handler.PutRequestStart(GetMockEnv(), GetMockCallback());

    auto* resourceRequest = reinterpret_cast<ArkWeb_ResourceRequest*>(0x1000);
    auto* resourceHandler = reinterpret_cast<const ArkWeb_ResourceHandler*>(0x2000);
    bool intercept = false;
    g_mockBoolValue = true;

    handler.RequestStart(resourceRequest, resourceHandler, &intercept);

    EXPECT_TRUE(intercept);
    EXPECT_EQ(g_wrapCallCount, 2);
    ASSERT_EQ(g_wrapRecords.size(), 2u);
    EXPECT_EQ(g_callFunctionCount, 1);

    auto* requestWrapper = static_cast<WebSchemeHandlerRequest*>(g_wrapRecords[0].nativeObject);
    auto* handlerWrapper = static_cast<WebResourceHandler*>(g_wrapRecords[1].nativeObject);
    ASSERT_NE(requestWrapper, nullptr);
    ASSERT_NE(handlerWrapper, nullptr);
    int64_t requestAddr = reinterpret_cast<int64_t>(requestWrapper);
    int64_t handlerAddr = reinterpret_cast<int64_t>(handlerWrapper);

    EXPECT_EQ(WebSchemeHandlerRequest::IncStrongRefIfValid(requestAddr), requestWrapper);
    WebSchemeHandlerRequest::Release(requestWrapper);
    EXPECT_EQ(WebResourceHandler::IncStrongRefIfValid(handlerAddr), handlerWrapper);
    WebResourceHandler::Release(handlerWrapper);

    g_wrapRecords[0].finalizeCb(GetMockEnv(), requestWrapper, nullptr);
    EXPECT_EQ(WebSchemeHandlerRequest::IncStrongRefIfValid(requestAddr), nullptr);
    g_wrapRecords[1].finalizeCb(GetMockEnv(), handlerWrapper, nullptr);
    WebResourceHandler::Release(handlerWrapper);
    EXPECT_EQ(WebResourceHandler::IncStrongRefIfValid(handlerAddr), nullptr);
}

TEST_F(WebSchemeHandlerTest, RequestStop_SuccessPath_ReferenceBalanced)
{
    WebSchemeHandler handler(GetMockEnv());
    handler.PutRequestStop(GetMockEnv(), GetMockCallback());
    ASSERT_EQ(g_createReferenceCount, 1);

    auto* resourceHandler = new WebResourceHandler(reinterpret_cast<const ArkWeb_ResourceHandler*>(0x2000));
    resourceHandler->IncStrongRef(nullptr);
    g_userData = resourceHandler;
    int64_t handlerAddr = reinterpret_cast<int64_t>(resourceHandler);

    auto* resourceRequest = reinterpret_cast<ArkWeb_ResourceRequest*>(0x1000);
    handler.RequestStop(resourceRequest);
    ASSERT_NE(g_capturedWork, nullptr);
    ASSERT_NE(g_capturedAfterWorkCb, nullptr);

    g_capturedAfterWorkCb(g_capturedWork, 0);

    EXPECT_EQ(g_callFunctionCount, 1);
    ASSERT_EQ(g_wrapRecords.size(), 1u);
    auto* requestWrapper = static_cast<WebSchemeHandlerRequest*>(g_wrapRecords[0].nativeObject);
    ASSERT_NE(requestWrapper, nullptr);
    int64_t requestAddr = reinterpret_cast<int64_t>(requestWrapper);

    EXPECT_EQ(WebResourceHandler::IncStrongRefIfValid(handlerAddr), nullptr);

    EXPECT_EQ(WebSchemeHandlerRequest::IncStrongRefIfValid(requestAddr), requestWrapper);
    WebSchemeHandlerRequest::Release(requestWrapper);
    g_wrapRecords[0].finalizeCb(GetMockEnv(), requestWrapper, nullptr);
    EXPECT_EQ(WebSchemeHandlerRequest::IncStrongRefIfValid(requestAddr), nullptr);
}
} // namespace NWeb
} // namespace OHOS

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

#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include <string>
#include <cstdint>
#include <cstddef>
#include <deque>
#include <limits>

#include "ani.h"
#include "test_mock_webview_controller.h"
#include "test_mock_ani_business_error.h"
#include "test_mock_ani_parse_utils.h"
#include "web_errors.h"

// Include the arkweb_utils implementation into this translation unit so that the
// internal process-level state (g_webEngineInitFlag / g_appDataDirectorySuffix)
// which drives the setDataDirectorySuffix return codes is directly writable
// from the tests. The executable's own definition takes precedence over the
// shared library copy at link time (same pattern as arkweb_utils_test).
#include "arkweb_utils.cpp"

#include "ani_webview_controller.cpp"

// Stub AniNWebWebSiteConfigCallbackImpl in this suite: its real construction path
// dereferences the ANI VM, while only the null/undefined dispatch of
// SetGlobalWebSiteConfigCallback is under test here.
namespace OHOS::NWeb {
AniNWebWebSiteConfigCallbackImpl::AniNWebWebSiteConfigCallbackImpl(ani_vm* vm, ani_fn_object callback) {}
AniNWebWebSiteConfigCallbackImpl::~AniNWebWebSiteConfigCallbackImpl() {}
std::shared_ptr<NWebWebSiteConfigResult> AniNWebWebSiteConfigCallbackImpl::QueryWebSiteConfig(
    std::shared_ptr<NWebWebSiteConfigParams> params)
{
    return nullptr;
}

// NWebHelper methods added recently on master are not present in the system
// image under test; stub them so the suite links against the on-device libs.
void NWebHelper::SetGlobalWebSiteConfigCallback(std::shared_ptr<NWebWebSiteConfigCallback> callback) {}
} // namespace OHOS::NWeb

class AniWebviewControllerTest : public testing::Test {
protected:
    // Mock Functions
    static ani_status MockFindEnum(ani_env* env, const char* enum_descriptor, ani_enum* result)
    {
        if (g_findEnumShouldFail) {
            return ANI_ERROR;
        }
        return ANI_OK;
    }

    static ani_status MockEnum_GetEnumItemByIndex(ani_env* env, ani_enum enm, ani_size index, ani_enum_item* result)
    {
        if (g_enumGetItemShouldFail) {
            return ANI_ERROR;
        }
        *result = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_ENUM_ITEM));
        return ANI_OK;
    }

    static ani_status MockReference_IsUndefined(ani_env* env, ani_ref ref, ani_boolean* result)
    {
        if (g_referenceIsUndefinedShouldFail) {
            return ANI_ERROR;
        }
        *result = g_referenceIsUndefinedResult;
        return ANI_OK;
    }

    static ani_status MockReference_IsNull(ani_env* env, ani_ref ref, ani_boolean* result)
    {
        if (g_referenceIsNullShouldFail) {
            return ANI_ERROR;
        }
        *result = g_referenceIsNullResult;
        return ANI_OK;
    }

    static ani_status MockGetVM(ani_env* env, ani_vm** result)
    {
        *result = reinterpret_cast<ani_vm*>(GetMockObject(POOL_INDEX_VM));
        return ANI_OK;
    }

    static ani_status MockPromise_New(ani_env* env, ani_resolver* result_resolver, ani_object* result_promise)
    {
        if (g_promiseNewShouldFail) {
            return ANI_ERROR;
        }
        *result_resolver = reinterpret_cast<ani_resolver>(GetMockObject(POOL_INDEX_RESOLVER));
        *result_promise = reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_PROMISE));
        return ANI_OK;
    }

    static ani_status MockEnumItem_GetValue_Int(ani_env* env, ani_enum_item enum_item, ani_int* result)
    {
        if (g_enumItemGetValueShouldFail) {
            return ANI_ERROR;
        }
        if (!g_enumItemGetValueQueue.empty()) {
            *result = g_enumItemGetValueQueue.front();
            g_enumItemGetValueQueue.pop_front();
            return ANI_OK;
        }
        *result = g_enumItemGetValueResult;
        return ANI_OK;
    }

    static ani_status MockObject_GetFieldByName_Int(ani_env* env, ani_object object, const char* name,
                                                    ani_int* result)
    {
        if (gObjectGetFieldByNameIntShouldFail || gObjectGetFieldByNameIntQueue.empty()) {
            return ANI_ERROR;
        }
        *result = gObjectGetFieldByNameIntQueue.front();
        gObjectGetFieldByNameIntQueue.pop_front();
        return ANI_OK;
    }

    // Emulates the strict field typing of the ani runtime: the ref getter
    // returns ANI_INVALID_TYPE on int-declared primitive fields (regression
    // guard for the device permission select() failure).
    static ani_status MockObject_GetFieldByName_Ref(ani_env* env, ani_object object, const char* name,
                                                    ani_ref* result)
    {
        if (name != nullptr && (strcmp(name, "vendorId") == 0 || strcmp(name, "productId") == 0)) {
            return ANI_INVALID_TYPE;
        }
        if (name != nullptr && strcmp(name, "incognito") == 0) {
            // The args object carries no incognito in these tests.
            return ANI_NOT_FOUND;
        }
        *result = GetMockObject(POOL_INDEX_STRING);
        return ANI_OK;
    }

    static ani_status MockObject_SetPropertyByName_Double(ani_env* env, ani_object object, const char* name,
        ani_double value)
    {
        if (g_setPropertyByNameDoubleShouldFail) {
            return ANI_ERROR;
        }
        return ANI_OK;
    }

    static ani_status MockObject_SetPropertyByName_Ref(ani_env* env, ani_object object, const char* name,
        ani_ref value)
    {
        if (g_setPropertyByNameRefShouldFail) {
            return ANI_ERROR;
        }
        return ANI_OK;
    }

    static ani_status MockString_NewUTF8(ani_env* env, const char* str, size_t length, ani_string* result)
    {
        if (g_stringNewUTF8ShouldFail) {
            return ANI_ERROR;
        }

        gStringNewUtf8LastStr = str != nullptr ? str : "";
        gLastCreatedUtf8 = str;
        *result = reinterpret_cast<ani_string>(GetMockObject(POOL_INDEX_STRING));
        return ANI_OK;
    }

    static ani_status MockCreateArrayBuffer(ani_env* env, size_t length, void** data_result,
        ani_arraybuffer* arraybuffer_result)
    {
        if (g_createArrayBufferShouldFail) {
            return ANI_ERROR;
        }
        static char buffer[ENV_BUFFER_SIZE];
        *data_result = buffer;
        *arraybuffer_result = reinterpret_cast<ani_arraybuffer>(GetMockObject(POOL_INDEX_ARRAY_BUFFER));
        return ANI_OK;
    }

    static constexpr size_t VTABLE_SIZE = 400;
    static constexpr size_t ENV_BUFFER_SIZE = 1024;
    static constexpr int MOCK_POOL_SIZE = 64;

    // vtable offset enumeration
    enum VTableOffset {
        VT_GET_VM = 5,                                 // GetVM offset
        VT_FIND_ENUM = 16,                            // FindEnum offset
        VT_REFERENCE_IS_NULL = 38,                    // Reference_IsNull offset
        VT_REFERENCE_IS_UNDEFINED = 39,               // Reference_IsUndefined offset
        VT_STRING_NEW_UTF8 = 47,                      // String_NewUTF8 offset
        VT_ENUM_GET_ENUM_ITEM_BY_INDEX = 86,          // Enum_GetEnumItemByIndex offset
        VT_ENUMITEM_GET_VALUE_INT = 88,               // EnumItem_GetValue_Int offset
        VT_OBJECT_GET_FIELD_BY_NAME_INT = 268,        // Object_GetFieldByName_Int offset
        VT_OBJECT_GET_FIELD_BY_NAME_REF = 272,        // Object_GetFieldByName_Ref offset
        VT_OBJECT_SET_PROPERTY_BY_NAME_DOUBLE = 298,  // Object_SetPropertyByName_Double offset
        VT_OBJECT_SET_PROPERTY_BY_NAME_REF = 299,     // Object_SetPropertyByName_Ref offset
        // Attention:Object_CallMethodByName_Int(342) is variadic function, mock cause segfault
        VT_CREATE_ARRAY_BUFFER = 384,                 // CreateArrayBuffer offset
        VT_PROMISE_NEW = 386                          // Promise_New offset
    };

    // Address pool index enumeration
    enum MockPoolIndex {
        POOL_INDEX_ENV = 0,                 // env pointer
        POOL_INDEX_CALLBACK = 1,            // callback object
        POOL_INDEX_MODE = 2,                // mode enum item
        POOL_INDEX_ANI_CLASS = 3,           // aniClass object
        POOL_INDEX_ENUM_ITEM = 4,           // ani_enum_item (Mock return value)
        POOL_INDEX_RESOLVER = 5,            // ani_resolver (Mock return value)
        POOL_INDEX_PROMISE = 6,             // ani_object promise (Mock return value)
        POOL_INDEX_ARRAY_BUFFER = 7,        // ani_arraybuffer (Mock return value)
        POOL_INDEX_NULL_CONTROLLER = 8,     // controller (nullptr scenario)
        POOL_INDEX_STRING = 9,              // ani_string (Mock return value)
        POOL_INDEX_VM = 10                  // ani_vm (Mock return value)
    };

    static constexpr ani_int TEST_WEB_ID = 100;     // test WebId
    static constexpr ani_int INVALID_WEB_ID = -1;   // invalid WebId (error return value)
    static constexpr ani_int TEST_TIMEOUT_MS = 5000; // test timeout (milliseconds)

    // Static vtable and related variables
    static void* g_fakeVtable[VTABLE_SIZE];
    static bool g_vtableInitialized;
    static char g_envBuffer[ENV_BUFFER_SIZE];

    static bool g_findEnumShouldFail;
    static bool g_enumGetItemShouldFail;
    static bool g_referenceIsUndefinedShouldFail;
    static bool g_referenceIsNullShouldFail;
    static ani_boolean g_referenceIsNullResult;
    static ani_boolean g_referenceIsUndefinedResult;
    static bool g_promiseNewShouldFail;
    static bool g_enumItemGetValueShouldFail;
    static ani_int g_enumItemGetValueResult;
    static std::deque<ani_int> g_enumItemGetValueQueue;
    static bool gObjectGetFieldByNameIntShouldFail;
    static std::deque<ani_int> gObjectGetFieldByNameIntQueue;
    static bool g_createArrayBufferShouldFail;
    static bool g_objectCallMethodShouldFail;
    static ani_int g_objectCallMethodResult;
    static bool g_setPropertyByNameDoubleShouldFail;
    static bool g_setPropertyByNameRefShouldFail;
    static bool g_stringNewUTF8ShouldFail;
    static std::string gStringNewUtf8LastStr;
    static std::string gLastCreatedUtf8;
    static bool g_setSiteIsolationModeShouldFail;

    // Mock object address pool - each element has unique address
    static char g_mockObjectPool[MOCK_POOL_SIZE];

    // Get fake object pointer from pool
    static ani_object GetMockObject(int index)
    {
        if (index < 0 || index >= MOCK_POOL_SIZE) {
            return nullptr;
        }
        return reinterpret_cast<ani_object>(&g_mockObjectPool[index]);
    }

    // Get fake env pointer (using address pool)
    static ani_env* GetMockEnv()
    {
        return reinterpret_cast<ani_env*>(GetMockObject(POOL_INDEX_ENV));
    }

    // Create Mock ani_env
    static ani_env* CreateMockAniEnv()
    {
        if (!g_vtableInitialized) {
            (void)memset_s(g_fakeVtable, sizeof(g_fakeVtable), 0, sizeof(g_fakeVtable));
            // Set vtable function pointers
            g_fakeVtable[VT_GET_VM] = (void*)MockGetVM;
            g_fakeVtable[VT_FIND_ENUM] = (void*)MockFindEnum;
            g_fakeVtable[VT_REFERENCE_IS_UNDEFINED] = (void*)MockReference_IsUndefined;
            g_fakeVtable[VT_REFERENCE_IS_NULL] = (void*)MockReference_IsNull;
            g_fakeVtable[VT_STRING_NEW_UTF8] = (void*)MockString_NewUTF8;
            g_fakeVtable[VT_ENUM_GET_ENUM_ITEM_BY_INDEX] = (void*)MockEnum_GetEnumItemByIndex;
            g_fakeVtable[VT_ENUMITEM_GET_VALUE_INT] = (void*)MockEnumItem_GetValue_Int;
            g_fakeVtable[VT_OBJECT_GET_FIELD_BY_NAME_INT] = (void*)MockObject_GetFieldByName_Int;
            g_fakeVtable[VT_OBJECT_GET_FIELD_BY_NAME_REF] = (void*)MockObject_GetFieldByName_Ref;
            g_fakeVtable[VT_OBJECT_SET_PROPERTY_BY_NAME_DOUBLE] = (void*)MockObject_SetPropertyByName_Double;
            g_fakeVtable[VT_OBJECT_SET_PROPERTY_BY_NAME_REF] = (void*)MockObject_SetPropertyByName_Ref;
            g_fakeVtable[VT_CREATE_ARRAY_BUFFER] = (void*)MockCreateArrayBuffer;
            g_fakeVtable[VT_PROMISE_NEW] = (void*)MockPromise_New;
            g_vtableInitialized = true;
        }

        (void)memset_s(g_envBuffer, ENV_BUFFER_SIZE, 0, ENV_BUFFER_SIZE);
        ani_env* env = reinterpret_cast<ani_env*>(g_envBuffer);
        *(const void**)env = g_fakeVtable;  // Set c_api pointer
        return env;
    }

    void SetUp() override
    {
        testController_ = new OHOS::NWeb::WebviewController("test_tag");
        testController_->SetInitialized(true);
        OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;
        OHOS::NWeb::AniBusinessError::Reset();
        // Reset Mock control variables to default values
        g_findEnumShouldFail = false;
        g_enumGetItemShouldFail = false;
        g_referenceIsUndefinedShouldFail = false;
        g_referenceIsUndefinedResult = ANI_FALSE;  // Ensure default is not undefined
        g_referenceIsNullShouldFail = false;
        g_referenceIsNullResult = ANI_FALSE;
        OHOS::NWeb::WebviewController::g_setNavigationThrottleShouldFail = false;
        g_promiseNewShouldFail = false;
        g_enumItemGetValueShouldFail = false;
        g_enumItemGetValueResult = 0;
        g_enumItemGetValueQueue.clear();
        gObjectGetFieldByNameIntShouldFail = false;
        gObjectGetFieldByNameIntQueue.clear();
        g_createArrayBufferShouldFail = false;
        g_objectCallMethodShouldFail = false;
        g_objectCallMethodResult = 0;
        g_setPropertyByNameDoubleShouldFail = false;
        g_setPropertyByNameRefShouldFail = false;
        g_stringNewUTF8ShouldFail = false;
        g_setSiteIsolationModeShouldFail = false;
        OHOS::NWeb::AniParseUtils::g_isFunctionResult = true;
        OHOS::NWeb::AniParseUtils::g_isNullOrUndefinedResult = false;
        OHOS::NWeb::WebviewController::g_terminateRenderProcessShouldFail = false;
        OHOS::NWeb::WebviewController::setAutoReloadShouldFail_ = false;
        OHOS::NWeb::AniParseUtils::g_createObjectVoidShouldFail = false;
        OHOS::NWeb::AniParseUtils::g_parseStringResult = true;
        OHOS::NWeb::AniParseUtils::g_parseStringValue = "";
        // Reset the process-level data directory suffix state so that each case
        // starts from "engine not loaded / suffix not set".
        OHOS::ArkWeb::ResetDataDirectorySuffix();
        OHOS::ArkWeb::g_webEngineInitFlag = false;
        gStringNewUtf8LastStr = "";
    }

    void TearDown() override
    {
        delete testController_;
        testController_ = nullptr;
        OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    }

    OHOS::NWeb::WebviewController* testController_;

    bool WasErrorThrown() const
    {
        return OHOS::NWeb::AniBusinessError::g_errorWasThrown;
    }

    int32_t GetLastErrorCode() const
    {
        return OHOS::NWeb::AniBusinessError::g_lastErrorCode;
    }

    // Asserts the last thrown business error code and resets the mock state.
    void ExpectDevicePermError(int32_t code)
    {
        EXPECT_TRUE(WasErrorThrown());
        EXPECT_EQ(GetLastErrorCode(), code);
        OHOS::NWeb::AniBusinessError::Reset();
    }

    void SetControllerInitialized(bool initialized)
    {
        if (testController_) {
            testController_->SetInitialized(initialized);
        }
    }
};

void* AniWebviewControllerTest::g_fakeVtable[AniWebviewControllerTest::VTABLE_SIZE] = {nullptr};
bool AniWebviewControllerTest::g_vtableInitialized = false;
char AniWebviewControllerTest::g_envBuffer[AniWebviewControllerTest::ENV_BUFFER_SIZE] = {0};
bool AniWebviewControllerTest::g_findEnumShouldFail = false;
bool AniWebviewControllerTest::g_enumGetItemShouldFail = false;
bool AniWebviewControllerTest::g_referenceIsUndefinedShouldFail = false;
ani_boolean AniWebviewControllerTest::g_referenceIsUndefinedResult = ANI_FALSE;
bool AniWebviewControllerTest::g_promiseNewShouldFail = false;
bool AniWebviewControllerTest::g_enumItemGetValueShouldFail = false;
ani_int AniWebviewControllerTest::g_enumItemGetValueResult = 0;
std::deque<ani_int> AniWebviewControllerTest::g_enumItemGetValueQueue;
bool AniWebviewControllerTest::gObjectGetFieldByNameIntShouldFail = false;
std::deque<ani_int> AniWebviewControllerTest::gObjectGetFieldByNameIntQueue;
bool AniWebviewControllerTest::g_createArrayBufferShouldFail = false;
char AniWebviewControllerTest::g_mockObjectPool[AniWebviewControllerTest::MOCK_POOL_SIZE] = {0};
bool AniWebviewControllerTest::g_objectCallMethodShouldFail = false;
ani_int AniWebviewControllerTest::g_objectCallMethodResult = 0;
bool AniWebviewControllerTest::g_setPropertyByNameDoubleShouldFail = false;
bool AniWebviewControllerTest::g_setPropertyByNameRefShouldFail = false;
bool AniWebviewControllerTest::g_stringNewUTF8ShouldFail = false;
std::string AniWebviewControllerTest::gStringNewUtf8LastStr = "";
std::string AniWebviewControllerTest::gLastCreatedUtf8 = "";
bool AniWebviewControllerTest::g_setSiteIsolationModeShouldFail = false;
bool AniWebviewControllerTest::g_referenceIsNullShouldFail = false;
ani_boolean AniWebviewControllerTest::g_referenceIsNullResult = ANI_FALSE;

using OHOS::NWeb::OnActive;
using OHOS::NWeb::OnInactive;
using OHOS::NWebError::INIT_ERROR;
using OHOS::NWebError::INVALID_ORIGIN;
using OHOS::NWeb::SetWebSiteConfigCallback;
using OHOS::NWeb::SetGlobalWebSiteConfigCallback;
using OHOS::NWeb::GetWebId;
using OHOS::NWeb::InnerGetWebId;
using OHOS::NWeb::GetAttachState;
using OHOS::NWeb::OnControllerAttachStateChange;
using OHOS::NWeb::OffControllerAttachStateChange;
using OHOS::NWeb::WaitForAttachedPromise;
using OHOS::NWeb::SetWebDetach;
using OHOS::NWeb::SetRenderProcessMode;
using OHOS::NWeb::GetRenderProcessMode;
using OHOS::NWeb::InitializeWebEngine;
using OHOS::NWeb::PauseAllTimers;
using OHOS::NWeb::ResumeAllTimers;
using OHOS::NWeb::SerializeWebState;
using OHOS::NWeb::TerminateRenderProcess;
using OHOS::NWebError::PARAM_CHECK_ERROR;
using OHOS::NWeb::GetSiteIsolationMode;
using OHOS::NWeb::SetSiteIsolationMode;
using OHOS::NWeb::EnableAdvancedSecurityMode;
using OHOS::NWeb::ParseSecurityOptions;
using OHOS::NWeb::SetWebDestroyMode;
using OHOS::NWeb::ZoomOut;
using OHOS::NWeb::ZoomIn;
using OHOS::NWeb::Zoom;
using OHOS::NWeb::SetZoomFactor;
using OHOS::NWeb::GetZoomFactor;
using OHOS::NWeb::GetPageOffset;
using OHOS::NWeb::PageDown;
using OHOS::NWeb::PageUp;
using OHOS::NWeb::GetLastHitTest;
using OHOS::NWeb::GetScrollOffset;
using OHOS::NWeb::SlideScroll;
using OHOS::NWeb::RequestFocus;
using OHOS::NWeb::SetScrollbarMode;
using OHOS::NWeb::GetScrollable;
using OHOS::NWeb::ExecuteAIPageCommand;
using OHOS::NWebError::COMMAND_FORMAT_ERROR;
using OHOS::NWeb::SetDataDirectorySuffix;
using OHOS::NWeb::GetDataDirectorySuffix;
using OHOS::NWebError::SUFFIX_ALREADY_SET;
using OHOS::NWebError::ENGINE_ALREADY_INITIALIZED;
using OHOS::NWeb::SetNavigationEntryUserData;
using OHOS::NWeb::GetNavigationEntryUserData;
using OHOS::NWeb::RemoveNavigationEntryUserData;

/**
 * @tc.name: ExecuteAIPageCommand_CommandFormatError
 * @tc.desc: ExecuteAIPageCommand rejects command strings that are not JSON objects.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, ExecuteAIPageCommand_CommandFormatError)
{
    ani_env* env = GetMockEnv();

    OHOS::NWeb::AniParseUtils::g_parseStringValue = "invalid json";
    ani_object result = ExecuteAIPageCommand(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_EQ(result, nullptr);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), COMMAND_FORMAT_ERROR);

    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "[]";
    result = ExecuteAIPageCommand(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_EQ(result, nullptr);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), COMMAND_FORMAT_ERROR);
}

/**
 * @tc.name: OnActive_Success
 * @tc.desc: OnActive.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, OnActive_Success)
{
    ani_env* env = GetMockEnv();
    OnActive(env, reinterpret_cast<ani_object>(testController_));

    EXPECT_FALSE(WasErrorThrown());
    EXPECT_TRUE(testController_->WasOnActiveCalled());
}

/**
 * @tc.name: OnActive_ErrorScenarios
 * @tc.desc: OnActive.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, OnActive_ErrorScenarios)
{
    // env is nullptr
    OnActive(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());
    OHOS::NWeb::AniBusinessError::Reset();

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    OnActive(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    env = GetMockEnv();
    OnActive(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    EXPECT_FALSE(testController_->WasOnActiveCalled());
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: OnInactive_Success
 * @tc.desc: OnInactive.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, OnInactive_Success)
{
    ani_env* env = GetMockEnv();
    OnInactive(env, reinterpret_cast<ani_object>(testController_));

    EXPECT_FALSE(WasErrorThrown());
    EXPECT_TRUE(testController_->WasOnInactiveCalled());
}

/**
 * @tc.name: OnInactive_ErrorScenarios
 * @tc.desc: OnInactive.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, OnInactive_ErrorScenarios)
{
    // env is nullptr
    OnInactive(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());
    OHOS::NWeb::AniBusinessError::Reset();

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    OnInactive(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    env = GetMockEnv();
    OnInactive(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    EXPECT_FALSE(testController_->WasOnInactiveCalled());
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: GetWebId_Success
 * @tc.desc: GetWebId.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetWebId_Success)
{
    testController_->SetWebId(TEST_WEB_ID);
    ani_env* env = GetMockEnv();
    ani_int result = GetWebId(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, TEST_WEB_ID);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: GetWebId_ErrorScenarios
 * @tc.desc: GetWebId.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetWebId_ErrorScenarios)
{
    // env is nullptr
    ani_int result = GetWebId(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, INVALID_WEB_ID);

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    result = GetWebId(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_EQ(result, INVALID_WEB_ID);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    result = GetWebId(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, INVALID_WEB_ID);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: InnerGetWebId_Success
 * @tc.desc: InnerGetWebId.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, InnerGetWebId_Success)
{
    testController_->SetWebId(TEST_WEB_ID);
    ani_env* env = GetMockEnv();
    ani_int result = InnerGetWebId(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, TEST_WEB_ID);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: InnerGetWebId_ErrorScenarios
 * @tc.desc: InnerGetWebId.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, InnerGetWebId_ErrorScenarios)
{
    // env is nullptr
    ani_int result = InnerGetWebId(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, INVALID_WEB_ID);

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    result = InnerGetWebId(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_EQ(result, INVALID_WEB_ID);
    EXPECT_FALSE(WasErrorThrown());
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    result = InnerGetWebId(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, INVALID_WEB_ID);
    EXPECT_FALSE(WasErrorThrown());
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: GetAttachState_Success
 * @tc.desc: GetAttachState.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetAttachState_Success)
{
    ani_env* env = CreateMockAniEnv();
    GetAttachState(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: GetAttachState_ControllerIsNull
 * @tc.desc: GetAttachState.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetAttachState_ControllerIsNull)
{
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = CreateMockAniEnv();
    ani_enum_item result = GetAttachState(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_EQ(result, nullptr);
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;
}

/**
 * @tc.name: GetAttachState_ErrorScenarios
 * @tc.desc: GetAttachState.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetAttachState_ErrorScenarios)
{
    // env is nullptr
    ani_enum_item result = GetAttachState(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);

    // FindEnum fails
    g_findEnumShouldFail = true;
    ani_env* env = CreateMockAniEnv();
    result = GetAttachState(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);
    g_findEnumShouldFail = false;

    // Enum_GetEnumItemByIndex fails
    g_enumGetItemShouldFail = true;
    result = GetAttachState(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);
    g_enumGetItemShouldFail = false;
}

/**
 * @tc.name: OnControllerAttachStateChange_Success
 * @tc.desc: OnControllerAttachStateChange.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, OnControllerAttachStateChange_Success)
{
    // Set Mock return value: callback is function, not undefined
    g_referenceIsUndefinedResult = ANI_FALSE;
    OHOS::NWeb::AniParseUtils::g_isFunctionResult = true;

    ani_env* env = CreateMockAniEnv();
    ani_object callback = GetMockObject(POOL_INDEX_CALLBACK);
    OnControllerAttachStateChange(env, reinterpret_cast<ani_object>(testController_), callback);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: OnControllerAttachStateChange_ErrorScenarios
 * @tc.desc: OnControllerAttachStateChange.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, OnControllerAttachStateChange_ErrorScenarios)
{
    ani_object callback = GetMockObject(POOL_INDEX_CALLBACK);

    // env is nullptr
    OnControllerAttachStateChange(nullptr, reinterpret_cast<ani_object>(testController_), callback);
    // Function returns directly, no exception thrown
    EXPECT_FALSE(WasErrorThrown());

    // Reference_IsUndefined fails
    g_referenceIsUndefinedShouldFail = true;
    ani_env* env = CreateMockAniEnv();
    OnControllerAttachStateChange(env, reinterpret_cast<ani_object>(testController_), callback);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_referenceIsUndefinedShouldFail = false;

    // callback is undefined
    g_referenceIsUndefinedResult = ANI_TRUE;
    env = CreateMockAniEnv();
    OnControllerAttachStateChange(env, reinterpret_cast<ani_object>(testController_), callback);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_referenceIsUndefinedResult = ANI_FALSE;

    // callback type error (not function)
    OHOS::NWeb::AniParseUtils::g_isFunctionResult = false;
    env = CreateMockAniEnv();
    OnControllerAttachStateChange(env, reinterpret_cast<ani_object>(testController_), callback);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_isFunctionResult = true;

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    env = CreateMockAniEnv();
    OnControllerAttachStateChange(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)),
        callback);
    // Function returns directly, no exception thrown
    EXPECT_FALSE(WasErrorThrown());
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;
}

/**
 * @tc.name: OffControllerAttachStateChange_Success
 * @tc.desc: OffControllerAttachStateChange.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, OffControllerAttachStateChange_Success)
{
    // Set Mock return value: callback is function, not undefined
    g_referenceIsUndefinedResult = ANI_FALSE;
    OHOS::NWeb::AniParseUtils::g_isFunctionResult = true;

    ani_env* env = CreateMockAniEnv();
    ani_object callback = GetMockObject(POOL_INDEX_CALLBACK);
    OffControllerAttachStateChange(env, reinterpret_cast<ani_object>(testController_), callback);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: OffControllerAttachStateChange_ErrorScenarios
 * @tc.desc: OffControllerAttachStateChange.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, OffControllerAttachStateChange_ErrorScenarios)
{
    ani_object callback = GetMockObject(POOL_INDEX_CALLBACK);

    // env is nullptr
    OffControllerAttachStateChange(nullptr, reinterpret_cast<ani_object>(testController_), callback);
    // Function returns directly, no exception thrown
    EXPECT_FALSE(WasErrorThrown());

    // Reference_IsUndefined fails
    g_referenceIsUndefinedShouldFail = true;
    ani_env* env = CreateMockAniEnv();
    OffControllerAttachStateChange(env, reinterpret_cast<ani_object>(testController_), callback);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_referenceIsUndefinedShouldFail = false;

    // callback is undefined (valid case, should not throw error)
    g_referenceIsUndefinedResult = ANI_TRUE;
    env = CreateMockAniEnv();
    OffControllerAttachStateChange(env, reinterpret_cast<ani_object>(testController_), callback);
    // undefined callback is valid
    EXPECT_FALSE(WasErrorThrown());
    g_referenceIsUndefinedResult = ANI_FALSE;

    // callback is neither undefined nor function (type error)
    g_referenceIsUndefinedResult = ANI_FALSE;
    OHOS::NWeb::AniParseUtils::g_isFunctionResult = false;
    env = CreateMockAniEnv();
    OffControllerAttachStateChange(env, reinterpret_cast<ani_object>(testController_), callback);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_isFunctionResult = true;

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    env = CreateMockAniEnv();
    OffControllerAttachStateChange(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)),
        callback);
    // Function returns directly, no exception thrown
    EXPECT_FALSE(WasErrorThrown());
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;
}

/**
 * @tc.name: WaitForAttachedPromise_Success
 * @tc.desc: WaitForAttachedPromise.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, WaitForAttachedPromise_Success)
{
    ani_env* env = CreateMockAniEnv();
    ani_int timeout = TEST_TIMEOUT_MS;
    ani_object result = WaitForAttachedPromise(env, reinterpret_cast<ani_object>(testController_), timeout);
    // Promise object should be created
    EXPECT_NE(result, nullptr);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: WaitForAttachedPromise_ErrorScenarios
 * @tc.desc: WaitForAttachedPromise.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, WaitForAttachedPromise_ErrorScenarios)
{
    ani_int timeout = TEST_TIMEOUT_MS;

    // env is nullptr
    ani_object result = WaitForAttachedPromise(nullptr, reinterpret_cast<ani_object>(testController_), timeout);
    EXPECT_EQ(result, nullptr);

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = CreateMockAniEnv();
    result = WaitForAttachedPromise(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)),
        timeout);
    EXPECT_EQ(result, nullptr);
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // Promise_New fails
    g_promiseNewShouldFail = true;
    env = CreateMockAniEnv();
    result = WaitForAttachedPromise(env, reinterpret_cast<ani_object>(testController_), timeout);
    EXPECT_EQ(result, nullptr);
    g_promiseNewShouldFail = false;
}

/**
 * @tc.name: SetWebDetach_Success
 * @tc.desc: SetWebDetach.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetWebDetach_Success)
{
    ani_env* env = GetMockEnv();
    ani_int nwebId = 100;
    SetWebDetach(env, reinterpret_cast<ani_object>(testController_), nwebId);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: SetWebDetach_ErrorScenarios
 * @tc.desc: SetWebDetach.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetWebDetach_ErrorScenarios)
{
    ani_int nwebId = 100;

    // env is nullptr
    SetWebDetach(nullptr, reinterpret_cast<ani_object>(testController_), nwebId);
    EXPECT_FALSE(WasErrorThrown());

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    SetWebDetach(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)), nwebId);
    EXPECT_FALSE(WasErrorThrown());
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;
}

/**
 * @tc.name: SetRenderProcessMode_Success
 * @tc.desc: SetRenderProcessMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetRenderProcessMode_Success)
{
    // Set Mock return value: mode is not undefined, EnumItem_GetValue_Int succeeds
    g_referenceIsUndefinedResult = ANI_FALSE;
    // RenderProcessMode enum value
    g_enumItemGetValueResult = 1;

    ani_env* env = CreateMockAniEnv();
    ani_enum_item mode = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_MODE));
    SetRenderProcessMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: SetRenderProcessMode_ErrorScenarios
 * @tc.desc: SetRenderProcessMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetRenderProcessMode_ErrorScenarios)
{
    ani_enum_item mode = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_MODE));

    // env is nullptr
    SetRenderProcessMode(nullptr, reinterpret_cast<ani_object>(testController_), mode);
    // Function returns directly, no exception thrown
    EXPECT_FALSE(WasErrorThrown());

    // mode is undefined (valid case, return directly)
    g_referenceIsUndefinedResult = ANI_TRUE;
    ani_env* env = CreateMockAniEnv();
    SetRenderProcessMode(env, reinterpret_cast<ani_object>(testController_), nullptr);
    EXPECT_FALSE(WasErrorThrown());
    g_referenceIsUndefinedResult = ANI_FALSE;

    // Reference_IsUndefined fails
    g_referenceIsUndefinedShouldFail = true;
    env = CreateMockAniEnv();
    SetRenderProcessMode(env, reinterpret_cast<ani_object>(testController_), mode);
    // Function returns directly, no exception thrown
    EXPECT_FALSE(WasErrorThrown());
    g_referenceIsUndefinedShouldFail = false;

    // EnumItem_GetValue_Int fails
    g_enumItemGetValueShouldFail = true;
    env = CreateMockAniEnv();
    SetRenderProcessMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_enumItemGetValueShouldFail = false;
}

/**
 * @tc.name: GetRenderProcessMode_Success
 * @tc.desc: GetRenderProcessMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetRenderProcessMode_Success)
{
    ani_env* env = CreateMockAniEnv();
    ani_enum_item result = GetRenderProcessMode(env, reinterpret_cast<ani_object>(testController_));
    // Should return valid enum_item
    EXPECT_NE(result, nullptr);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: GetRenderProcessMode_ErrorScenarios
 * @tc.desc: GetRenderProcessMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetRenderProcessMode_ErrorScenarios)
{
    // env is nullptr
    ani_enum_item result = GetRenderProcessMode(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);

    // FindEnum fails
    g_findEnumShouldFail = true;
    ani_env* env = CreateMockAniEnv();
    result = GetRenderProcessMode(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);
    g_findEnumShouldFail = false;

    // Enum_GetEnumItemByIndex fails
    g_enumGetItemShouldFail = true;
    env = CreateMockAniEnv();
    result = GetRenderProcessMode(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);
    g_enumGetItemShouldFail = false;
}

/**
 * @tc.name: InitializeWebEngine_Success
 * @tc.desc: InitializeWebEngine.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, InitializeWebEngine_Success)
{
    ani_env* env = GetMockEnv();
    ani_object aniClass = GetMockObject(POOL_INDEX_ANI_CLASS);
    InitializeWebEngine(env, aniClass);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: InitializeWebEngine_EnvIsNull
 * @tc.desc: InitializeWebEngine.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, InitializeWebEngine_EnvIsNull)
{
    ani_object aniClass = GetMockObject(POOL_INDEX_ANI_CLASS);
    InitializeWebEngine(nullptr, aniClass);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: PauseAllTimers_Success
 * @tc.desc: PauseAllTimers.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, PauseAllTimers_Success)
{
    ani_env* env = GetMockEnv();
    PauseAllTimers(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: PauseAllTimers_EnvIsNull
 * @tc.desc: PauseAllTimers.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, PauseAllTimers_EnvIsNull)
{
    PauseAllTimers(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: ResumeAllTimers_Success
 * @tc.desc: ResumeAllTimers.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, ResumeAllTimers_Success)
{
    ani_env* env = GetMockEnv();
    ResumeAllTimers(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: ResumeAllTimers_EnvIsNull
 * @tc.desc: ResumeAllTimers.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, ResumeAllTimers_EnvIsNull)
{
    ResumeAllTimers(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: SerializeWebState_Success
 * @tc.desc: SerializeWebState.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SerializeWebState_Success)
{
    ani_env* env = CreateMockAniEnv();
    ani_object result = SerializeWebState(env, reinterpret_cast<ani_object>(testController_));
    // Should return ArrayBuffer object
    EXPECT_NE(result, nullptr);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: SerializeWebState_ErrorScenarios
 * @tc.desc: SerializeWebState.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SerializeWebState_ErrorScenarios)
{
    // env is nullptr
    ani_object result = SerializeWebState(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = CreateMockAniEnv();
    result = SerializeWebState(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_EQ(result, nullptr);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    env = CreateMockAniEnv();
    result = SerializeWebState(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);

    // CreateArrayBuffer fails
    g_createArrayBufferShouldFail = true;
    env = CreateMockAniEnv();
    result = SerializeWebState(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);
    g_createArrayBufferShouldFail = false;
}

/**
 * @tc.name: TerminateRenderProcess_Success
 * @tc.desc: TerminateRenderProcess.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, TerminateRenderProcess_Success)
{
    ani_env* env = GetMockEnv();
    TerminateRenderProcess(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: TerminateRenderProcess_ErrorScenarios
 * @tc.desc: TerminateRenderProcess.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, TerminateRenderProcess_ErrorScenarios)
{
    // env is nullptr
    ani_boolean result = TerminateRenderProcess(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, ANI_FALSE);

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    result = TerminateRenderProcess(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_EQ(result, ANI_FALSE);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    result = TerminateRenderProcess(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, ANI_FALSE);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);

    // TerminateRenderProcess fails
    OHOS::NWeb::WebviewController::g_terminateRenderProcessShouldFail = true;
    env = GetMockEnv();
    result = TerminateRenderProcess(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, ANI_FALSE);
    OHOS::NWeb::WebviewController::g_terminateRenderProcessShouldFail = false;
}

/**
 * @tc.name: GetSiteIsolationMode_Success
 * @tc.desc: GetSiteIsolationMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetSiteIsolationMode_Success)
{
    ani_env* env = CreateMockAniEnv();
    ani_enum_item result = GetSiteIsolationMode(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_NE(result, nullptr);
}

/**
 * @tc.name: GetSiteIsolationMode_ErrorScenarios
 * @tc.desc: GetSiteIsolationMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetSiteIsolationMode_ErrorScenarios)
{
    // env is nullptr
    ani_enum_item result = GetSiteIsolationMode(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);

    // FindEnum fails
    g_findEnumShouldFail = true;
    ani_env* env = CreateMockAniEnv();
    result = GetSiteIsolationMode(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);
    g_findEnumShouldFail = false;

    // Enum_GetEnumItemByIndex fails
    g_enumGetItemShouldFail = true;
    result = GetSiteIsolationMode(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);
    g_enumGetItemShouldFail = false;
}

/**
 * @tc.name: SetSiteIsolationMode_Success
 * @tc.desc: SetSiteIsolationMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetSiteIsolationMode_Success)
{
    // Set Mock return value: mode is not undefined
    g_referenceIsUndefinedResult = ANI_FALSE;
    // SiteIsolationMode enum value
    g_enumItemGetValueResult = 0;

    ani_env* env = CreateMockAniEnv();
    ani_enum_item mode = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_MODE));
    SetSiteIsolationMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: SetSiteIsolationMode_ErrorScenarios
 * @tc.desc: SetSiteIsolationMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetSiteIsolationMode_ErrorScenarios)
{
    ani_enum_item mode = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_MODE));

    // env is nullptr
    SetSiteIsolationMode(nullptr, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_FALSE(WasErrorThrown());

    // mode is undefined
    g_referenceIsUndefinedResult = ANI_TRUE;
    ani_env* env = CreateMockAniEnv();
    SetSiteIsolationMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_referenceIsUndefinedResult = ANI_FALSE;

    // Reference_IsUndefined fails
    g_referenceIsUndefinedShouldFail = true;
    SetSiteIsolationMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_referenceIsUndefinedShouldFail = false;

    // EnumItem_GetValue_Int fails
    g_enumItemGetValueShouldFail = true;
    SetSiteIsolationMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_enumItemGetValueShouldFail = false;

    // mode value out of range (less than PARTIAL)
    g_enumItemGetValueResult = static_cast<ani_int>(OHOS::NWeb::SiteIsolationMode::PARTIAL) - 1;
    SetSiteIsolationMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_enumItemGetValueResult = 0;

    // mode value out of range (greater than STRICT)
    g_enumItemGetValueResult = static_cast<ani_int>(OHOS::NWeb::SiteIsolationMode::STRICT) + 1;
    SetSiteIsolationMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_enumItemGetValueResult = 0;
}

/**
 * @tc.name: SetWebDestroyMode_Success
 * @tc.desc: SetWebDestroyMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetWebDestroyMode_Success)
{
    // Set Mock return value: mode is not undefined
    g_referenceIsUndefinedResult = ANI_FALSE;
    // WebDestroyMode enum value
    g_enumItemGetValueResult = 0;

    ani_env* env = CreateMockAniEnv();
    ani_enum_item mode = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_MODE));
    SetWebDestroyMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: SetWebDestroyMode_ErrorScenarios
 * @tc.desc: SetWebDestroyMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetWebDestroyMode_ErrorScenarios)
{
    ani_enum_item mode = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_MODE));

    // env is nullptr
    SetWebDestroyMode(nullptr, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_FALSE(WasErrorThrown());

    // mode is undefined
    g_referenceIsUndefinedResult = ANI_TRUE;
    ani_env* env = CreateMockAniEnv();
    SetWebDestroyMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_referenceIsUndefinedResult = ANI_FALSE;

    // Reference_IsUndefined fails
    g_referenceIsUndefinedShouldFail = true;
    SetWebDestroyMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_referenceIsUndefinedShouldFail = false;

    // EnumItem_GetValue_Int fails
    g_enumItemGetValueShouldFail = true;
    SetWebDestroyMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_enumItemGetValueShouldFail = false;

    // mode value out of range (less than NORMAL_MODE)
    g_enumItemGetValueResult = static_cast<ani_int>(OHOS::NWeb::WebDestroyMode::NORMAL_MODE) - 1;
    SetWebDestroyMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_enumItemGetValueResult = 0;

    // mode value out of range (greater than FAST_MODE)
    g_enumItemGetValueResult = static_cast<ani_int>(OHOS::NWeb::WebDestroyMode::FAST_MODE) + 1;
    SetWebDestroyMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_enumItemGetValueResult = 0;
}

/**
 * @tc.name: GetScrollable_Success
 * @tc.desc: GetScrollable.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetScrollable_Success)
{
    ani_env* env = GetMockEnv();
    ani_boolean result = GetScrollable(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_EQ(result, ANI_TRUE);
}

/**
 * @tc.name: GetScrollable_ErrorScenarios
 * @tc.desc: GetScrollable.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetScrollable_ErrorScenarios)
{
    // env is nullptr
    ani_boolean result = GetScrollable(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_EQ(result, ANI_TRUE);

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    result = GetScrollable(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    EXPECT_EQ(result, ANI_TRUE);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    result = GetScrollable(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    EXPECT_EQ(result, ANI_TRUE);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: RequestFocus_Success
 * @tc.desc: RequestFocus.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, RequestFocus_Success)
{
    ani_env* env = GetMockEnv();
    RequestFocus(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(testController_->WasRequestFocusCalled());
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: RequestFocus_ErrorScenarios
 * @tc.desc: RequestFocus.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, RequestFocus_ErrorScenarios)
{
    // env is nullptr
    RequestFocus(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    RequestFocus(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    RequestFocus(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: SlideScroll_Success
 * @tc.desc: SlideScroll.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SlideScroll_Success)
{
    ani_env* env = GetMockEnv();
    SlideScroll(env, reinterpret_cast<ani_object>(testController_), 0, 0);
    EXPECT_TRUE(testController_->WasSlideScrollCalled());
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: SlideScroll_ErrorScenarios
 * @tc.desc: SlideScroll.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SlideScroll_ErrorScenarios)
{
    // env is nullptr
    SlideScroll(nullptr, reinterpret_cast<ani_object>(testController_), 0, 0);
    EXPECT_FALSE(WasErrorThrown());

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    SlideScroll(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)), 0, 0);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    SlideScroll(env, reinterpret_cast<ani_object>(testController_), 0, 0);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: PageUp_Success
 * @tc.desc: PageUp.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, PageUp_Success)
{
    ani_env* env = GetMockEnv();
    PageUp(env, reinterpret_cast<ani_object>(testController_), ANI_TRUE);
    EXPECT_TRUE(testController_->WasPageUpCalled());
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: PageUp_ErrorScenarios
 * @tc.desc: PageUp.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, PageUp_ErrorScenarios)
{
    // env is nullptr
    PageUp(nullptr, reinterpret_cast<ani_object>(testController_), ANI_TRUE);
    EXPECT_FALSE(WasErrorThrown());

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    PageUp(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)), ANI_TRUE);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    PageUp(env, reinterpret_cast<ani_object>(testController_), ANI_TRUE);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: PageDown_Success
 * @tc.desc: PageDown.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, PageDown_Success)
{
    ani_env* env = GetMockEnv();
    PageDown(env, reinterpret_cast<ani_object>(testController_), ANI_FALSE);
    EXPECT_TRUE(testController_->WasPageDownCalled());
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: PageDown_ErrorScenarios
 * @tc.desc: PageDown.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, PageDown_ErrorScenarios)
{
    // env is nullptr
    PageDown(nullptr, reinterpret_cast<ani_object>(testController_), ANI_FALSE);
    EXPECT_FALSE(WasErrorThrown());

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    PageDown(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)), ANI_FALSE);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    PageDown(env, reinterpret_cast<ani_object>(testController_), ANI_FALSE);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: ZoomOut_Success
 * @tc.desc: ZoomOut.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, ZoomOut_Success)
{
    ani_env* env = GetMockEnv();
    ZoomOut(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(testController_->WasZoomOutCalled());
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: ZoomOut_ErrorScenarios
 * @tc.desc: ZoomOut.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, ZoomOut_ErrorScenarios)
{
    // env is nullptr
    ZoomOut(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    ZoomOut(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    ZoomOut(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);

    // ZoomOut returns NWEB_ERROR
    testController_->SetZoomOutReturnValue(OHOS::NWeb::NWEB_ERROR);
    ZoomOut(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());
    testController_->Reset();
    SetControllerInitialized(true);

    // ZoomOut returns other error code
    testController_->SetZoomOutReturnValue(OHOS::NWeb::PARAM_CHECK_ERROR);
    ZoomOut(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), OHOS::NWeb::PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    testController_->Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: ZoomIn_Success
 * @tc.desc: ZoomIn.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, ZoomIn_Success)
{
    ani_env* env = GetMockEnv();
    ZoomIn(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(testController_->WasZoomInCalled());
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: ZoomIn_ErrorScenarios
 * @tc.desc: ZoomIn.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, ZoomIn_ErrorScenarios)
{
    // env is nullptr
    ZoomIn(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    ZoomIn(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    ZoomIn(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);

    // ZoomIn returns NWEB_ERROR
    testController_->SetZoomInReturnValue(OHOS::NWeb::NWEB_ERROR);
    ZoomIn(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());
    testController_->Reset();
    SetControllerInitialized(true);

    // ZoomIn returns other error code
    testController_->SetZoomInReturnValue(OHOS::NWeb::PARAM_CHECK_ERROR);
    ZoomIn(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), OHOS::NWeb::PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    testController_->Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: Zoom_Success
 * @tc.desc: Zoom.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, Zoom_Success)
{
    ani_env* env = GetMockEnv();
    Zoom(env, reinterpret_cast<ani_object>(testController_), 0);
    EXPECT_TRUE(testController_->WasZoomCalled());
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: Zoom_ErrorScenarios
 * @tc.desc: Zoom.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, Zoom_ErrorScenarios)
{
    // env is nullptr
    Zoom(nullptr, reinterpret_cast<ani_object>(testController_), 0);
    EXPECT_FALSE(WasErrorThrown());

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    Zoom(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)), 0);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    Zoom(env, reinterpret_cast<ani_object>(testController_), 0);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);

    // Zoom returns NWEB_ERROR
    testController_->SetZoomReturnValue(OHOS::NWeb::NWEB_ERROR);
    Zoom(env, reinterpret_cast<ani_object>(testController_), 0);
    EXPECT_FALSE(WasErrorThrown());
    testController_->Reset();
    SetControllerInitialized(true);

    // Zoom returns other error code
    testController_->SetZoomReturnValue(OHOS::NWeb::PARAM_CHECK_ERROR);
    Zoom(env, reinterpret_cast<ani_object>(testController_), 0);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), OHOS::NWeb::PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    testController_->Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: SetZoomFactor_Success
 * @tc.desc: SetZoomFactor forwards a finite factor to the controller.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetZoomFactor_Success)
{
    ani_env* env = GetMockEnv();
    constexpr ani_double zoomFactor = 1.370000000123;
    SetZoomFactor(env, reinterpret_cast<ani_object>(testController_), zoomFactor);
    EXPECT_TRUE(testController_->WasSetZoomFactorCalled());
    EXPECT_DOUBLE_EQ(testController_->GetLastZoomFactorArg(), zoomFactor);
    EXPECT_FALSE(WasErrorThrown());
    testController_->Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: SetZoomFactor_ErrorScenarios
 * @tc.desc: SetZoomFactor error scenarios.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetZoomFactor_ErrorScenarios)
{
    // env is nullptr
    SetZoomFactor(nullptr, reinterpret_cast<ani_object>(testController_), 1.5);
    EXPECT_FALSE(WasErrorThrown());

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    SetZoomFactor(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)), 1.5);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    SetZoomFactor(env, reinterpret_cast<ani_object>(testController_), 1.5);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);

    // NaN factor
    SetZoomFactor(env, reinterpret_cast<ani_object>(testController_),
                  std::numeric_limits<ani_double>::quiet_NaN());
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), OHOS::NWeb::PARAM_CHECK_ERROR);
    EXPECT_FALSE(testController_->WasSetZoomFactorCalled());
    OHOS::NWeb::AniBusinessError::Reset();

    // infinity factor
    SetZoomFactor(env, reinterpret_cast<ani_object>(testController_),
                  std::numeric_limits<ani_double>::infinity());
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), OHOS::NWeb::PARAM_CHECK_ERROR);
    EXPECT_FALSE(testController_->WasSetZoomFactorCalled());
    OHOS::NWeb::AniBusinessError::Reset();

    // negative infinity factor
    SetZoomFactor(env, reinterpret_cast<ani_object>(testController_),
                  -std::numeric_limits<ani_double>::infinity());
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), OHOS::NWeb::PARAM_CHECK_ERROR);
    EXPECT_FALSE(testController_->WasSetZoomFactorCalled());
    OHOS::NWeb::AniBusinessError::Reset();

    // SetZoomFactor returns NWEB_ERROR
    testController_->SetZoomFactorReturnValue(OHOS::NWeb::NWEB_ERROR);
    SetZoomFactor(env, reinterpret_cast<ani_object>(testController_), 2.0);
    EXPECT_FALSE(WasErrorThrown());
    testController_->Reset();
    SetControllerInitialized(true);

    // SetZoomFactor returns other error code
    testController_->SetZoomFactorReturnValue(OHOS::NWeb::PARAM_CHECK_ERROR);
    SetZoomFactor(env, reinterpret_cast<ani_object>(testController_), 2.0);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), OHOS::NWeb::PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    testController_->Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: GetZoomFactor_Default
 * @tc.desc: GetZoomFactor returns 1.0 before a zoom factor is set.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetZoomFactor_Default)
{
    ani_env* env = GetMockEnv();
    ani_double factor = GetZoomFactor(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_DOUBLE_EQ(static_cast<double>(factor), 1.0);
    EXPECT_TRUE(testController_->WasGetZoomFactorCalled());
    EXPECT_FALSE(WasErrorThrown());
    testController_->Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: GetZoomFactor_Success
 * @tc.desc: GetZoomFactor returns the current factor.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetZoomFactor_Success)
{
    ani_env* env = GetMockEnv();
    constexpr ani_double zoomFactor = 1.5;
    testController_->SetZoomFactorMockValue(zoomFactor);
    ani_double factor = GetZoomFactor(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_DOUBLE_EQ(static_cast<double>(factor), static_cast<double>(zoomFactor));
    EXPECT_TRUE(testController_->WasGetZoomFactorCalled());
    EXPECT_FALSE(WasErrorThrown());
    testController_->Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: GetZoomFactor_ErrorScenarios
 * @tc.desc: GetZoomFactor error scenarios.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetZoomFactor_ErrorScenarios)
{
    // env is nullptr
    GetZoomFactor(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    GetZoomFactor(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    GetZoomFactor(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);

    // GetZoomFactor returns NWEB_ERROR
    testController_->SetGetZoomFactorReturnValue(OHOS::NWeb::NWEB_ERROR);
    ani_double factor = GetZoomFactor(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_DOUBLE_EQ(static_cast<double>(factor), 0.0);
    EXPECT_FALSE(WasErrorThrown());
    testController_->Reset();
    SetControllerInitialized(true);

    // GetZoomFactor returns other error code
    testController_->SetGetZoomFactorReturnValue(OHOS::NWeb::PARAM_CHECK_ERROR);
    factor = GetZoomFactor(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), OHOS::NWeb::PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    testController_->Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: GetScrollOffset_Success
 * @tc.desc: GetScrollOffset.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetScrollOffset_Success)
{
    ani_env* env = CreateMockAniEnv();
    ani_object result = GetScrollOffset(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(testController_->WasGetScrollOffsetCalled());
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_NE(result, nullptr);
}

/**
 * @tc.name: GetScrollOffset_ErrorScenarios
 * @tc.desc: GetScrollOffset.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetScrollOffset_ErrorScenarios)
{
    // env is nullptr
    ani_object result = GetScrollOffset(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_EQ(result, nullptr);

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    result = GetScrollOffset(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    EXPECT_EQ(result, nullptr);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    result = GetScrollOffset(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    EXPECT_EQ(result, nullptr);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: GetLastHitTest_Success
 * @tc.desc: GetLastHitTest.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetLastHitTest_Success)
{
    ani_env* env = CreateMockAniEnv();
    ani_object result = GetLastHitTest(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(testController_->WasGetLastHitTestCalled());
    EXPECT_NE(result, nullptr);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: GetLastHitTest_ErrorScenarios
 * @tc.desc: GetLastHitTest.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetLastHitTest_ErrorScenarios)
{
    // env is nullptr
    ani_object result = GetLastHitTest(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    result = GetLastHitTest(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    result = GetLastHitTest(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);

    // CreateObjectVoid fails
    OHOS::NWeb::AniParseUtils::g_createObjectVoidShouldFail = true;
    result = GetLastHitTest(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(testController_->WasGetLastHitTestCalled());
    EXPECT_EQ(result, nullptr);
    EXPECT_FALSE(WasErrorThrown());
    OHOS::NWeb::AniParseUtils::g_createObjectVoidShouldFail = false;
}

/**
 * @tc.name: SetScrollbarMode_Success
 * @tc.desc: SetScrollbarMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetScrollbarMode_Success)
{
    // Test with valid mode value
    g_referenceIsUndefinedResult = ANI_FALSE;
    g_enumItemGetValueResult = 1;  // Valid scrollbar mode
    ani_env* env = CreateMockAniEnv();
    ani_enum_item mode = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_MODE));
    SetScrollbarMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: SetScrollbarMode_ErrorScenarios
 * @tc.desc: SetScrollbarMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetScrollbarMode_ErrorScenarios)
{
    ani_enum_item mode = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_MODE));

    // env is nullptr
    SetScrollbarMode(nullptr, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_FALSE(WasErrorThrown());

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = CreateMockAniEnv();
    SetScrollbarMode(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    SetScrollbarMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);

    // mode is undefined
    g_referenceIsUndefinedResult = ANI_TRUE;
    SetScrollbarMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_FALSE(WasErrorThrown());
    g_referenceIsUndefinedResult = ANI_FALSE;

    // Reference_IsUndefined fails
    g_referenceIsUndefinedShouldFail = true;
    SetScrollbarMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_FALSE(WasErrorThrown());
    g_referenceIsUndefinedShouldFail = false;

    // EnumItem_GetValue_Int fails
    g_enumItemGetValueShouldFail = true;
    SetScrollbarMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_enumItemGetValueShouldFail = false;

    // mode value out of range (less than OVERLAY_LAYOUT_SCROLLBAR)
    g_enumItemGetValueResult = static_cast<ani_int>(OHOS::NWeb::ScrollbarMode::OVERLAY_LAYOUT_SCROLLBAR) - 1;
    SetScrollbarMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();

    // mode value out of range (greater than OVERLAY_VISUAL_SCROLLBAR)
    g_enumItemGetValueResult = static_cast<ani_int>(OHOS::NWeb::ScrollbarMode::OVERLAY_VISUAL_SCROLLBAR) + 1;
    SetScrollbarMode(env, reinterpret_cast<ani_object>(testController_), mode);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_enumItemGetValueResult = 0;
}

/**
 * @tc.name: GetPageOffset_Success
 * @tc.desc: GetPageOffset.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetPageOffset_Success)
{
    ani_env* env = CreateMockAniEnv();
    ani_object result = GetPageOffset(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(testController_->WasGetPageOffsetCalled());
    EXPECT_NE(result, nullptr);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: GetPageOffset_ErrorScenarios
 * @tc.desc: GetPageOffset.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetPageOffset_ErrorScenarios)
{
    // env is nullptr
    ani_object result = GetPageOffset(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_FALSE(WasErrorThrown());

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    result = GetPageOffset(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    result = GetPageOffset(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);

    // CreateObjectVoid fails
    OHOS::NWeb::AniParseUtils::g_createObjectVoidShouldFail = true;
    env = GetMockEnv();
    result = GetPageOffset(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);
    EXPECT_FALSE(WasErrorThrown());
    OHOS::NWeb::AniParseUtils::g_createObjectVoidShouldFail = false;

    // Object_SetPropertyByName_Double fails on 'x' property
    env = CreateMockAniEnv();
    g_setPropertyByNameDoubleShouldFail = true;
    result = GetPageOffset(env, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);
    EXPECT_FALSE(WasErrorThrown());
    g_setPropertyByNameDoubleShouldFail = false;
}

/**
 * @tc.name: EnableAdvancedSecurityMode_Success
 * @tc.desc: EnableAdvancedSecurityMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, EnableAdvancedSecurityMode_Success)
{
    g_referenceIsUndefinedResult = ANI_FALSE;
    ani_env* env = CreateMockAniEnv();
    ani_object optionsObj = reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_MODE));
    EnableAdvancedSecurityMode(env, reinterpret_cast<ani_object>(testController_), optionsObj);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: EnableAdvancedSecurityMode_ErrorScenarios
 * @tc.desc: EnableAdvancedSecurityMode.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, EnableAdvancedSecurityMode_ErrorScenarios)
{
    ani_object optionsObj = reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_MODE));

    // env is nullptr
    EnableAdvancedSecurityMode(nullptr, reinterpret_cast<ani_object>(testController_), optionsObj);
    EXPECT_FALSE(WasErrorThrown());

    // optionsObj is undefined
    g_referenceIsUndefinedResult = ANI_TRUE;
    ani_env* env = CreateMockAniEnv();
    EnableAdvancedSecurityMode(env, reinterpret_cast<ani_object>(testController_), optionsObj);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    g_referenceIsUndefinedResult = ANI_FALSE;

    // Reference_IsUndefined fails
    g_referenceIsUndefinedShouldFail = true;
    EnableAdvancedSecurityMode(env, reinterpret_cast<ani_object>(testController_), optionsObj);
    EXPECT_TRUE(WasErrorThrown());
    OHOS::NWeb::AniBusinessError::Reset();
    g_referenceIsUndefinedShouldFail = false;
}

/**
 * @tc.name: GetDataDirectorySuffix_AfterSet
 * @tc.desc: GetDataDirectorySuffix returns the suffix set by SetDataDirectorySuffix.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetDataDirectorySuffix_AfterSet)
{
    ani_env* env = CreateMockAniEnv();
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "account1";
    SetDataDirectorySuffix(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    OHOS::NWeb::AniBusinessError::Reset();

    ani_string result = GetDataDirectorySuffix(env, reinterpret_cast<ani_object>(testController_));

    EXPECT_NE(result, nullptr);
    EXPECT_EQ(gStringNewUtf8LastStr, std::string("account1"));
}

/**
 * @tc.name: SetAutoReloadEnabled_Success
 * @tc.desc: SetAutoReloadEnabled.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetAutoReloadEnabled_Success)
{
    ani_env* env = CreateMockAniEnv();

    OHOS::NWeb::SetAutoReloadEnabled(env, reinterpret_cast<ani_object>(testController_), ANI_TRUE);
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_EQ(OHOS::NWeb::IsAutoReloadEnabled(env, reinterpret_cast<ani_object>(testController_)), ANI_TRUE);

    OHOS::NWeb::SetAutoReloadEnabled(env, reinterpret_cast<ani_object>(testController_), ANI_FALSE);
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_EQ(OHOS::NWeb::IsAutoReloadEnabled(env, reinterpret_cast<ani_object>(testController_)), ANI_FALSE);
}

/**
 * @tc.name: SetAutoReloadEnabled_ErrorScenarios
 * @tc.desc: SetAutoReloadEnabled.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetAutoReloadEnabled_ErrorScenarios)
{
    ani_env* env = CreateMockAniEnv();

    // env is nullptr
    OHOS::NWeb::SetAutoReloadEnabled(nullptr, reinterpret_cast<ani_object>(testController_), ANI_TRUE);
    EXPECT_FALSE(WasErrorThrown());

    // Controller is null
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    OHOS::NWeb::SetAutoReloadEnabled(env, reinterpret_cast<ani_object>(testController_), ANI_TRUE);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // Controller is not initialized
    SetControllerInitialized(false);
    OHOS::NWeb::SetAutoReloadEnabled(env, reinterpret_cast<ani_object>(testController_), ANI_TRUE);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);

    // SetAutoReloadEnabled returns error
    OHOS::NWeb::WebviewController::setAutoReloadShouldFail_ = true;
    OHOS::NWeb::SetAutoReloadEnabled(env, reinterpret_cast<ani_object>(testController_), ANI_TRUE);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::WebviewController::setAutoReloadShouldFail_ = false;
}

/**
 * @tc.name: IsAutoReloadEnabled_Success
 * @tc.desc: IsAutoReloadEnabled.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, IsAutoReloadEnabled_Success)
{
    ani_env* env = CreateMockAniEnv();

    // Default value is false
    EXPECT_EQ(OHOS::NWeb::IsAutoReloadEnabled(env, reinterpret_cast<ani_object>(testController_)), ANI_FALSE);
    EXPECT_FALSE(WasErrorThrown());

    // Returns the last set value
    OHOS::NWeb::SetAutoReloadEnabled(env, reinterpret_cast<ani_object>(testController_), ANI_TRUE);
    EXPECT_EQ(OHOS::NWeb::IsAutoReloadEnabled(env, reinterpret_cast<ani_object>(testController_)), ANI_TRUE);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: IsAutoReloadEnabled_ErrorScenarios
 * @tc.desc: IsAutoReloadEnabled.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, IsAutoReloadEnabled_ErrorScenarios)
{
    ani_env* env = CreateMockAniEnv();

    // env is nullptr
    EXPECT_EQ(OHOS::NWeb::IsAutoReloadEnabled(nullptr, reinterpret_cast<ani_object>(testController_)), ANI_FALSE);
    EXPECT_FALSE(WasErrorThrown());

    // Controller is null
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    EXPECT_EQ(OHOS::NWeb::IsAutoReloadEnabled(env, reinterpret_cast<ani_object>(testController_)), ANI_FALSE);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // Controller is not initialized
    SetControllerInitialized(false);
    EXPECT_EQ(OHOS::NWeb::IsAutoReloadEnabled(env, reinterpret_cast<ani_object>(testController_)), ANI_FALSE);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: SetDataDirectorySuffix_EnvIsNull
 * @tc.desc: SetDataDirectorySuffix returns immediately when env is nullptr.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetDataDirectorySuffix_EnvIsNull)
{
    SetDataDirectorySuffix(nullptr, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: SetDataDirectorySuffix_ParseStringFail
 * @tc.desc: SetDataDirectorySuffix throws PARAM_CHECK_ERROR when suffix is not a string.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetDataDirectorySuffix_ParseStringFail)
{
    ani_env* env = CreateMockAniEnv();
    OHOS::NWeb::AniParseUtils::g_parseStringResult = false;

    SetDataDirectorySuffix(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));

    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    // state untouched
    EXPECT_EQ(OHOS::ArkWeb::getDataDirectorySuffix(), std::string(""));
}

/**
 * @tc.name: SetDataDirectorySuffix_InvalidSuffix
 * @tc.desc: SetDataDirectorySuffix throws PARAM_CHECK_ERROR for an invalid suffix.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetDataDirectorySuffix_InvalidSuffix)
{
    ani_env* env = CreateMockAniEnv();
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "a_b-c"; // illegal characters

    SetDataDirectorySuffix(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));

    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    EXPECT_EQ(OHOS::ArkWeb::getDataDirectorySuffix(), std::string(""));
}

/**
 * @tc.name: SetDataDirectorySuffix_Success
 * @tc.desc: SetDataDirectorySuffix succeeds for a valid suffix before the engine loads.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetDataDirectorySuffix_Success)
{
    ani_env* env = CreateMockAniEnv();
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "account1";

    SetDataDirectorySuffix(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));

    EXPECT_FALSE(WasErrorThrown());
    EXPECT_EQ(OHOS::ArkWeb::getDataDirectorySuffix(), std::string("account1"));
}

/**
 * @tc.name: SetDataDirectorySuffix_AlreadySet
 * @tc.desc: SetDataDirectorySuffix throws SUFFIX_ALREADY_SET on the second call.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetDataDirectorySuffix_AlreadySet)
{
    ani_env* env = CreateMockAniEnv();
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "account1";
    SetDataDirectorySuffix(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_FALSE(WasErrorThrown());
    OHOS::NWeb::AniBusinessError::Reset();

    // second call with another valid suffix
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "account2";
    SetDataDirectorySuffix(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));

    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), SUFFIX_ALREADY_SET);
    // suffix keeps the first value
    EXPECT_EQ(OHOS::ArkWeb::getDataDirectorySuffix(), std::string("account1"));
}

/**
 * @tc.name: SetDataDirectorySuffix_EngineLoaded
 * @tc.desc: SetDataDirectorySuffix throws ENGINE_ALREADY_INITIALIZED after the engine loaded.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetDataDirectorySuffix_EngineLoaded)
{
    ani_env* env = CreateMockAniEnv();
    // Simulate the engine library having been loaded (checked before the other states).
    OHOS::ArkWeb::g_webEngineInitFlag = true;
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "account1";

    SetDataDirectorySuffix(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));

    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), ENGINE_ALREADY_INITIALIZED);
    EXPECT_EQ(OHOS::ArkWeb::getDataDirectorySuffix(), std::string(""));
}

/**
 * @tc.name: GetDataDirectorySuffix_EnvIsNull
 * @tc.desc: GetDataDirectorySuffix returns nullptr when env is nullptr.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetDataDirectorySuffix_EnvIsNull)
{
    ani_string result = GetDataDirectorySuffix(nullptr, reinterpret_cast<ani_object>(testController_));
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: GetDataDirectorySuffix_DefaultEmpty
 * @tc.desc: GetDataDirectorySuffix returns an empty string before any suffix is set.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetDataDirectorySuffix_DefaultEmpty)
{
    ani_env* env = CreateMockAniEnv();

    ani_string result = GetDataDirectorySuffix(env, reinterpret_cast<ani_object>(testController_));

    EXPECT_NE(result, nullptr);
    EXPECT_EQ(gStringNewUtf8LastStr, std::string(""));
}
/**
 * @tc.name: SetNavigationEntryUserData_ForwardAndOverwrite
 * @tc.desc: SetNavigationEntryUserData forwards (key, value) to the controller and
 *           the same key overwrites the previous value (AC-1.5).
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetNavigationEntryUserData_ForwardAndOverwrite)
{
    ani_env* env = GetMockEnv();
    testController_->ResetNavEntryUserData();
    OHOS::NWeb::AniParseUtils::g_parseStringQueue =
        std::queue<std::string>(std::deque<std::string>({ "nav_key", "v1", "nav_key", "v2" }));

    // First set: v1
    SetNavigationEntryUserData(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_TRUE(testController_->WasNavEntryUserDataSetCalled());

    // Second set with the same key: v2 overwrites v1
    SetNavigationEntryUserData(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_FALSE(WasErrorThrown());

    std::string value;
    EXPECT_EQ(testController_->GetNavigationEntryUserData("nav_key", value), 0);
    EXPECT_EQ(value, "v2");
    testController_->ResetNavEntryUserData();
    OHOS::NWeb::AniParseUtils::g_parseStringQueue = std::queue<std::string>();
}

/**
 * @tc.name: GetNavigationEntryUserData_MockForward
 * @tc.desc: GetNavigationEntryUserData returns the value forwarded from the controller;
 *           a missing key returns an empty string without error (AC-2.3).
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetNavigationEntryUserData_MockForward)
{
    ani_env* env = CreateMockAniEnv();
    testController_->ResetNavEntryUserData();
    std::string seed = "seed_value";
    testController_->SetNavigationEntryUserData("nav_key", seed);

    // Existing key
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "nav_key";
    ani_string result = GetNavigationEntryUserData(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_TRUE(testController_->WasNavEntryUserDataGetCalled());
    EXPECT_EQ(gLastCreatedUtf8, "seed_value");

    // Missing key: empty string, no business error
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "not_exist";
    result = GetNavigationEntryUserData(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_EQ(gLastCreatedUtf8, "");

    testController_->ResetNavEntryUserData();
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "";
}

/**
 * @tc.name: RemoveNavigationEntryUserData_ForwardAndMissingNoOp
 * @tc.desc: RemoveNavigationEntryUserData removes the key; removing a missing key
 *           does not throw (AC-2.3).
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, RemoveNavigationEntryUserData_ForwardAndMissingNoOp)
{
    ani_env* env = GetMockEnv();
    testController_->ResetNavEntryUserData();
    std::string seed = "seed_value";
    testController_->SetNavigationEntryUserData("nav_key", seed);

    // Remove existing key
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "nav_key";
    RemoveNavigationEntryUserData(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_TRUE(testController_->WasNavEntryUserDataRemoveCalled());
    std::string value = "not_empty";
    testController_->GetNavigationEntryUserData("nav_key", value);
    EXPECT_EQ(value, "");

    // Remove missing key: no error
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "not_exist";
    RemoveNavigationEntryUserData(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_FALSE(WasErrorThrown());

    testController_->ResetNavEntryUserData();
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "";
}

/**
 * @tc.name: NavEntryUserData_NoWebComponent_17100001
 * @tc.desc: All three APIs throw 17100001 when the controller is null or not
 *           initialized (AC-2.1, spec EB-1).
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, NavEntryUserData_NoWebComponent_17100001)
{
    testController_->ResetNavEntryUserData();

    // Controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    ani_env* env = GetMockEnv();
    SetNavigationEntryUserData(env, reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    EXPECT_FALSE(testController_->WasNavEntryUserDataSetCalled());
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // Controller not initialized: set
    SetControllerInitialized(false);
    env = GetMockEnv();
    SetNavigationEntryUserData(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    EXPECT_FALSE(testController_->WasNavEntryUserDataSetCalled());
    OHOS::NWeb::AniBusinessError::Reset();

    // Controller not initialized: get
    env = GetMockEnv();
    ani_string result = GetNavigationEntryUserData(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    EXPECT_EQ(result, nullptr);
    OHOS::NWeb::AniBusinessError::Reset();

    // Controller not initialized: remove
    env = GetMockEnv();
    RemoveNavigationEntryUserData(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    EXPECT_FALSE(testController_->WasNavEntryUserDataRemoveCalled());
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: NavEntryUserData_ParseStringFailure_NoOp
 * @tc.desc: When ParseString fails, the APIs return silently without touching the
 *           controller (ANI param semantics; AC-2.2 binding-surface counterpart).
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, NavEntryUserData_ParseStringFailure_NoOp)
{
    ani_env* env = GetMockEnv();
    testController_->ResetNavEntryUserData();

    // Set: first param parse fails
    OHOS::NWeb::AniParseUtils::g_parseStringResult = false;
    SetNavigationEntryUserData(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_FALSE(testController_->WasNavEntryUserDataSetCalled());

    // Get: parse fails
    ani_string result = GetNavigationEntryUserData(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_EQ(result, nullptr);
    EXPECT_FALSE(testController_->WasNavEntryUserDataGetCalled());

    // Remove: parse fails
    RemoveNavigationEntryUserData(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_STRING)));
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_FALSE(testController_->WasNavEntryUserDataRemoveCalled());

    OHOS::NWeb::AniParseUtils::g_parseStringResult = true;
    testController_->ResetNavEntryUserData();
}

/**
 * @tc.name: SetNavigationThrottle_ClearWithUndefinedRef
 * @tc.desc: SetNavigationThrottle with an undefined throttle reference clears the handler.
 * @tc.type: FUNC
 * @tc.require: 20260812039373
 */
TEST_F(AniWebviewControllerTest, SetNavigationThrottle_ClearWithUndefinedRef)
{
    ani_env* env = CreateMockAniEnv();
    g_referenceIsUndefinedResult = ANI_TRUE;

    OHOS::NWeb::AniSetNavigationThrottle(env, reinterpret_cast<ani_object>(testController_),
        reinterpret_cast<ani_ref>(testController_));
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_TRUE(testController_->WasSetNavigationThrottleCalled());
    EXPECT_EQ(testController_->GetLastThrottleHandler(), nullptr);

    g_referenceIsUndefinedResult = ANI_FALSE;
}

/**
 * @tc.name: SetNavigationThrottle_ClearWithNullRef
 * @tc.desc: SetNavigationThrottle with a null throttle reference clears the handler.
 * @tc.type: FUNC
 * @tc.require: 20260812039373
 */
TEST_F(AniWebviewControllerTest, SetNavigationThrottle_ClearWithNullRef)
{
    ani_env* env = CreateMockAniEnv();

    OHOS::NWeb::AniSetNavigationThrottle(env, reinterpret_cast<ani_object>(testController_), nullptr);
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_TRUE(testController_->WasSetNavigationThrottleCalled());
    EXPECT_EQ(testController_->GetLastThrottleHandler(), nullptr);
}

/**
 * @tc.name: SetNavigationThrottle_ErrorScenarios
 * @tc.desc: SetNavigationThrottle error paths.
 * @tc.type: FUNC
 * @tc.require: 20260812039373
 */
TEST_F(AniWebviewControllerTest, SetNavigationThrottle_ErrorScenarios)
{
    ani_env* env = CreateMockAniEnv();

    // env is nullptr: safe return, no throw
    OHOS::NWeb::AniSetNavigationThrottle(nullptr, reinterpret_cast<ani_object>(testController_), nullptr);
    EXPECT_FALSE(WasErrorThrown());

    // Controller is null
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    OHOS::NWeb::AniSetNavigationThrottle(env, reinterpret_cast<ani_object>(testController_), nullptr);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // Controller is not initialized
    SetControllerInitialized(false);
    OHOS::NWeb::AniSetNavigationThrottle(env, reinterpret_cast<ani_object>(testController_), nullptr);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);

    // Controller returns an error
    OHOS::NWeb::WebviewController::g_setNavigationThrottleShouldFail = true;
    OHOS::NWeb::AniSetNavigationThrottle(env, reinterpret_cast<ani_object>(testController_), nullptr);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), PARAM_CHECK_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::WebviewController::g_setNavigationThrottleShouldFail = false;
}

/**
 * @tc.name: SetNavigationThrottle_ClearThenHasCallback
 * @tc.desc: Mock controller reflects the registered handler state.
 * @tc.type: FUNC
 * @tc.require: 20260812039373
 */
TEST_F(AniWebviewControllerTest, SetNavigationThrottle_ClearThenHasCallback)
{
    class TestThrottleHandler : public OHOS::NWeb::NWebNavigationThrottleHandler {
    public:
        OHOS::NWeb::NWebThrottleAction OnThrottleEvent(OHOS::NWeb::NWebThrottleStage stage,
            const OHOS::NWeb::NWebNavigationThrottleInfo& info, uint64_t deferId) override
        {
            return OHOS::NWeb::NWebThrottleAction::PROCEED;
        }
    };

    EXPECT_FALSE(testController_->HasThrottleCallback());

    auto handler = std::make_shared<TestThrottleHandler>();
    EXPECT_EQ(testController_->SetNavigationThrottle(handler), OHOS::NWebError::NO_ERROR);
    EXPECT_TRUE(testController_->HasThrottleCallback());

    EXPECT_EQ(testController_->SetNavigationThrottle(nullptr), OHOS::NWebError::NO_ERROR);
    EXPECT_FALSE(testController_->HasThrottleCallback());
}

/**
 * @tc.name: GetDefaultUserAgentLite_001
 * @tc.desc: GetDefaultUserAgentLite returns a string created via the mock env and
 *           degrades safely when the env is null or string creation fails.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetDefaultUserAgentLite_001)
{
    // env is nullptr
    ani_string result = OHOS::NWeb::GetDefaultUserAgentLite(nullptr, nullptr);
    EXPECT_EQ(result, nullptr);

    // mock env: returns the pooled mock ani_string
    ani_env* env = CreateMockAniEnv();
    g_stringNewUTF8ShouldFail = false;
    result = OHOS::NWeb::GetDefaultUserAgentLite(env, nullptr);
    EXPECT_EQ(result, reinterpret_cast<ani_string>(GetMockObject(POOL_INDEX_STRING)));

    // String_NewUTF8 fails
    g_stringNewUTF8ShouldFail = true;
    result = OHOS::NWeb::GetDefaultUserAgentLite(env, nullptr);
    EXPECT_EQ(result, nullptr);
    g_stringNewUTF8ShouldFail = false;
}

/**
 * @tc.name: StsNavigationThrottleInit_EnvIsNull
 * @tc.desc: StsNavigationThrottleInit with a null env returns ANI_ERROR.
 * @tc.type: FUNC
 * @tc.require: 20260812039373
 */
TEST_F(AniWebviewControllerTest, StsNavigationThrottleInit_EnvIsNull)
{
    EXPECT_EQ(OHOS::NWeb::StsNavigationThrottleInit(nullptr), ANI_ERROR);
}

/**
 * @tc.name: SetWebSiteConfigCallback_Success
 * @tc.desc: SetWebSiteConfigCallback registers a valid callback on the controller.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetWebSiteConfigCallback_Success)
{
    ani_env* env = CreateMockAniEnv();
    ani_fn_object callback = reinterpret_cast<ani_fn_object>(GetMockObject(POOL_INDEX_CALLBACK));

    SetWebSiteConfigCallback(env, reinterpret_cast<ani_object>(testController_), callback);

    EXPECT_FALSE(WasErrorThrown());
    EXPECT_TRUE(testController_->WasPutWebSiteConfigCallbackCalled());
    EXPECT_EQ(testController_->GetLastPutWebSiteConfigCallback(), callback);
}

/**
 * @tc.name: SetWebSiteConfigCallback_ClearOnNullOrUndefined
 * @tc.desc: SetWebSiteConfigCallback clears the callback when the ArkTS argument is null/undefined.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetWebSiteConfigCallback_ClearOnNullOrUndefined)
{
    ani_env* env = CreateMockAniEnv();
    ani_fn_object callback = reinterpret_cast<ani_fn_object>(GetMockObject(POOL_INDEX_CALLBACK));
    OHOS::NWeb::AniParseUtils::g_isNullOrUndefinedResult = true;

    SetWebSiteConfigCallback(env, reinterpret_cast<ani_object>(testController_), callback);

    EXPECT_FALSE(WasErrorThrown());
    EXPECT_TRUE(testController_->WasPutWebSiteConfigCallbackCalled());
    EXPECT_EQ(testController_->GetLastPutWebSiteConfigCallback(), nullptr);
}

/**
 * @tc.name: SetWebSiteConfigCallback_ErrorScenarios
 * @tc.desc: SetWebSiteConfigCallback error scenarios.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetWebSiteConfigCallback_ErrorScenarios)
{
    ani_fn_object callback = reinterpret_cast<ani_fn_object>(GetMockObject(POOL_INDEX_CALLBACK));

    // env is nullptr
    SetWebSiteConfigCallback(nullptr, reinterpret_cast<ani_object>(testController_), callback);
    EXPECT_FALSE(WasErrorThrown());
    OHOS::NWeb::AniBusinessError::Reset();

    ani_env* env = CreateMockAniEnv();

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    SetWebSiteConfigCallback(env,
        reinterpret_cast<ani_object>(GetMockObject(POOL_INDEX_NULL_CONTROLLER)), callback);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    OHOS::NWeb::AniBusinessError::Reset();
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    SetWebSiteConfigCallback(env, reinterpret_cast<ani_object>(testController_), callback);
    EXPECT_TRUE(WasErrorThrown());
    EXPECT_EQ(GetLastErrorCode(), INIT_ERROR);
    EXPECT_FALSE(testController_->WasPutWebSiteConfigCallbackCalled());
    OHOS::NWeb::AniBusinessError::Reset();
    SetControllerInitialized(true);
}

/**
 * @tc.name: SetGlobalWebSiteConfigCallback_ClearOnNullOrUndefined
 * @tc.desc: SetGlobalWebSiteConfigCallback clears the global callback when the ArkTS argument
 *           is null/undefined.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetGlobalWebSiteConfigCallback_ClearOnNullOrUndefined)
{
    ani_env* env = CreateMockAniEnv();
    ani_fn_object callback = reinterpret_cast<ani_fn_object>(GetMockObject(POOL_INDEX_CALLBACK));
    OHOS::NWeb::AniParseUtils::g_isNullOrUndefinedResult = true;

    SetGlobalWebSiteConfigCallback(env, reinterpret_cast<ani_object>(testController_), callback);

    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: SetGlobalWebSiteConfigCallback_ErrorScenarios
 * @tc.desc: SetGlobalWebSiteConfigCallback error scenarios.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetGlobalWebSiteConfigCallback_ErrorScenarios)
{
    ani_fn_object callback = reinterpret_cast<ani_fn_object>(GetMockObject(POOL_INDEX_CALLBACK));

    // env is nullptr
    SetGlobalWebSiteConfigCallback(nullptr, reinterpret_cast<ani_object>(testController_), callback);
    EXPECT_FALSE(WasErrorThrown());
}


// Device permission test constants (avoid magic numbers).
constexpr ani_int DEVICE_PERM_TEST_VENDOR_ID = 1;
constexpr ani_int DEVICE_PERM_TEST_PRODUCT_ID = 2;
constexpr ani_int DEVICE_PERM_TEST_INVALID_ENUM_VALUE = 99;

/**
 * @tc.name: StsWebDevicePermissionInit_EnvIsNull
 * @tc.desc: Sts device permission Init functions with a null env return ANI_ERROR.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, StsWebDevicePermissionInit_EnvIsNull)
{
    EXPECT_EQ(OHOS::NWeb::StsWebDevicePermissionDelegateInit(nullptr), ANI_ERROR);
    EXPECT_EQ(OHOS::NWeb::StsWebDevicePermissionRequestInit(nullptr), ANI_ERROR);
    EXPECT_EQ(OHOS::NWeb::StsWebDevicePermissionQueryInit(nullptr), ANI_ERROR);
}

/**
 * @tc.name: SetDevicePermissionDelegate_ErrorScenarios
 * @tc.desc: SetDevicePermissionDelegate throws 401 for a null delegate and 17100001 for
 *           null/uninitialized controllers.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetDevicePermissionDelegate_ErrorScenarios)
{
    ani_object controller = reinterpret_cast<ani_object>(testController_);
    ani_object delegateObj = GetMockObject(POOL_INDEX_CALLBACK);
    ani_env* env = CreateMockAniEnv();

    // delegate is null
    OHOS::NWeb::SetDevicePermissionDelegate(env, controller, nullptr);
    ExpectDevicePermError(PARAM_CHECK_ERROR);

    // controller is nullptr
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = nullptr;
    OHOS::NWeb::SetDevicePermissionDelegate(env, GetMockObject(POOL_INDEX_NULL_CONTROLLER), delegateObj);
    ExpectDevicePermError(INIT_ERROR);
    OHOS::NWeb::AniParseUtils::g_testControllerPtr = testController_;

    // controller not initialized
    SetControllerInitialized(false);
    OHOS::NWeb::SetDevicePermissionDelegate(env, controller, delegateObj);
    ExpectDevicePermError(INIT_ERROR);
    SetControllerInitialized(true);
}

/**
 * @tc.name: RevokeDevicePermissionsIncognito_ErrorScenarios
 * @tc.desc: RevokeDevicePermissionsIncognito throws 401 for invalid hardwareType values,
 *           17100001 for an uninitialized controller, and returns silently without an engine.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, RevokeDevicePermissionsIncognito_ErrorScenarios)
{
    ani_object controller = reinterpret_cast<ani_object>(testController_);
    ani_enum_item hwType = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_ENUM_ITEM));
    ani_env* env = CreateMockAniEnv();

    // hardwareType is null
    OHOS::NWeb::RevokeDevicePermissionsIncognito(env, controller, nullptr, nullptr);
    ExpectDevicePermError(PARAM_CHECK_ERROR);

    // hardwareType is undefined
    g_referenceIsUndefinedResult = ANI_TRUE;
    OHOS::NWeb::RevokeDevicePermissionsIncognito(env, controller, hwType, nullptr);
    ExpectDevicePermError(PARAM_CHECK_ERROR);
    g_referenceIsUndefinedResult = ANI_FALSE;

    // hardwareType out of range
    g_enumItemGetValueResult = DEVICE_PERM_TEST_INVALID_ENUM_VALUE;
    OHOS::NWeb::RevokeDevicePermissionsIncognito(env, controller, hwType, nullptr);
    ExpectDevicePermError(PARAM_CHECK_ERROR);
    g_enumItemGetValueResult = 0;

    // controller not initialized
    SetControllerInitialized(false);
    OHOS::NWeb::RevokeDevicePermissionsIncognito(env, controller, hwType, nullptr);
    ExpectDevicePermError(INIT_ERROR);
    SetControllerInitialized(true);

    // valid hardwareType with no NWeb engine: returns silently
    OHOS::NWeb::RevokeDevicePermissionsIncognito(env, controller, hwType, nullptr);
    EXPECT_FALSE(WasErrorThrown());
}

/**
 * @tc.name: RevokeDevicePermissionsForOrigin_ErrorScenarios
 * @tc.desc: RevokeDevicePermissionsForOrigin throws 401 when the origin is not a string and
 *           17100011 for an over-long origin.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, RevokeDevicePermissionsForOrigin_ErrorScenarios)
{
    ani_object controller = reinterpret_cast<ani_object>(testController_);
    ani_enum_item hwType = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_ENUM_ITEM));
    ani_string origin = reinterpret_cast<ani_string>(GetMockObject(POOL_INDEX_STRING));
    ani_env* env = CreateMockAniEnv();

    // origin is not a string
    OHOS::NWeb::AniParseUtils::g_parseStringResult = false;
    OHOS::NWeb::RevokeDevicePermissionsForOrigin(env, controller, hwType, origin, nullptr);
    ExpectDevicePermError(PARAM_CHECK_ERROR);
    OHOS::NWeb::AniParseUtils::g_parseStringResult = true;

    // origin exceeds the 512-character limit
    OHOS::NWeb::AniParseUtils::g_parseStringValue =
        std::string(OHOS::NWeb::DEVICE_PERM_MAX_ORIGIN_LENGTH + 1, 'a');
    OHOS::NWeb::RevokeDevicePermissionsForOrigin(env, controller, hwType, origin, nullptr);
    ExpectDevicePermError(INVALID_ORIGIN);
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "";
}

/**
 * @tc.name: SetDeviceGuardPolicy_ErrorScenarios
 * @tc.desc: SetDeviceGuardPolicy throws 401 for a null/out-of-range policy, 17100011 for an
 *           over-long origin, and 17100001 for an uninitialized controller.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, SetDeviceGuardPolicy_ErrorScenarios)
{
    ani_object controller = reinterpret_cast<ani_object>(testController_);
    ani_enum_item hwType = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_ENUM_ITEM));
    ani_enum_item policy = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_ENUM_ITEM));
    ani_object argsObj = GetMockObject(POOL_INDEX_CALLBACK);
    ani_env* env = CreateMockAniEnv();

    // policy is null
    OHOS::NWeb::SetDeviceGuardPolicyInner(env, controller, hwType, nullptr, argsObj);
    ExpectDevicePermError(PARAM_CHECK_ERROR);

    // policy out of range: hardwareType USB(0) first, invalid policy second
    g_enumItemGetValueQueue.push_back(0);
    g_enumItemGetValueQueue.push_back(DEVICE_PERM_TEST_INVALID_ENUM_VALUE);
    OHOS::NWeb::SetDeviceGuardPolicyInner(env, controller, hwType, policy, argsObj);
    ExpectDevicePermError(PARAM_CHECK_ERROR);

    // origin exceeds the 512-character limit
    OHOS::NWeb::AniParseUtils::g_parseStringValue =
        std::string(OHOS::NWeb::DEVICE_PERM_MAX_ORIGIN_LENGTH + 1, 'a');
    OHOS::NWeb::SetDeviceGuardPolicyInner(env, controller, hwType, policy, argsObj);
    ExpectDevicePermError(INVALID_ORIGIN);
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "";

    // controller not initialized
    SetControllerInitialized(false);
    OHOS::NWeb::SetDeviceGuardPolicyInner(env, controller, hwType, policy, argsObj);
    ExpectDevicePermError(INIT_ERROR);
    SetControllerInitialized(true);
}

/**
 * @tc.name: GetDeviceGuardPolicy_ErrorScenarios
 * @tc.desc: GetDeviceGuardPolicy throws 401 for an invalid hardwareType and returns a null
 *           result without throwing when no NWeb engine exists.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, GetDeviceGuardPolicy_ErrorScenarios)
{
    ani_object controller = reinterpret_cast<ani_object>(testController_);
    ani_enum_item hwType = reinterpret_cast<ani_enum_item>(GetMockObject(POOL_INDEX_ENUM_ITEM));
    ani_env* env = CreateMockAniEnv();

    // hardwareType out of range
    g_enumItemGetValueResult = DEVICE_PERM_TEST_INVALID_ENUM_VALUE;
    ani_enum_item result = OHOS::NWeb::GetDeviceGuardPolicy(env, controller, hwType, nullptr, nullptr);
    ExpectDevicePermError(PARAM_CHECK_ERROR);
    EXPECT_EQ(result, nullptr);
    g_enumItemGetValueResult = 0;

    // valid hardwareType with no NWeb engine: returns a null result without throwing
    result = OHOS::NWeb::GetDeviceGuardPolicy(env, controller, hwType, nullptr, nullptr);
    EXPECT_FALSE(WasErrorThrown());
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: AniDevicePerm_ParseDeviceIdentifier_Checks
 * @tc.desc: Parses int-declared vendorId/productId fields via the typed getter (regression:
 *           the ref getter returns ANI_INVALID_TYPE on i32 fields, which made select()
 *           silently fail); rejects invalid ids and over-long device keys.
 * @tc.type: FUNC
 * @tc.require:
 */
TEST_F(AniWebviewControllerTest, AniDevicePerm_ParseDeviceIdentifier_Checks)
{
    ani_env* env = CreateMockAniEnv();
    ani_object deviceObj = GetMockObject(POOL_INDEX_CALLBACK);
    OHOS::NWeb::WebDeviceIdentifierAni device;

    // valid identifier: vendorId/productId via the typed int getter
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "test_key";
    gObjectGetFieldByNameIntQueue.push_back(DEVICE_PERM_TEST_VENDOR_ID);
    gObjectGetFieldByNameIntQueue.push_back(DEVICE_PERM_TEST_PRODUCT_ID);
    EXPECT_TRUE(OHOS::NWeb::AniDevicePerm_ParseDeviceIdentifier(env, deviceObj, device));
    EXPECT_EQ(device.vendorId, DEVICE_PERM_TEST_VENDOR_ID);
    EXPECT_EQ(device.productId, DEVICE_PERM_TEST_PRODUCT_ID);
    EXPECT_EQ(device.deviceKey, "test_key");

    // int-field getter fails
    gObjectGetFieldByNameIntShouldFail = true;
    EXPECT_FALSE(OHOS::NWeb::AniDevicePerm_ParseDeviceIdentifier(env, deviceObj, device));
    gObjectGetFieldByNameIntShouldFail = false;

    // ids out of range
    gObjectGetFieldByNameIntQueue.push_back(-1);
    gObjectGetFieldByNameIntQueue.push_back(DEVICE_PERM_TEST_PRODUCT_ID);
    EXPECT_FALSE(OHOS::NWeb::AniDevicePerm_ParseDeviceIdentifier(env, deviceObj, device));

    // deviceKey exceeds the 256-character limit
    gObjectGetFieldByNameIntQueue.push_back(DEVICE_PERM_TEST_VENDOR_ID);
    gObjectGetFieldByNameIntQueue.push_back(DEVICE_PERM_TEST_PRODUCT_ID);
    OHOS::NWeb::AniParseUtils::g_parseStringValue =
        std::string(OHOS::NWeb::DEVICE_PERM_MAX_DEVICE_KEY_LENGTH + 1, 'a');
    EXPECT_FALSE(OHOS::NWeb::AniDevicePerm_ParseDeviceIdentifier(env, deviceObj, device));
    OHOS::NWeb::AniParseUtils::g_parseStringValue = "";
}

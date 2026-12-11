/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <cstdint>
#include <functional>
#include <gtest/gtest.h>

#include "napi/native_api.h"
#include "napi/native_common.h"
#include "napi/native_node_api.h"

// 引入被测实现：webview_createpdf_execute_callback.cpp（PR 5468/5476 的全部改动所在文件）。
// private 宏仅在解析生产头文件期间放开（对齐 napi_webview_controller_test 既有做法），使
// WebviewCreatePDFExecuteCallback 的 private 静态方法（UvAfterWorkCbAsync/UvAfterWorkCbPromise）
// 以及匿名命名空间中的 NapiRefGuard 可被单测直调；STL 与 SDK 头已在宏外先行解析
// （include guard 短路重复引入），生产文件保持零改动。宏名 private 与命名规则
// G.NAM.03-CPP 冲突，故该行以 NOLINT 豁免。
// NOLINTNEXTLINE
#define private public // NOLINT(readability-identifier-naming)
#include "webview_createpdf_execute_callback.cpp"
#undef private

using namespace testing;
using namespace testing::ext;
using namespace OHOS::NWeb;

namespace {
// ===== napi 函数桩状态（可注入场景） =====
constexpr uintptr_t MOCK_ENV_ADDR = 0x1;
constexpr uintptr_t MOCK_EXPORTS_ADDR = 0x2;
constexpr uintptr_t MOCK_RESULT_ADDR = 0x20;
constexpr uintptr_t MOCK_CALLBACK_REF_ADDR = 0x30;
constexpr uintptr_t MOCK_CLASS_REF_ADDR = 0x31;
constexpr uintptr_t MOCK_OLD_CLASS_REF_ADDR = 0x32;
// create_reference 桩每次产出不同哨兵（基准 + 次数），用于断言"新引用 != 旧引用"
constexpr uintptr_t MOCK_CREATED_REF_BASE = 0x100;
constexpr uintptr_t MOCK_DEFERRED_ADDR = 0x60;
constexpr uintptr_t MOCK_SCOPE_ADDR = 0x50;

int g_deleteRefCount = 0;
napi_ref g_lastDeletedRef = nullptr;
int g_createRefCount = 0;
napi_ref g_lastCreatedRef = nullptr;
int g_defineClassCount = 0;
int g_setNamedPropertyCount = 0;
int g_sendEventCount = 0;
napi_event_priority g_sendEventPriority = napi_eprio_immediate;
const char* SEND_EVENT_NAME = nullptr;
napi_event_barrier_option g_sendEventBarrierOption = napi_barrier_none;
int g_callFunctionCount = 0;
size_t g_callFunctionArgc = 0;
bool g_resolveCalled = false;
bool g_rejectCalled = false;
int g_wrapCount = 0;
napi_finalize g_wrapFinalizeCb = nullptr;
void* g_wrapNativeObject = nullptr;

napi_status g_getRefValueStatus = napi_ok;
napi_status g_newInstanceStatus = napi_ok;
napi_status g_wrapStatus = napi_ok;

// NOLINTNEXTLINE
std::function<void()> g_capturedTask;

void ResetNapiMockState()
{
    g_deleteRefCount = 0;
    g_lastDeletedRef = nullptr;
    g_createRefCount = 0;
    g_lastCreatedRef = nullptr;
    g_defineClassCount = 0;
    g_setNamedPropertyCount = 0;
    g_sendEventCount = 0;
    g_sendEventPriority = napi_eprio_immediate;
    SEND_EVENT_NAME = nullptr;
    g_sendEventBarrierOption = napi_barrier_none;
    g_callFunctionCount = 0;
    g_callFunctionArgc = 0;
    g_resolveCalled = false;
    g_rejectCalled = false;
    g_wrapCount = 0;
    g_wrapFinalizeCb = nullptr;
    g_wrapNativeObject = nullptr;
    g_getRefValueStatus = napi_ok;
    g_newInstanceStatus = napi_ok;
    g_wrapStatus = napi_ok;
    g_capturedTask = nullptr;
    // thread_local 类引用复位，避免跨用例串扰
    g_jsArrExtClassRef = nullptr;
}

// 模拟 JS 引擎在对象回收时触发 napi_wrap 的 finalize 回调（避免用例内堆对象泄漏）
void FlushWrapFinalizer()
{
    if (g_wrapFinalizeCb != nullptr && g_wrapNativeObject != nullptr) {
        g_wrapFinalizeCb(reinterpret_cast<napi_env>(MOCK_ENV_ADDR), g_wrapNativeObject, nullptr);
    }
    g_wrapFinalizeCb = nullptr;
    g_wrapNativeObject = nullptr;
}
} // namespace

// ===== napi 函数桩（链接期绑定：本可执行文件内定义优先于 libace_napi.so） =====
// 仅覆盖被测路径（PR 5468/5476 修复链路）实际调用的 napi 接口；签名与 SDK 头声明逐参一致
// （声明先行，定义继承其链接属性）。napi_send_event 在 napi/native_node_api.h 中声明为 5 参
// 且 name/option 带默认值，桩定义不可重复默认值（否则重定义编译错误）。

// NOLINTNEXTLINE
napi_status napi_delete_reference(napi_env env, napi_ref ref)
{
    g_deleteRefCount++;
    g_lastDeletedRef = ref;
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_create_reference(napi_env env, napi_value value, uint32_t initialRefcount, napi_ref* result)
{
    g_createRefCount++;
    g_lastCreatedRef = reinterpret_cast<napi_ref>(MOCK_CREATED_REF_BASE + g_createRefCount);
    if (result != nullptr) {
        *result = g_lastCreatedRef;
    }
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_define_class(napi_env env, const char* utf8Name, size_t length, napi_callback constructor, void* data,
    size_t propertyCount, const napi_property_descriptor* properties, napi_value* result)
{
    g_defineClassCount++;
    if (result != nullptr) {
        *result = reinterpret_cast<napi_value>(MOCK_RESULT_ADDR);
    }
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_set_named_property(napi_env env, napi_value object, const char* utf8Name, napi_value value)
{
    g_setNamedPropertyCount++;
    return napi_ok;
}

// 捕获派发到 JS 线程的任务，由测试主动执行一次以覆盖回调链路（生产语义：引擎在 JS 线程执行 cb）
// NOLINTNEXTLINE
napi_status napi_send_event(napi_env env, const std::function<void()>& cb, napi_event_priority priority,
    const char* name, napi_event_barrier_option option)
{
    g_sendEventCount++;
    g_capturedTask = cb;
    g_sendEventPriority = priority;
    SEND_EVENT_NAME = name;
    g_sendEventBarrierOption = option;
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_get_reference_value(napi_env env, napi_ref ref, napi_value* result)
{
    if (result != nullptr) {
        *result = reinterpret_cast<napi_value>(MOCK_RESULT_ADDR);
    }
    return g_getRefValueStatus;
}

// NOLINTNEXTLINE
napi_status napi_new_instance(
    napi_env env, napi_value constructor, size_t argc, const napi_value* argv, napi_value* result)
{
    if (result != nullptr) {
        *result = reinterpret_cast<napi_value>(MOCK_RESULT_ADDR);
    }
    return g_newInstanceStatus;
}

// NOLINTNEXTLINE
napi_status napi_wrap(napi_env env, napi_value jsObject, void* nativeObject, napi_finalize finalizeCb,
    void* finalizeHint, napi_ref* result)
{
    g_wrapCount++;
    if (g_wrapStatus != napi_ok) {
        return g_wrapStatus;
    }
    g_wrapFinalizeCb = finalizeCb;
    g_wrapNativeObject = nativeObject;
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_get_null(napi_env env, napi_value* result)
{
    if (result != nullptr) {
        *result = reinterpret_cast<napi_value>(MOCK_RESULT_ADDR);
    }
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_get_undefined(napi_env env, napi_value* result)
{
    if (result != nullptr) {
        *result = reinterpret_cast<napi_value>(MOCK_RESULT_ADDR);
    }
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_call_function(
    napi_env env, napi_value recv, napi_value func, size_t argc, const napi_value* argv, napi_value* result)
{
    g_callFunctionCount++;
    g_callFunctionArgc = argc;
    if (result != nullptr) {
        *result = reinterpret_cast<napi_value>(MOCK_RESULT_ADDR);
    }
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_reject_deferred(napi_env env, napi_deferred deferred, napi_value reason)
{
    g_rejectCalled = true;
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_resolve_deferred(napi_env env, napi_deferred deferred, napi_value resolution)
{
    g_resolveCalled = true;
    return napi_ok;
}

// 保险桩：覆盖 NAPI_CALL 宏失败路径可能触达的 last_error 查询（成功路径不调用）
// NOLINTNEXTLINE
napi_status napi_get_last_error_info(napi_env env, const napi_extended_error_info** result)
{
    static napi_extended_error_info emptyInfo = { nullptr, 0, napi_ok };
    if (result != nullptr) {
        *result = &emptyInfo;
    }
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_is_exception_pending(napi_env env, bool* result)
{
    if (result != nullptr) {
        *result = false;
    }
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_throw_error(napi_env env, const char* code, const char* msg)
{
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_create_object(napi_env env, napi_value* result)
{
    if (result != nullptr) {
        *result = reinterpret_cast<napi_value>(MOCK_RESULT_ADDR);
    }
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_create_int32(napi_env env, int32_t value, napi_value* result)
{
    if (result != nullptr) {
        *result = reinterpret_cast<napi_value>(MOCK_RESULT_ADDR);
    }
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_create_string_utf8(napi_env env, const char* str, size_t length, napi_value* result)
{
    if (result != nullptr) {
        *result = reinterpret_cast<napi_value>(MOCK_RESULT_ADDR);
    }
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_open_handle_scope(napi_env env, napi_handle_scope* result)
{
    if (result != nullptr) {
        *result = reinterpret_cast<napi_handle_scope>(MOCK_SCOPE_ADDR);
    }
    return napi_ok;
}

// NOLINTNEXTLINE
napi_status napi_close_handle_scope(napi_env env, napi_handle_scope scope)
{
    return napi_ok;
}

namespace OHOS {
namespace NWeb {
class WebviewCreatePDFExecuteCallbackTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}

    static void TearDownTestCase(void) {}

    void SetUp() override
    {
        ResetNapiMockState();
    }

    void TearDown() override
    {
        FlushWrapFinalizer();
        ResetNapiMockState();
    }

protected:
    napi_env GetMockEnv() const
    {
        return reinterpret_cast<napi_env>(MOCK_ENV_ADDR);
    }

    napi_value GetMockExports() const
    {
        return reinterpret_cast<napi_value>(MOCK_EXPORTS_ADDR);
    }

    napi_ref GetMockCallbackRef() const
    {
        return reinterpret_cast<napi_ref>(MOCK_CALLBACK_REF_ADDR);
    }

    napi_deferred GetMockDeferred() const
    {
        return reinterpret_cast<napi_deferred>(MOCK_DEFERRED_ADDR);
    }

    void SetClassRef()
    {
        g_jsArrExtClassRef = reinterpret_cast<napi_ref>(MOCK_CLASS_REF_ADDR);
    }

    // 执行一次被派发的任务（模拟 JS 线程回调；任务内部会释放 param，仅可执行一次）
    void RunCapturedTask()
    {
        ASSERT_TRUE(static_cast<bool>(g_capturedTask));
        g_capturedTask();
    }
};

/**
 * @tc.name: InitJSExcute_001
 * @tc.desc: 首次初始化时不触发引用删除，注册构造器并创建新的类引用。
 * @tc.type: FUNC
 * @tc.require: issue#7014
 */
HWTEST_F(WebviewCreatePDFExecuteCallbackTest, InitJSExcute_001, TestSize.Level1)
{
    ASSERT_EQ(g_jsArrExtClassRef, nullptr);
    WebviewCreatePDFExecuteCallback::InitJSExcute(GetMockEnv(), GetMockExports());
    EXPECT_EQ(g_deleteRefCount, 0);
    EXPECT_EQ(g_defineClassCount, 1);
    EXPECT_EQ(g_createRefCount, 1);
    EXPECT_EQ(g_setNamedPropertyCount, 1);
    EXPECT_EQ(g_jsArrExtClassRef, g_lastCreatedRef);
    EXPECT_NE(g_jsArrExtClassRef, nullptr);
}

/**
 * @tc.name: InitJSExcute_002
 * @tc.desc: 重复初始化时先删除旧类引用再重建，修复旧引用被覆盖导致的泄漏。
 * @tc.type: FUNC
 * @tc.require: issue#7014
 */
HWTEST_F(WebviewCreatePDFExecuteCallbackTest, InitJSExcute_002, TestSize.Level1)
{
    napi_ref oldRef = reinterpret_cast<napi_ref>(MOCK_OLD_CLASS_REF_ADDR);
    g_jsArrExtClassRef = oldRef; // 模拟已完成一次初始化
    WebviewCreatePDFExecuteCallback::InitJSExcute(GetMockEnv(), GetMockExports());
    EXPECT_EQ(g_deleteRefCount, 1);
    EXPECT_EQ(g_lastDeletedRef, oldRef);
    EXPECT_EQ(g_createRefCount, 1);
    EXPECT_EQ(g_jsArrExtClassRef, g_lastCreatedRef);
    EXPECT_NE(g_jsArrExtClassRef, oldRef);
}

/**
 * @tc.name: OnReceiveValue_001
 * @tc.desc: 回调模式下任务执行后调用 JS 回调且 callbackRef 恰好释放一次（含 send_event 默认参数校验）。
 * @tc.type: FUNC
 * @tc.require: issue#7002
 */
HWTEST_F(WebviewCreatePDFExecuteCallbackTest, OnReceiveValue_001, TestSize.Level1)
{
    SetClassRef();
    WebviewCreatePDFExecuteCallback callback(GetMockEnv(), GetMockCallbackRef(), nullptr);
    callback.OnReceiveValue("pdf", 3);
    EXPECT_EQ(g_sendEventCount, 1);
    // 4 参调用经声明默认参数补全：priority=immediate、name 透传、option=barrier_none
    EXPECT_EQ(g_sendEventPriority, napi_eprio_immediate);
    ASSERT_NE(SEND_EVENT_NAME, nullptr);
    EXPECT_STREQ(SEND_EVENT_NAME, "WebviewCreatePDF_napi");
    EXPECT_EQ(g_sendEventBarrierOption, napi_barrier_none);
    RunCapturedTask();
    EXPECT_EQ(g_callFunctionCount, 1);
    EXPECT_EQ(g_wrapCount, 1);
    EXPECT_EQ(g_deleteRefCount, 1);
    EXPECT_EQ(g_lastDeletedRef, GetMockCallbackRef());
}

/**
 * @tc.name: OnReceiveValue_002
 * @tc.desc: Promise 模式下任务执行后 resolve 且不涉及 callbackRef 释放。
 * @tc.type: FUNC
 * @tc.require: issue#7002
 */
HWTEST_F(WebviewCreatePDFExecuteCallbackTest, OnReceiveValue_002, TestSize.Level1)
{
    SetClassRef();
    WebviewCreatePDFExecuteCallback callback(GetMockEnv(), nullptr, GetMockDeferred());
    callback.OnReceiveValue("pdf", 3);
    EXPECT_EQ(g_sendEventCount, 1);
    RunCapturedTask();
    EXPECT_TRUE(g_resolveCalled);
    EXPECT_FALSE(g_rejectCalled);
    EXPECT_EQ(g_callFunctionCount, 0);
    EXPECT_EQ(g_wrapCount, 1);
    EXPECT_EQ(g_deleteRefCount, 0);
}

/**
 * @tc.name: UvAfterWorkCbAsync_001
 * @tc.desc: 结果为空时向 JS 回调传递错误对象，且 callbackRef 释放一次。
 * @tc.type: FUNC
 * @tc.require: issue#7002
 */
HWTEST_F(WebviewCreatePDFExecuteCallbackTest, UvAfterWorkCbAsync_001, TestSize.Level1)
{
    SetClassRef();
    napi_ref callbackRef = GetMockCallbackRef();
    WebviewCreatePDFExecuteCallback::UvAfterWorkCbAsync(GetMockEnv(), callbackRef, nullptr, 0);
    EXPECT_EQ(g_callFunctionCount, 1);
    EXPECT_EQ(g_callFunctionArgc, static_cast<size_t>(INTEGER_TWO));
    EXPECT_EQ(g_deleteRefCount, 1);
    EXPECT_EQ(g_lastDeletedRef, callbackRef);
}

/**
 * @tc.name: UvAfterWorkCbAsync_002
 * @tc.desc: 获取类引用失败早退时仍释放 callbackRef（修复前此路径泄漏）。
 * @tc.type: RELI
 * @tc.require: issue#7002
 */
HWTEST_F(WebviewCreatePDFExecuteCallbackTest, UvAfterWorkCbAsync_002, TestSize.Level1)
{
    SetClassRef();
    g_getRefValueStatus = napi_generic_failure;
    napi_ref callbackRef = GetMockCallbackRef();
    WebviewCreatePDFExecuteCallback::UvAfterWorkCbAsync(GetMockEnv(), callbackRef, "pdf", 3);
    EXPECT_EQ(g_callFunctionCount, 0);
    EXPECT_EQ(g_deleteRefCount, 1);
    EXPECT_EQ(g_lastDeletedRef, callbackRef);
}

/**
 * @tc.name: UvAfterWorkCbAsync_003
 * @tc.desc: napi_new_instance 失败早退时仍释放 callbackRef。
 * @tc.type: RELI
 * @tc.require: issue#7002
 */
HWTEST_F(WebviewCreatePDFExecuteCallbackTest, UvAfterWorkCbAsync_003, TestSize.Level1)
{
    SetClassRef();
    g_newInstanceStatus = napi_generic_failure;
    napi_ref callbackRef = GetMockCallbackRef();
    WebviewCreatePDFExecuteCallback::UvAfterWorkCbAsync(GetMockEnv(), callbackRef, "pdf", 3);
    EXPECT_EQ(g_callFunctionCount, 0);
    EXPECT_EQ(g_wrapCount, 0);
    EXPECT_EQ(g_deleteRefCount, 1);
    EXPECT_EQ(g_lastDeletedRef, callbackRef);
}

/**
 * @tc.name: UvAfterWorkCbAsync_004
 * @tc.desc: napi_wrap 失败时自清理 buffer 对象且早退后仍释放 callbackRef。
 * @tc.type: RELI
 * @tc.require: issue#7002
 */
HWTEST_F(WebviewCreatePDFExecuteCallbackTest, UvAfterWorkCbAsync_004, TestSize.Level1)
{
    SetClassRef();
    g_wrapStatus = napi_generic_failure;
    napi_ref callbackRef = GetMockCallbackRef();
    WebviewCreatePDFExecuteCallback::UvAfterWorkCbAsync(GetMockEnv(), callbackRef, "pdf", 3);
    EXPECT_EQ(g_wrapCount, 1);
    EXPECT_EQ(g_callFunctionCount, 0);
    EXPECT_EQ(g_deleteRefCount, 1);
    EXPECT_EQ(g_lastDeletedRef, callbackRef);
    // wrap 失败时对象由生产代码自清理，finalize 不得再触发（否则双重释放）
    EXPECT_EQ(g_wrapFinalizeCb, nullptr);
}

/**
 * @tc.name: UvAfterWorkCbAsync_005
 * @tc.desc: 成功路径以两个参数调用 JS 回调并释放 callbackRef 一次。
 * @tc.type: FUNC
 * @tc.require: issue#7002
 */
HWTEST_F(WebviewCreatePDFExecuteCallbackTest, UvAfterWorkCbAsync_005, TestSize.Level1)
{
    SetClassRef();
    napi_ref callbackRef = GetMockCallbackRef();
    WebviewCreatePDFExecuteCallback::UvAfterWorkCbAsync(GetMockEnv(), callbackRef, "pdf", 3);
    EXPECT_EQ(g_callFunctionCount, 1);
    EXPECT_EQ(g_callFunctionArgc, static_cast<size_t>(INTEGER_TWO));
    EXPECT_EQ(g_wrapCount, 1);
    EXPECT_EQ(g_deleteRefCount, 1);
    EXPECT_EQ(g_lastDeletedRef, callbackRef);
}

/**
 * @tc.name: NapiRefGuard_001
 * @tc.desc: ref 或 env 为空时析构不删除引用；均有效时析构删除恰好一次。
 * @tc.type: FUNC
 * @tc.require: issue#7002
 */
HWTEST_F(WebviewCreatePDFExecuteCallbackTest, NapiRefGuard_001, TestSize.Level1)
{
    napi_env env = GetMockEnv();
    napi_ref ref = GetMockCallbackRef();
    {
        NapiRefGuard nullRefGuard(env, nullptr); // ref 为空：析构不触发删除
    }
    {
        NapiRefGuard nullEnvGuard(nullptr, ref); // env 为空：析构不触发删除
    }
    EXPECT_EQ(g_deleteRefCount, 0);
    {
        NapiRefGuard guard(env, ref); // 正常：析构删除一次
    }
    EXPECT_EQ(g_deleteRefCount, 1);
    EXPECT_EQ(g_lastDeletedRef, ref);
}
} // namespace NWeb
} // namespace OHOS

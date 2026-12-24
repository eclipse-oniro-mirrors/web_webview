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

#include "web_device_permission_delegate.h"

#include <unordered_map>

#include "ani_parse_utils.h"
#include "ani_web_device_permission_request.h"
#include "nweb_helper.h"
#include "nweb_log.h"

namespace OHOS {
namespace NWeb {

namespace {
const std::string DEVICE_PERM_TASK_ID = "AniWebDevicePermissionTask";

// Maps nwebId -> delegate. Mirrors the NAPI WebDevicePermissionManager map.
std::unordered_map<int32_t, std::shared_ptr<WebDevicePermissionDelegateAni>> g_aniDevicePermissionDelegateMap;
std::mutex g_aniDevicePermissionDelegateMutex;
} // namespace

WebDevicePermissionDelegateAni *WebDevicePermissionDelegateAni::Create(ani_env *env)
{
    if (env == nullptr) {
        WVLOG_E("WebDevicePermissionDelegateAni::Create nil env");
        return nullptr;
    }
    ani_vm *vm = nullptr;
    if (env->GetVM(&vm) != ANI_OK || vm == nullptr) {
        WVLOG_E("WebDevicePermissionDelegateAni::Create GetVM failed");
        return nullptr;
    }
    auto *raw = new (std::nothrow) WebDevicePermissionDelegateAni(env);
    if (raw == nullptr) {
        WVLOG_E("WebDevicePermissionDelegateAni::Create alloc failed");
        return nullptr;
    }
    raw->vm_ = vm;
    std::shared_ptr<WebDevicePermissionDelegateAni> sp(
        raw, [](WebDevicePermissionDelegateAni *delegate) { delete delegate; });
    {
        std::lock_guard<std::mutex> lock(raw->selfMutex_);
        raw->self_ = sp;
    }
    return raw;
}

void WebDevicePermissionDelegateAni::Release(WebDevicePermissionDelegateAni *delegate)
{
    if (delegate == nullptr) {
        return;
    }
    std::shared_ptr<WebDevicePermissionDelegateAni> self;
    {
        std::lock_guard<std::mutex> lock(delegate->selfMutex_);
        self = delegate->self_;
        delegate->self_ = nullptr;
    }
    // If this was the last reference, the delegate is destroyed when 'self'
    // goes out of scope — outside selfMutex_ (the dtor takes other locks).
}

WebDevicePermissionDelegateAni::WebDevicePermissionDelegateAni(ani_env *env) : vm_(nullptr)
{
    (void)env;
}

WebDevicePermissionDelegateAni::~WebDevicePermissionDelegateAni()
{
    // Remove this delegate from the global map. The last shared_ptr may be
    // released on a kernel thread; the map cleanup is pure C++ and safe on
    // any thread.
    {
        std::lock_guard<std::mutex> lock(g_aniDevicePermissionDelegateMutex);
        auto it = g_aniDevicePermissionDelegateMap.begin();
        while (it != g_aniDevicePermissionDelegateMap.end()) {
            if (it->second.get() == this) {
                it = g_aniDevicePermissionDelegateMap.erase(it);
            } else {
                ++it;
            }
        }
    }
    // Release the callback global references on a thread attached to the
    // ANI VM (same pattern as AniNavigationThrottleHandler dtor).
    if (vm_ == nullptr) {
        return;
    }
    ani_env *env = nullptr;
    if (vm_->GetEnv(ANI_VERSION_1, &env) == ANI_OK && env != nullptr) {
        ReplaceCallbackRef(env, nullptr, on_device_picker_callback_);
        ReplaceCallbackRef(env, nullptr, on_query_permission_callback_);
        ReplaceCallbackRef(env, nullptr, on_permission_revoked_callback_);
        ReplaceCallbackRef(env, nullptr, on_device_list_updated_callback_);
        return;
    }
    ani_options aniArgs { 0, nullptr };
    if (vm_->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &env) != ANI_OK || env == nullptr) {
        WVLOG_E("WebDevicePermissionDelegateAni dtor attach failed, leak global refs");
        return;
    }
    ReplaceCallbackRef(env, nullptr, on_device_picker_callback_);
    ReplaceCallbackRef(env, nullptr, on_query_permission_callback_);
    ReplaceCallbackRef(env, nullptr, on_permission_revoked_callback_);
    ReplaceCallbackRef(env, nullptr, on_device_list_updated_callback_);
    vm_->DetachCurrentThread();
}

std::shared_ptr<WebDevicePermissionDelegateAni> WebDevicePermissionDelegateAni::GetSharedPtr()
{
    {
        // self_ is written by Release() on the finalizer thread; take the
        // copy under the lock. shared_from_this() would throw when no live
        // reference exists (the module is built with -fno-exceptions); the
        // weak pointer yields an empty shared_ptr instead, which callers
        // handle as a fallback.
        std::lock_guard<std::mutex> lock(selfMutex_);
        if (self_ != nullptr) {
            return self_;
        }
    }
    return weak_from_this().lock();
}

void WebDevicePermissionDelegateAni::PutOnDevicePicker(ani_env *env, ani_fn_object callback)
{
    if (env == nullptr || callback == nullptr) {
        WVLOG_E("PutOnDevicePicker nil env or callback");
        return;
    }
    ReplaceCallbackRef(env, callback, on_device_picker_callback_);
}

void WebDevicePermissionDelegateAni::PutOnQueryDevicePermission(ani_env *env, ani_fn_object callback)
{
    if (env == nullptr || callback == nullptr) {
        WVLOG_E("PutOnQueryDevicePermission nil env or callback");
        return;
    }
    ReplaceCallbackRef(env, callback, on_query_permission_callback_);
}

void WebDevicePermissionDelegateAni::PutOnPermissionRevoked(ani_env *env, ani_fn_object callback)
{
    if (env == nullptr || callback == nullptr) {
        WVLOG_E("PutOnPermissionRevoked nil env or callback");
        return;
    }
    ReplaceCallbackRef(env, callback, on_permission_revoked_callback_);
}

void WebDevicePermissionDelegateAni::PutOnDeviceListUpdated(ani_env *env, ani_fn_object callback)
{
    if (env == nullptr || callback == nullptr) {
        WVLOG_E("PutOnDeviceListUpdated nil env or callback");
        return;
    }
    ReplaceCallbackRef(env, callback, on_device_list_updated_callback_);
}

void WebDevicePermissionDelegateAni::ReplaceCallbackRef(ani_env *env, ani_fn_object callback, ani_ref &ref)
{
    if (env == nullptr) {
        WVLOG_E("ReplaceCallbackRef nil env");
        return;
    }
    std::lock_guard<std::mutex> lock(refsMutex_);
    if (ref != nullptr) {
        env->GlobalReference_Delete(ref);
        ref = nullptr;
    }
    if (callback == nullptr) {
        return;
    }
    ani_ref global = nullptr;
    if (env->GlobalReference_Create(static_cast<ani_ref>(callback), &global) != ANI_OK) {
        WVLOG_E("ReplaceCallbackRef GlobalReference_Create failed");
        return;
    }
    ref = global;
}

bool WebDevicePermissionDelegateAni::PostTaskToMain(const std::function<void()> &task)
{
    std::lock_guard<std::mutex> lock(handlerMutex_);
    if (!mainHandler_) {
        std::shared_ptr<AppExecFwk::EventRunner> runner = AppExecFwk::EventRunner::GetMainEventRunner();
        if (!runner) {
            WVLOG_E("PostTaskToMain GetMainEventRunner failed");
            return false;
        }
        mainHandler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    }
    if (!mainHandler_) {
        WVLOG_E("PostTaskToMain mainHandler_ is null");
        return false;
    }
    std::function<void()> copied = task;
    return mainHandler_->PostTask(std::move(copied), DEVICE_PERM_TASK_ID, 0,
                                  AppExecFwk::EventQueue::Priority::HIGH, {});
}

void WebDevicePermissionDelegateAni::CallCallback(ani_env *env, ani_ref ref, ani_ref arg)
{
    if (env == nullptr || ref == nullptr) {
        WVLOG_E("CallCallback nil env or callback");
        return;
    }
    std::vector<ani_ref> args;
    if (arg != nullptr) {
        args.push_back(arg);
    }
    ani_ref result = nullptr;
    if (env->FunctionalObject_Call(reinterpret_cast<ani_fn_object>(ref), args.size(), args.data(),
                                   &result) != ANI_OK) {
        WVLOG_E("CallCallback FunctionalObject_Call failed");
    }
}

void WebDevicePermissionDelegateAni::OnDevicePicker(int32_t nwebId, const std::string &requestId,
    const NWebDevicePermissionRequestBase &requestInfo,
    const std::vector<NWebDevicePermissionDeviceIdentifier> &devices,
    std::shared_ptr<NWebDevicePermissionResultCallback> callback)
{
    WVLOG_I("AniWebDevicePermissionDelegate OnDevicePicker nwebId=%{public}d requestId=%{public}s "
            "deviceCount=%{public}zu",
            nwebId, requestId.c_str(), devices.size());
    // The kernel thread may call this while the JS thread replaces the
    // callback refs; snapshot the null-check under refsMutex_. The posted
    // JS-thread work re-checks under JS-thread ordering.
    bool hasCallback = false;
    {
        std::lock_guard<std::mutex> lock(refsMutex_);
        hasCallback = on_device_picker_callback_ != nullptr;
    }
    if (!hasCallback) {
        WVLOG_E("OnDevicePicker callback is null, cancelling request");
        if (callback) {
            callback->OnCancel();
        }
        return;
    }
    auto self = GetSharedPtr();
    if (!self) {
        if (callback) {
            callback->OnCancel();
        }
        return;
    }
    DevicePickerArgs args;
    args.nwebId = nwebId;
    args.requestId = requestId;
    args.hardwareType = static_cast<int32_t>(requestInfo.hardware_type);
    args.origin = requestInfo.origin;
    args.isIncognito = requestInfo.is_incognito;
    args.devices = devices;
    args.callback = callback;
    auto task = [self, args]() { self->DispatchPickerRequest(args); };
    if (!PostTaskToMain(task)) {
        // Posting failed: resolve inline so the kernel request is not left
        // dangling. Pure C++, safe on the kernel thread.
        WVLOG_E("OnDevicePicker PostTaskToMain failed, cancelling inline");
        if (callback) {
            callback->OnCancel();
        }
    }
}

void WebDevicePermissionDelegateAni::DispatchPickerRequest(const DevicePickerArgs &args)
{
    // Runs on the JS/main thread: the same thread that replaces/releases
    // the callback refs, so re-checking outside refsMutex_ is race-free.
    ani_env *env = nullptr;
    if (vm_ == nullptr || vm_->GetEnv(ANI_VERSION_1, &env) != ANI_OK || env == nullptr) {
        WVLOG_E("DispatchPickerRequest GetEnv failed");
        if (args.callback) {
            args.callback->OnCancel();
        }
        return;
    }
    if (on_device_picker_callback_ == nullptr) {
        WVLOG_E("DispatchPickerRequest callback is null");
        if (args.callback) {
            args.callback->OnCancel();
        }
        return;
    }
    auto *request = new (std::nothrow) WebDevicePermissionRequestAni();
    if (request == nullptr) {
        if (args.callback) {
            args.callback->OnCancel();
        }
        return;
    }
    request->nwebId = args.nwebId;
    request->requestId = args.requestId;
    request->hardwareType = args.hardwareType;
    request->origin = args.origin;
    request->isIncognito = args.isIncognito;
    for (const auto &device : args.devices) {
        WebDeviceIdentifierAni info;
        info.vendorId = device.vendor_id;
        info.productId = device.product_id;
        info.deviceKey = device.device_key;
        info.deviceName = device.device_name;
        request->deviceList.push_back(info);
    }
    request->callback = args.callback;
    ani_ref requestObj = nullptr;
    if (!AniDevicePerm_WrapRequest(env, request, requestObj)) {
        delete request;
        if (args.callback) {
            args.callback->OnCancel();
        }
        return;
    }
    CallCallback(env, on_device_picker_callback_, requestObj);
    WVLOG_I("DispatchPickerRequest dispatched requestId=%{public}s deviceCount=%{public}zu",
            args.requestId.c_str(), args.devices.size());
}

void WebDevicePermissionDelegateAni::OnQueryDevicePermission(
    int32_t nwebId, std::shared_ptr<NWebPermissionOriginsResultCallback> callback)
{
    WVLOG_I("AniWebDevicePermissionDelegate OnQueryDevicePermission nwebId=%{public}d", nwebId);
    bool hasCallback = false;
    {
        std::lock_guard<std::mutex> lock(refsMutex_);
        hasCallback = on_query_permission_callback_ != nullptr;
    }
    if (!hasCallback) {
        // The application never registered onQueryDevicePermission; reply
        // with an empty config (treated as "no granted permissions").
        if (callback) {
            callback->OnReply("");
        }
        return;
    }
    auto self = GetSharedPtr();
    if (!self) {
        if (callback) {
            callback->OnReply("");
        }
        return;
    }
    auto task = [self, callback]() { self->DispatchQueryRequest(callback); };
    if (!PostTaskToMain(task)) {
        WVLOG_E("OnQueryDevicePermission PostTaskToMain failed, replying inline");
        if (callback) {
            callback->OnReply("");
        }
    }
}

void WebDevicePermissionDelegateAni::DispatchQueryRequest(
    std::shared_ptr<NWebPermissionOriginsResultCallback> callback)
{
    ani_env *env = nullptr;
    if (vm_ == nullptr || vm_->GetEnv(ANI_VERSION_1, &env) != ANI_OK || env == nullptr) {
        WVLOG_E("DispatchQueryRequest GetEnv failed");
        if (callback) {
            callback->OnReply("");
        }
        return;
    }
    if (on_query_permission_callback_ == nullptr) {
        if (callback) {
            callback->OnReply("");
        }
        return;
    }
    auto *holder = new (std::nothrow) WebDevicePermissionQueryHolderAni();
    if (holder == nullptr) {
        if (callback) {
            callback->OnReply("");
        }
        return;
    }
    holder->callback = callback;
    holder->replied = false;
    ani_ref queryObj = nullptr;
    if (!AniDevicePerm_WrapQuery(env, holder, queryObj)) {
        delete holder;
        if (callback) {
            callback->OnReply("");
        }
        return;
    }
    CallCallback(env, on_query_permission_callback_, queryObj);
}

void WebDevicePermissionDelegateAni::OnPermissionRevoked(
    int32_t nwebId, const NWebDevicePermissionRevokedEvent &event)
{
    WVLOG_I("AniWebDevicePermissionDelegate OnPermissionRevoked nwebId=%{public}d", nwebId);
    bool hasCallback = false;
    {
        std::lock_guard<std::mutex> lock(refsMutex_);
        hasCallback = on_permission_revoked_callback_ != nullptr;
    }
    if (!hasCallback) {
        return;
    }
    auto self = GetSharedPtr();
    if (!self) {
        return;
    }
    auto task = [self, event]() { self->DispatchRevokedEvent(event); };
    if (!PostTaskToMain(task)) {
        WVLOG_E("OnPermissionRevoked PostTaskToMain failed");
    }
}

void WebDevicePermissionDelegateAni::DispatchRevokedEvent(const NWebDevicePermissionRevokedEvent &event)
{
    ani_env *env = nullptr;
    if (vm_ == nullptr || vm_->GetEnv(ANI_VERSION_1, &env) != ANI_OK || env == nullptr) {
        WVLOG_E("DispatchRevokedEvent GetEnv failed");
        return;
    }
    if (on_permission_revoked_callback_ == nullptr) {
        return;
    }
    ani_ref arg = AniDevicePerm_CreateRevokeEventInner(env, event);
    if (arg == nullptr) {
        return;
    }
    CallCallback(env, on_permission_revoked_callback_, arg);
}

void WebDevicePermissionDelegateAni::OnDeviceListUpdated(
    int32_t nwebId, const NWebDeviceListUpdateEvent &event)
{
    WVLOG_I("AniWebDevicePermissionDelegate OnDeviceListUpdated nwebId=%{public}d", nwebId);
    bool hasCallback = false;
    {
        std::lock_guard<std::mutex> lock(refsMutex_);
        hasCallback = on_device_list_updated_callback_ != nullptr;
    }
    if (!hasCallback) {
        return;
    }
    auto self = GetSharedPtr();
    if (!self) {
        return;
    }
    auto task = [self, event]() { self->DispatchListUpdateEvent(event); };
    if (!PostTaskToMain(task)) {
        WVLOG_E("OnDeviceListUpdated PostTaskToMain failed");
    }
}

void WebDevicePermissionDelegateAni::DispatchListUpdateEvent(const NWebDeviceListUpdateEvent &event)
{
    ani_env *env = nullptr;
    if (vm_ == nullptr || vm_->GetEnv(ANI_VERSION_1, &env) != ANI_OK || env == nullptr) {
        WVLOG_E("DispatchListUpdateEvent GetEnv failed");
        return;
    }
    if (on_device_list_updated_callback_ == nullptr) {
        return;
    }
    ani_ref arg = AniDevicePerm_CreateListUpdateEventInner(env, event);
    if (arg == nullptr) {
        return;
    }
    CallCallback(env, on_device_list_updated_callback_, arg);
}

void AniWebDevicePermissionManager::AddDelegateForWeb(
    int32_t nwebId, std::shared_ptr<WebDevicePermissionDelegateAni> delegate)
{
    if (nwebId < 0 || delegate == nullptr) {
        WVLOG_E("AddDelegateForWeb invalid nwebId=%{public}d or delegate", nwebId);
        return;
    }
    WVLOG_I("AddDelegateForWeb nwebId=%{public}d", nwebId);
    std::shared_ptr<WebDevicePermissionDelegateAni> replaced;
    {
        std::lock_guard<std::mutex> lock(g_aniDevicePermissionDelegateMutex);
        auto it = g_aniDevicePermissionDelegateMap.find(nwebId);
        if (it != g_aniDevicePermissionDelegateMap.end()) {
            // Keep a reference to the replaced delegate so it is destroyed
            // after the lock is released: its destructor locks the map, and
            // destroying it inside insert_or_assign would re-enter the
            // non-recursive mutex on the same thread (deadlock).
            replaced = it->second;
        }
        g_aniDevicePermissionDelegateMap.insert_or_assign(nwebId, delegate);
    }
    auto nweb = NWebHelper::Instance().GetNWeb(nwebId);
    if (!nweb) {
        WVLOG_E("AddDelegateForWeb GetNWeb failed for nwebId=%{public}d", nwebId);
        return;
    }
    nweb->SetDevicePermissionDelegate(delegate);
    WVLOG_I("AddDelegateForWeb registered nwebId=%{public}d", nwebId);
}

void AniWebDevicePermissionManager::RemoveDelegateForWeb(int32_t nwebId)
{
    std::shared_ptr<WebDevicePermissionDelegateAni> delegate;
    {
        std::lock_guard<std::mutex> lock(g_aniDevicePermissionDelegateMutex);
        auto it = g_aniDevicePermissionDelegateMap.find(nwebId);
        if (it != g_aniDevicePermissionDelegateMap.end()) {
            delegate = it->second;
            g_aniDevicePermissionDelegateMap.erase(it);
        }
    }
    auto nweb = NWebHelper::Instance().GetNWeb(nwebId);
    if (nweb) {
        nweb->SetDevicePermissionDelegate(nullptr);
    } else {
        WVLOG_E("RemoveDelegateForWeb GetNWeb failed for nwebId=%{public}d", nwebId);
    }
}

} // namespace NWeb
} // namespace OHOS

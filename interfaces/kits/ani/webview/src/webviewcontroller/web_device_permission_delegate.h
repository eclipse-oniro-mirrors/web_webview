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

#ifndef OHOS_NWEB_ANI_WEB_DEVICE_PERMISSION_DELEGATE_IMPL_H
#define OHOS_NWEB_ANI_WEB_DEVICE_PERMISSION_DELEGATE_IMPL_H

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <ani.h>

#include "event_handler.h"
#include "nweb_device_permission_delegate.h"
#include "web_device_permission_request.h"

namespace OHOS {
namespace NWeb {

// ANI implementation of NWebDevicePermissionDelegate. The arkweb kernel
// invokes the OnXxx methods (possibly on a kernel thread); all ani work is
// marshalled to the JS/main thread through the main event runner. Posted
// tasks hold a shared_ptr copy so the delegate outlives them. If posting
// fails, a pure-C++ fallback resolves the kernel request (OnCancel /
// OnReply("")) so it is never left dangling.
//
// Lifetime: created by WebDevicePermissionDelegate::Create() which stores a
// strong self reference inside the object and returns the raw pointer for
// the ani wrapper's nativePtr. The self reference is dropped by Release()
// when the ani object is collected (Cleaner). The kernel and the manager
// below hold additional shared_ptr references, so the C++ object (and the
// callback global references it owns) stay alive until the kernel drops
// them, even if the ani object has already been collected.
class WebDevicePermissionDelegateAni : public NWebDevicePermissionDelegate,
                                       public std::enable_shared_from_this<WebDevicePermissionDelegateAni> {
public:
    // Creates the delegate with a strong self reference; returns the raw
    // pointer to be stored in the ani wrapper's nativePtr field.
    static WebDevicePermissionDelegateAni *Create(ani_env *env);

    // Drops the self reference held for the ani wrapper. Called by the
    // Cleaner when the ani delegate object is collected. May destroy the
    // object when no other shared_ptr reference is left.
    static void Release(WebDevicePermissionDelegateAni *delegate);

    ~WebDevicePermissionDelegateAni() override;

    void OnDevicePicker(int32_t nwebId, const std::string &requestId,
        const NWebDevicePermissionRequestBase &requestInfo,
        const std::vector<NWebDevicePermissionDeviceIdentifier> &devices,
        std::shared_ptr<NWebDevicePermissionResultCallback> callback) override;

    void OnQueryDevicePermission(int32_t nwebId,
        std::shared_ptr<NWebPermissionOriginsResultCallback> callback) override;

    void OnPermissionRevoked(int32_t nwebId, const NWebDevicePermissionRevokedEvent &event) override;

    void OnDeviceListUpdated(int32_t nwebId, const NWebDeviceListUpdateEvent &event) override;

    // Callback registration from the ani onXxx bindings. Runs on the JS
    // thread; replaces the stored global reference under refsMutex_.
    void PutOnDevicePicker(ani_env *env, ani_fn_object callback);
    void PutOnQueryDevicePermission(ani_env *env, ani_fn_object callback);
    void PutOnPermissionRevoked(ani_env *env, ani_fn_object callback);
    void PutOnDeviceListUpdated(ani_env *env, ani_fn_object callback);

    // Returns a shared_ptr copy (self_ when present, shared_from_this
    // otherwise).
    std::shared_ptr<WebDevicePermissionDelegateAni> GetSharedPtr();

private:
    explicit WebDevicePermissionDelegateAni(ani_env *env);

    void ReplaceCallbackRef(ani_env *env, ani_fn_object callback, ani_ref &ref);

    // Posts |task| to the main event runner. Returns false (and the caller
    // must run its fallback) when the runner/handler is unavailable or
    // posting fails.
    bool PostTaskToMain(const std::function<void()> &task);

    // JS-thread continuations. Every failure path resolves the kernel
    // request so it is never left dangling.
    // Kernel callback arguments of one device picker request, grouped to
    // keep the dispatch method within the parameter-count limit (mirrors
    // the NAPI PickerRequestArgs).
    struct DevicePickerArgs {
        int32_t nwebId = -1;
        std::string requestId;
        int32_t hardwareType = 0;
        std::string origin;
        bool isIncognito = false;
        std::vector<NWebDevicePermissionDeviceIdentifier> devices;
        std::shared_ptr<NWebDevicePermissionResultCallback> callback = nullptr;
    };

    void DispatchPickerRequest(const DevicePickerArgs &args);
    void DispatchQueryRequest(std::shared_ptr<NWebPermissionOriginsResultCallback> callback);
    void DispatchRevokedEvent(const NWebDevicePermissionRevokedEvent &event);
    void DispatchListUpdateEvent(const NWebDeviceListUpdateEvent &event);

    // Invokes the callback global reference with |arg| (may be null). Logs
    // failures; does not resolve the kernel request (the ani object handed
    // to the application keeps the request resolvable).
    void CallCallback(ani_env *env, ani_ref ref, ani_ref arg);

    ani_vm *vm_ = nullptr;

    // Protects the callback global references: kernel threads read them for
    // the early null-check while the JS thread replaces/releases them.
    std::mutex refsMutex_;
    ani_ref on_device_picker_callback_ = nullptr;
    ani_ref on_query_permission_callback_ = nullptr;
    ani_ref on_permission_revoked_callback_ = nullptr;
    ani_ref on_device_list_updated_callback_ = nullptr;

    // Synchronizes self_ accesses: Release() (finalizer thread) drops the
    // self reference while kernel threads read it in GetSharedPtr().
    std::mutex selfMutex_;

    std::mutex handlerMutex_;
    std::shared_ptr<AppExecFwk::EventHandler> mainHandler_ = nullptr;

    // Strong self reference held on behalf of the ani wrapper. Dropped by
    // Release() on collection of the ani object.
    std::shared_ptr<WebDevicePermissionDelegateAni> self_ = nullptr;
};

// Tracks the active ANI device permission delegate per nwebId and registers
// it with the arkweb kernel. Mirrors the NAPI WebDevicePermissionManager.
namespace AniWebDevicePermissionManager {
void AddDelegateForWeb(int32_t nwebId, std::shared_ptr<WebDevicePermissionDelegateAni> delegate);
void RemoveDelegateForWeb(int32_t nwebId);
} // namespace AniWebDevicePermissionManager

} // namespace NWeb
} // namespace OHOS

#endif // OHOS_NWEB_ANI_WEB_DEVICE_PERMISSION_DELEGATE_IMPL_H

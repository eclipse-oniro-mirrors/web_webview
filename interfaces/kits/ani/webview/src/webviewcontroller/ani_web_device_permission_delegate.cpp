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

#include "ani_web_device_permission_delegate.h"

#include <array>

#ifdef WEBVIEW_UNIT_TEST
#include "test_mock_ani_parse_utils.h"
#else
#include "ani_parse_utils.h"
#endif
#include "ani_web_device_permission_request.h"
#include "nweb_log.h"
#include "web_device_permission_delegate.h"

namespace OHOS {
namespace NWeb {

namespace {
WebDevicePermissionDelegateAni *UnwrapDelegate(ani_env *env, ani_object object)
{
    if (env == nullptr || object == nullptr) {
        return nullptr;
    }
    return reinterpret_cast<WebDevicePermissionDelegateAni *>(AniParseUtils::Unwrap(env, object));
}

void DelegateConstructor(ani_env *env, ani_object object)
{
    if (env == nullptr || object == nullptr) {
        WVLOG_E("WebDevicePermissionDelegate ctor nil env or object");
        return;
    }
    auto *delegate = WebDevicePermissionDelegateAni::Create(env);
    if (delegate == nullptr) {
        WVLOG_E("WebDevicePermissionDelegate ctor Create failed");
        return;
    }
    if (!AniParseUtils::Wrap(env, object, ANI_CLASS_WEB_DEVICE_PERMISSION_DELEGATE,
                             reinterpret_cast<ani_long>(delegate))) {
        WVLOG_E("WebDevicePermissionDelegate ctor wrap failed");
        WebDevicePermissionDelegateAni::Release(delegate);
    }
}

void OnDeviceSelect(ani_env *env, ani_object object, ani_fn_object callback)
{
    auto *delegate = UnwrapDelegate(env, object);
    if (delegate == nullptr) {
        WVLOG_E("onDeviceSelect unwrap delegate failed");
        return;
    }
    delegate->PutOnDevicePicker(env, callback);
}

void OnQueryDevicePermission(ani_env *env, ani_object object, ani_fn_object callback)
{
    auto *delegate = UnwrapDelegate(env, object);
    if (delegate == nullptr) {
        WVLOG_E("onQueryDevicePermission unwrap delegate failed");
        return;
    }
    delegate->PutOnQueryDevicePermission(env, callback);
}

void OnPermissionRevoked(ani_env *env, ani_object object, ani_fn_object callback)
{
    auto *delegate = UnwrapDelegate(env, object);
    if (delegate == nullptr) {
        WVLOG_E("onDevicePermissionRevoke unwrap delegate failed");
        return;
    }
    delegate->PutOnPermissionRevoked(env, callback);
}

void OnDeviceListUpdated(ani_env *env, ani_object object, ani_fn_object callback)
{
    auto *delegate = UnwrapDelegate(env, object);
    if (delegate == nullptr) {
        WVLOG_E("onDeviceListUpdate unwrap delegate failed");
        return;
    }
    delegate->PutOnDeviceListUpdated(env, callback);
}
} // namespace

ani_status StsWebDevicePermissionDelegateInit(ani_env *env)
{
    if (env == nullptr) {
        WVLOG_E("StsWebDevicePermissionDelegateInit env is nullptr");
        return ANI_ERROR;
    }
    ani_class delegateCls = nullptr;
    ani_status status = env->FindClass(ANI_CLASS_WEB_DEVICE_PERMISSION_DELEGATE, &delegateCls);
    if (status != ANI_OK || delegateCls == nullptr) {
        WVLOG_E("StsWebDevicePermissionDelegateInit find class failed, status: %{public}d", status);
        return ANI_ERROR;
    }
    std::array allMethods = {
        ani_native_function { "<ctor>", nullptr, reinterpret_cast<void *>(DelegateConstructor) },
        ani_native_function { "onDeviceSelect", nullptr, reinterpret_cast<void *>(OnDeviceSelect) },
        ani_native_function { "onQueryDevicePermission", nullptr,
                              reinterpret_cast<void *>(OnQueryDevicePermission) },
        ani_native_function { "onDevicePermissionRevoke", nullptr,
                              reinterpret_cast<void *>(OnPermissionRevoked) },
        ani_native_function { "onDeviceListUpdate", nullptr,
                              reinterpret_cast<void *>(OnDeviceListUpdated) },
    };
    status = env->Class_BindNativeMethods(delegateCls, allMethods.data(), allMethods.size());
    if (status != ANI_OK) {
        WVLOG_E("StsWebDevicePermissionDelegateInit Class_BindNativeMethods failed, status: %{public}d",
                status);
        return ANI_ERROR;
    }
    return ANI_OK;
}

} // namespace NWeb
} // namespace OHOS

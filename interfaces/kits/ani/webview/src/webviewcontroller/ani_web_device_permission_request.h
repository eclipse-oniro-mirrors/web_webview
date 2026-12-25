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

#ifndef OHOS_NWEB_ANI_WEB_DEVICE_PERMISSION_REQUEST_H
#define OHOS_NWEB_ANI_WEB_DEVICE_PERMISSION_REQUEST_H

#include <ani.h>

#include "web_device_permission_request.h"

namespace OHOS {
namespace NWeb {

// ANI class names of the device permission objects declared in
// @ohos.web.webview.ets (module @ohos.web.webview, namespace webview).
constexpr const char *ANI_CLASS_WEB_DEVICE_PERMISSION_DELEGATE =
    "@ohos.web.webview.webview.WebDevicePermissionDelegate";
constexpr const char *ANI_CLASS_WEB_DEVICE_PERMISSION_REQUEST =
    "@ohos.web.webview.webview.WebDevicePermissionRequest";
constexpr const char *ANI_CLASS_WEB_DEVICE_PERMISSION_QUERY =
    "@ohos.web.webview.webview.WebDevicePermissionQuery";
constexpr const char *ANI_CLASS_WEB_DEVICE_PERMISSION_REQUEST_INFO_INNER =
    "@ohos.web.webview.webview.WebDevicePermissionRequestInfoInner";
constexpr const char *ANI_CLASS_WEB_DEVICE_IDENTIFIER_INNER =
    "@ohos.web.webview.webview.WebDeviceIdentifierInner";
constexpr const char *ANI_CLASS_WEB_DEVICE_PERMISSION_REVOKE_EVENT_INNER =
    "@ohos.web.webview.webview.WebDevicePermissionRevokeEventInner";
constexpr const char *ANI_CLASS_WEB_DEVICE_LIST_UPDATE_EVENT_INNER =
    "@ohos.web.webview.webview.WebDeviceListUpdateEventInner";
constexpr const char *ANI_ENUM_WEB_HARDWARE_TYPE =
    "@ohos.web.webview.webview.WebHardwareType";
constexpr const char *ANI_ENUM_WEB_DEVICE_GUARD_POLICY =
    "@ohos.web.webview.webview.WebDeviceGuardPolicy";
constexpr const char *ANI_ENUM_WEB_DEVICE_LIST_UPDATE_ACTION =
    "@ohos.web.webview.webview.WebDeviceListUpdateAction";

// Binds the native methods of WebDevicePermissionRequest /
// WebDevicePermissionQuery. Called from the module ANI_Constructor.
ani_status StsWebDevicePermissionRequestInit(ani_env *env);
ani_status StsWebDevicePermissionQueryInit(ani_env *env);

// ---- JS object builders used by the delegate dispatch (JS thread only) ----

// Creates a WebDeviceIdentifierInner object. Returns nullptr on failure.
ani_ref AniDevicePerm_CreateDeviceIdentifierInner(
    ani_env *env, const NWebDevicePermissionDeviceIdentifier &device);

// Creates a WebDevicePermissionRequestInfoInner object. |hardwareType| is
// the raw WebHardwareType value. Returns nullptr on failure.
ani_ref AniDevicePerm_CreateRequestInfoInner(
    ani_env *env, int32_t hardwareType, const std::string &origin, bool isIncognito);

// Creates a WebDevicePermissionRevokeEventInner object. Returns nullptr on
// failure.
ani_ref AniDevicePerm_CreateRevokeEventInner(
    ani_env *env, const NWebDevicePermissionRevokedEvent &event);

// Creates a WebDeviceListUpdateEventInner object. Returns nullptr on
// failure.
ani_ref AniDevicePerm_CreateListUpdateEventInner(
    ani_env *env, const NWebDeviceListUpdateEvent &event);

// Creates the WebDevicePermissionRequest ani object and binds |request| via
// bindNativePtr (ownership transfers to the ani wrapper on success).
// Returns false on failure; the caller keeps ownership of |request|.
bool AniDevicePerm_WrapRequest(ani_env *env, WebDevicePermissionRequestAni *request, ani_ref &out);

// Creates the WebDevicePermissionQuery ani object and binds |holder| via
// bindNativePtr (ownership transfers to the ani wrapper on success).
// Returns false on failure; the caller keeps ownership of |holder|.
bool AniDevicePerm_WrapQuery(ani_env *env, WebDevicePermissionQueryHolderAni *holder, ani_ref &out);

// Reads and validates vendorId, productId, deviceKey and the optional
// deviceName from an application-provided WebDeviceIdentifier object.
// Exposed (non-static) for unit testing: primitive int fields must be read
// with the typed ani getter, not the ref getter.
bool AniDevicePerm_ParseDeviceIdentifier(ani_env *env, ani_object obj, WebDeviceIdentifierAni &out);

} // namespace NWeb
} // namespace OHOS

#endif // OHOS_NWEB_ANI_WEB_DEVICE_PERMISSION_REQUEST_H

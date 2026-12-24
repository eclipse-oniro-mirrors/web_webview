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

#ifndef OHOS_NWEB_ANI_WEB_DEVICE_PERMISSION_REQUEST_DATA_H
#define OHOS_NWEB_ANI_WEB_DEVICE_PERMISSION_REQUEST_DATA_H

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <ani.h>

#include "nweb_device_permission_delegate.h"

namespace OHOS {
namespace NWeb {

// Interface limits shared by the ANI device permission bindings. Kept in sync
// with the NAPI bindings (napi_web_device_permission_helpers.h) and the public
// API definition.
constexpr size_t DEVICE_PERM_MAX_PERMISSION_LIST_SIZE = 1024;
constexpr size_t DEVICE_PERM_MAX_SITE_POLICIES_SIZE = 256;
constexpr size_t DEVICE_PERM_MAX_ORIGIN_LENGTH = 512;
constexpr size_t DEVICE_PERM_MAX_DEVICE_KEY_LENGTH = 256;
constexpr int32_t DEVICE_PERM_MAX_DEVICE_ID = 65535;
constexpr int32_t DEVICE_PERM_MAX_HARDWARE_TYPE = 3;
constexpr size_t DEVICE_PERM_HARDWARE_TYPE_COUNT = 4;
constexpr int32_t DEVICE_PERM_MAX_GUARD_POLICY = 2;

// Device identifier parsed from / exposed to the ANI application objects.
struct WebDeviceIdentifierAni {
    int32_t vendorId = 0;
    int32_t productId = 0;
    std::string deviceKey;
    std::string deviceName;
};

// Holds the data needed by a WebDevicePermissionRequest ani object. The
// lifecycle is bound to the ani wrapper: when the ArkTS object is collected,
// the Cleaner entry auto-cancels the kernel request via the result callback
// and deletes this struct.
struct WebDevicePermissionRequestAni {
    // request info fields (hardware_type is the raw WebHardwareType value)
    int32_t hardwareType = 0;
    std::string origin;
    bool isIncognito = false;
    std::string requestId;
    std::vector<WebDeviceIdentifierAni> deviceList;
    int32_t nwebId = -1;

    // Whether select()/cancel() has already been invoked; prevents
    // double-response to the kernel.
    bool answered = false;

    // Kernel-side result callback. select()/cancel() resolves the request
    // through it exactly once. May be null when no kernel hookup is present.
    std::shared_ptr<NWebDevicePermissionResultCallback> callback = nullptr;
};

// Holds the state of a WebDevicePermissionQuery ani object. reply()/cancel()
// resolve the query exactly once; if the object is collected without an
// answer, the Cleaner entry replies with the "null" sentinel (keep the
// current kernel configuration) and deletes this holder.
struct WebDevicePermissionQueryHolderAni {
    std::shared_ptr<NWebPermissionOriginsResultCallback> callback = nullptr;
    bool replied = false;
};

} // namespace NWeb
} // namespace OHOS

#endif // OHOS_NWEB_ANI_WEB_DEVICE_PERMISSION_REQUEST_DATA_H

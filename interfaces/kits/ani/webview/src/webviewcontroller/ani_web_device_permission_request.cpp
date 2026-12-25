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

#include "ani_web_device_permission_request.h"

#include <array>
#include <set>

#ifdef WEBVIEW_UNIT_TEST
#include "test_mock_ani_parse_utils.h"
#else
#include "ani_parse_utils.h"
#endif
#include "nweb_log.h"

#include <securec.h>

namespace OHOS {
namespace NWeb {

namespace {

// ---- small ANI field helpers (JS-thread only) ----

bool GetRefField(ani_env *env, ani_object obj, const char *name, ani_ref &out)
{
    if (env == nullptr || obj == nullptr) {
        return false;
    }
    ani_ref val = nullptr;
    if (env->Object_GetFieldByName_Ref(obj, name, &val) != ANI_OK || val == nullptr) {
        return false;
    }
    ani_boolean isUndefined = ANI_TRUE;
    if (env->Reference_IsUndefined(val, &isUndefined) == ANI_OK && isUndefined) {
        return false;
    }
    ani_boolean isNull = ANI_TRUE;
    if (env->Reference_IsNull(val, &isNull) == ANI_OK && isNull) {
        return false;
    }
    out = val;
    return true;
}

// Reads an int-declared primitive field. The typed getter must match the
// field's EtsType: Object_GetFieldByName_Ref fails with ANI_INVALID_TYPE on
// i32 fields (AniTypeInfo<ani_ref> is EtsType::OBJECT only).
bool GetIntField(ani_env *env, ani_object obj, const char *name, int32_t &out)
{
    if (env == nullptr || obj == nullptr) {
        return false;
    }
    ani_int value = 0;
    if (env->Object_GetFieldByName_Int(obj, name, &value) != ANI_OK) {
        return false;
    }
    out = value;
    return true;
}

bool GetStringField(ani_env *env, ani_object obj, const char *name, std::string &out)
{
    if (env == nullptr || obj == nullptr) {
        return false;
    }
    ani_ref val = nullptr;
    if (!GetRefField(env, obj, name, val)) {
        return false;
    }
    return AniParseUtils::ParseString(env, val, out);
}

// 0 = absent, 1 = present and parsed, -1 = present but wrong type.
// Tries the boolean primitive getter first, then falls back to the ref
// getter (fields typed boolean|undefined are ref-typed and hold a boxed
// std.core.Boolean).
int32_t GetOptionalBoolField(ani_env *env, ani_object obj, const char *name, bool &out)
{
    if (env == nullptr || obj == nullptr) {
        return 0;
    }
    ani_boolean value = ANI_FALSE;
    ani_status status = env->Object_GetFieldByName_Boolean(obj, name, &value);
    if (status == ANI_OK) {
        out = (value == ANI_TRUE);
        return 1;
    }
    ani_ref val = nullptr;
    if (env->Object_GetFieldByName_Ref(obj, name, &val) != ANI_OK || val == nullptr) {
        // Field absent (ANI_NOT_FOUND) or not boolean/ref-typed.
        return 0;
    }
    ani_boolean isUndefined = ANI_TRUE;
    if (env->Reference_IsUndefined(val, &isUndefined) == ANI_OK && isUndefined) {
        return 0;
    }
    ani_boolean isNull = ANI_TRUE;
    if (env->Reference_IsNull(val, &isNull) == ANI_OK && isNull) {
        return 0;
    }
    return AniParseUtils::ParseBoolean(env, val, out) ? 1 : -1;
}

bool GetEnumField(ani_env *env, ani_object obj, const char *name, int32_t &out)
{
    if (env == nullptr || obj == nullptr) {
        return false;
    }
    ani_ref val = nullptr;
    if (!GetRefField(env, obj, name, val)) {
        return false;
    }
    ani_int value = 0;
    if (env->EnumItem_GetValue_Int(static_cast<ani_enum_item>(val), &value) != ANI_OK) {
        return false;
    }
    out = value;
    return true;
}

bool SetStringProperty(ani_env *env, ani_object obj, const char *name, const std::string &value)
{
    if (env == nullptr || obj == nullptr) {
        WVLOG_E("SetStringProperty nil env or object");
        return false;
    }
    ani_string str = nullptr;
    if (env->String_NewUTF8(value.c_str(), value.size(), &str) != ANI_OK || str == nullptr) {
        WVLOG_E("SetStringProperty String_NewUTF8 %{public}s failed", name);
        return false;
    }
    if (env->Object_SetPropertyByName_Ref(obj, name, str) != ANI_OK) {
        WVLOG_E("SetStringProperty set %{public}s failed", name);
        return false;
    }
    return true;
}

bool GetEnumItemByValue(ani_env *env, const char *enumName, int32_t value, ani_enum_item &item)
{
    if (env == nullptr) {
        return false;
    }
    return AniParseUtils::GetEnumItemByIndex(env, enumName, value, item);
}

bool CreateObjectVoid(ani_env *env, const char *className, ani_object &object)
{
    if (env == nullptr) {
        return false;
    }
    return AniParseUtils::CreateObjectVoid(env, className, object);
}

// ---- JSON serialization for reply() (mirrors the NAPI implementation) ----

constexpr unsigned char JSON_CONTROL_CHAR_MAX = 0x20;
constexpr size_t JSON_UNICODE_ESCAPE_BUF_SIZE = 8;
constexpr size_t JSON_ENCLOSING_QUOTES_SIZE = 2;

void AppendControlCharEscape(std::string &output, unsigned int c)
{
    char buf[JSON_UNICODE_ESCAPE_BUF_SIZE] = { 0 };
    if (snprintf_s(buf, sizeof(buf), sizeof(buf) - 1, "\\u%04x", c) > 0) {
        output += buf;
    }
}

std::string EscapeJsonString(const std::string &input)
{
    std::string output;
    output.reserve(input.size() + JSON_ENCLOSING_QUOTES_SIZE);
    for (char c : input) {
        switch (c) {
            case '"':
                output += "\\\"";
                break;
            case '\\':
                output += "\\\\";
                break;
            case '\b':
                output += "\\b";
                break;
            case '\f':
                output += "\\f";
                break;
            case '\n':
                output += "\\n";
                break;
            case '\r':
                output += "\\r";
                break;
            case '\t':
                output += "\\t";
                break;
            default:
                if (static_cast<unsigned char>(c) < JSON_CONTROL_CHAR_MAX) {
                    AppendControlCharEscape(output, static_cast<unsigned char>(c));
                } else {
                    output += c;
                }
                break;
        }
    }
    return output;
}

bool IsArrayObject(ani_env *env, ani_object obj)
{
    if (obj == nullptr) {
        return false;
    }
    ani_class arrayClass = nullptr;
    if (env->FindClass("std.core.Array", &arrayClass) != ANI_OK) {
        return false;
    }
    ani_boolean isArray = ANI_FALSE;
    if (env->Object_InstanceOf(obj, arrayClass, &isArray) != ANI_OK) {
        return false;
    }
    return isArray == ANI_TRUE;
}

bool GetArrayLength(ani_env *env, ani_array array, ani_int &length)
{
    return env->Object_GetPropertyByName_Int(static_cast<ani_object>(array), "length", &length) == ANI_OK;
}

// One entry of WebDevicePermissionConfig.permissionList.
struct PermissionItem {
    int32_t vendorId = -1;
    int32_t productId = -1;
    std::string deviceKey;
    std::string origin;
    bool incognito = false;
    bool hasIncognito = false;
};

bool ParsePermissionItem(ani_env *env, ani_object item, PermissionItem &out)
{
    if (!GetIntField(env, item, "vendorId", out.vendorId) ||
        !GetIntField(env, item, "productId", out.productId) ||
        !GetStringField(env, item, "deviceKey", out.deviceKey) ||
        !GetStringField(env, item, "origin", out.origin)) {
        return false;
    }
    bool incognito = false;
    int32_t incognitoState = GetOptionalBoolField(env, item, "incognito", incognito);
    if (incognitoState < 0) {
        return false;
    }
    out.hasIncognito = incognitoState == 1;
    out.incognito = incognito;
    return out.vendorId >= 0 && out.vendorId <= DEVICE_PERM_MAX_DEVICE_ID &&
        out.productId >= 0 && out.productId <= DEVICE_PERM_MAX_DEVICE_ID &&
        out.deviceKey.length() <= DEVICE_PERM_MAX_DEVICE_KEY_LENGTH &&
        out.origin.length() <= DEVICE_PERM_MAX_ORIGIN_LENGTH;
}

void AppendPermissionItem(std::string &out, const PermissionItem &item)
{
    out += "{\"vendorId\":" + std::to_string(item.vendorId) +
        ",\"productId\":" + std::to_string(item.productId) +
        ",\"deviceKey\":\"" + EscapeJsonString(item.deviceKey) +
        "\",\"origin\":\"" + EscapeJsonString(item.origin) + "\"";
    if (item.hasIncognito) {
        out += ",\"incognito\":" + std::string(item.incognito ? "true" : "false");
    }
    out += "}";
}

// Serializes the permissionList of one config entry. Invalid / over-limit
// items are ignored; the same (origin, incognito, device) is kept once.
void SerializePermissionList(ani_env *env, ani_object entry, std::string &out)
{
    if (env == nullptr || entry == nullptr) {
        return;
    }
    ani_ref permListRef = nullptr;
    if (!GetRefField(env, entry, "permissionList", permListRef)) {
        return;
    }
    ani_object permList = static_cast<ani_object>(permListRef);
    if (!IsArrayObject(env, permList)) {
        return;
    }
    ani_int length = 0;
    if (!GetArrayLength(env, static_cast<ani_array>(permList), length)) {
        return;
    }
    out += ",\"permissionList\":[";
    bool firstItem = true;
    ani_int written = 0;
    std::set<std::string> seenItems;
    for (ani_int i = 0; i < length && written < static_cast<ani_int>(DEVICE_PERM_MAX_PERMISSION_LIST_SIZE);
         ++i) {
        ani_ref itemRef = nullptr;
        if (env->Array_Get(static_cast<ani_array>(permList), i, &itemRef) != ANI_OK || itemRef == nullptr) {
            continue;
        }
        ani_object item = static_cast<ani_object>(itemRef);
        PermissionItem parsed;
        if (!ParsePermissionItem(env, item, parsed)) {
            WVLOG_W("SerializeConfigEntry permission item %{public}d ignored (invalid/out-of-range)", i);
            continue;
        }
        const std::string itemKey = parsed.origin + "|" + (parsed.incognito ? "1" : "0") + "|" +
            std::to_string(parsed.vendorId) + ":" + std::to_string(parsed.productId) + ":" +
            parsed.deviceKey;
        if (!seenItems.insert(itemKey).second) {
            WVLOG_W("SerializeConfigEntry duplicate permission item %{public}d ignored", i);
            continue;
        }
        if (!firstItem) {
            out += ",";
        }
        firstItem = false;
        AppendPermissionItem(out, parsed);
        ++written;
    }
    out += "]";
}

// One entry of WebDeviceGuardConfig.sitePolicies.
struct SitePolicy {
    std::string origin;
    int32_t policy = -1;
    bool incognito = false;
    bool hasIncognito = false;
};

bool ParseSitePolicy(ani_env *env, ani_object site, SitePolicy &out)
{
    if (!GetStringField(env, site, "origin", out.origin) ||
        !GetEnumField(env, site, "policy", out.policy)) {
        return false;
    }
    bool incognito = false;
    int32_t incognitoState = GetOptionalBoolField(env, site, "incognito", incognito);
    if (incognitoState < 0) {
        return false;
    }
    out.hasIncognito = incognitoState == 1;
    out.incognito = incognito;
    return out.origin.length() <= DEVICE_PERM_MAX_ORIGIN_LENGTH &&
        out.policy >= 0 && out.policy <= DEVICE_PERM_MAX_GUARD_POLICY;
}

void AppendSitePolicy(std::string &out, const SitePolicy &site)
{
    out += "{\"origin\":\"" + EscapeJsonString(site.origin) +
        "\",\"policy\":" + std::to_string(site.policy);
    if (site.hasIncognito) {
        out += ",\"incognito\":" + std::string(site.incognito ? "true" : "false");
    }
    out += "}";
}

// Serializes "sitePolicies":[...] (no leading comma) from |guard|.
void SerializeSitePolicies(ani_env *env, ani_object guard, std::string &out)
{
    if (env == nullptr || guard == nullptr) {
        return;
    }
    ani_ref sitePoliciesRef = nullptr;
    if (!GetRefField(env, guard, "sitePolicies", sitePoliciesRef)) {
        return;
    }
    ani_object sitePolicies = static_cast<ani_object>(sitePoliciesRef);
    if (!IsArrayObject(env, sitePolicies)) {
        return;
    }
    ani_int length = 0;
    if (!GetArrayLength(env, static_cast<ani_array>(sitePolicies), length)) {
        return;
    }
    out += "\"sitePolicies\":[";
    bool firstSite = true;
    ani_int written = 0;
    std::set<std::string> seenSiteOrigins;
    for (ani_int i = 0; i < length && written < static_cast<ani_int>(DEVICE_PERM_MAX_SITE_POLICIES_SIZE);
         ++i) {
        ani_ref siteRef = nullptr;
        if (env->Array_Get(static_cast<ani_array>(sitePolicies), i, &siteRef) != ANI_OK ||
            siteRef == nullptr) {
            continue;
        }
        ani_object site = static_cast<ani_object>(siteRef);
        SitePolicy parsed;
        if (!ParseSitePolicy(env, site, parsed)) {
            WVLOG_W("SerializeConfigEntry site policy %{public}d ignored (invalid/out-of-range)", i);
            continue;
        }
        if (!seenSiteOrigins.insert(parsed.origin).second) {
            WVLOG_W("SerializeConfigEntry duplicate site policy %{public}d ignored", i);
            continue;
        }
        if (!firstSite) {
            out += ",";
        }
        firstSite = false;
        AppendSitePolicy(out, parsed);
        ++written;
    }
    out += "]";
}

// Serializes the optional guard object: WebDeviceGuardConfig
// {globalPolicy, sitePolicies}.
void SerializeGuardConfig(ani_env *env, ani_object entry, std::string &out)
{
    if (env == nullptr || entry == nullptr) {
        return;
    }
    ani_ref guardRef = nullptr;
    if (!GetRefField(env, entry, "guard", guardRef)) {
        return;
    }
    ani_object guard = static_cast<ani_object>(guardRef);
    out += ",\"guard\":{";
    bool firstField = true;
    int32_t globalPolicy = -1;
    if (GetEnumField(env, guard, "globalPolicy", globalPolicy) &&
        globalPolicy >= 0 && globalPolicy <= DEVICE_PERM_MAX_GUARD_POLICY) {
        // The global policy only accepts ASK/BLOCK; DEFAULT is treated as ASK.
        if (globalPolicy == static_cast<int32_t>(NWebDeviceGuardPolicy::DEFAULT)) {
            globalPolicy = static_cast<int32_t>(NWebDeviceGuardPolicy::ASK);
        }
        out += "\"globalPolicy\":" + std::to_string(globalPolicy);
        firstField = false;
    }
    std::string sites;
    SerializeSitePolicies(env, guard, sites);
    if (!sites.empty()) {
        if (!firstField) {
            out += ",";
        }
        out += sites;
    }
    out += "}";
}

// Serializes one WebDevicePermissionConfig entry into the kernel's JSON
// schema; |hardwareType| has already been validated by the caller.
void SerializeConfigEntry(ani_env *env, ani_object entry, int32_t hardwareType, std::string &out)
{
    if (env == nullptr || entry == nullptr) {
        return;
    }
    out += "{\"hardwareType\":" + std::to_string(hardwareType);
    SerializePermissionList(env, entry, out);
    SerializeGuardConfig(env, entry, out);
    out += "}";
}

// Serializes reply(config: Array<WebDevicePermissionConfig>) into the
// kernel's JSON schema (the SDK has no ani JSON stringify). Only the first
// entry per hardwareType is kept; invalid / over-limit entries are ignored.
void SerializeConfigArray(ani_env *env, ani_object array, std::string &config)
{
    if (env == nullptr || array == nullptr) {
        config = "[]";
        return;
    }
    ani_int length = 0;
    if (!GetArrayLength(env, static_cast<ani_array>(array), length)) {
        config = "[]";
        return;
    }
    std::vector<bool> seenHardwareTypes(DEVICE_PERM_HARDWARE_TYPE_COUNT, false);
    config = "[";
    size_t written = 0;
    for (ani_int i = 0; i < length; ++i) {
        ani_ref entryRef = nullptr;
        if (env->Array_Get(static_cast<ani_array>(array), i, &entryRef) != ANI_OK || entryRef == nullptr) {
            continue;
        }
        ani_object entry = static_cast<ani_object>(entryRef);
        int32_t hardwareType = -1;
        if (!GetEnumField(env, entry, "hardwareType", hardwareType) ||
            hardwareType < 0 || hardwareType > DEVICE_PERM_MAX_HARDWARE_TYPE) {
            WVLOG_W("PermissionOrigins_Reply invalid hardwareType=%{public}d at index %{public}d ignored",
                    hardwareType, i);
            continue;
        }
        // Duplicate hardwareType: only the first entry is adopted.
        if (seenHardwareTypes[static_cast<size_t>(hardwareType)]) {
            WVLOG_W("PermissionOrigins_Reply duplicate hardwareType=%{public}d at index %{public}d ignored",
                    hardwareType, i);
            continue;
        }
        seenHardwareTypes[static_cast<size_t>(hardwareType)] = true;
        std::string serialized;
        SerializeConfigEntry(env, entry, hardwareType, serialized);
        if (written > 0) {
            config += ",";
        }
        config += serialized;
        ++written;
    }
    config += "]";
}

// ---- request/query unwrapping ----

WebDevicePermissionRequestAni *UnwrapRequest(ani_env *env, ani_object object)
{
    if (env == nullptr || object == nullptr) {
        return nullptr;
    }
    return reinterpret_cast<WebDevicePermissionRequestAni *>(AniParseUtils::Unwrap(env, object));
}

WebDevicePermissionQueryHolderAni *UnwrapQuery(ani_env *env, ani_object object)
{
    if (env == nullptr || object == nullptr) {
        return nullptr;
    }
    return reinterpret_cast<WebDevicePermissionQueryHolderAni *>(AniParseUtils::Unwrap(env, object));
}

// Forwards the user's selection to the arkweb kernel through the result
// callback captured in the request.
void NotifyKernelSelect(WebDevicePermissionRequestAni *request, const WebDeviceIdentifierAni &device)
{
    if (request == nullptr) {
        return;
    }
    WVLOG_I("NotifyKernelSelect nwebId=%{public}d requestId=%{public}s deviceKey=%{public}s",
            request->nwebId, request->requestId.c_str(), device.deviceKey.c_str());
    if (!request->callback) {
        WVLOG_W("NotifyKernelSelect callback is null, kernel hookup not present");
        return;
    }
    NWebDevicePermissionDeviceIdentifier nwebDevice;
    nwebDevice.vendor_id = device.vendorId;
    nwebDevice.product_id = device.productId;
    nwebDevice.device_key = device.deviceKey;
    nwebDevice.device_name = device.deviceName;
    request->callback->OnSelect(nwebDevice);
}

void NotifyKernelCancel(WebDevicePermissionRequestAni *request)
{
    if (request == nullptr) {
        return;
    }
    WVLOG_I("NotifyKernelCancel nwebId=%{public}d requestId=%{public}s",
            request->nwebId, request->requestId.c_str());
    if (!request->callback) {
        WVLOG_W("NotifyKernelCancel callback is null, kernel hookup not present");
        return;
    }
    request->callback->OnCancel();
}

// ---- WebDevicePermissionRequest native methods ----

ani_ref GetRequestInfo(ani_env *env, ani_object object)
{
    if (env == nullptr) {
        WVLOG_E("getRequestInfo nil env");
        return nullptr;
    }
    auto *request = UnwrapRequest(env, object);
    if (request == nullptr) {
        WVLOG_E("getRequestInfo unwrap request failed");
        return nullptr;
    }
    return AniDevicePerm_CreateRequestInfoInner(
        env, request->hardwareType, request->origin, request->isIncognito);
}

ani_string GetRequestId(ani_env *env, ani_object object)
{
    if (env == nullptr) {
        WVLOG_E("getRequestId nil env");
        return nullptr;
    }
    auto *request = UnwrapRequest(env, object);
    if (request == nullptr) {
        WVLOG_E("getRequestId unwrap request failed");
        return nullptr;
    }
    ani_string result = nullptr;
    if (env->String_NewUTF8(request->requestId.c_str(), request->requestId.size(), &result) != ANI_OK) {
        return nullptr;
    }
    return result;
}

ani_ref GetDeviceList(ani_env *env, ani_object object)
{
    if (env == nullptr) {
        WVLOG_E("getDeviceList nil env");
        return nullptr;
    }
    auto *request = UnwrapRequest(env, object);
    if (request == nullptr) {
        WVLOG_E("getDeviceList unwrap request failed");
        return nullptr;
    }
    ani_ref undefinedRef = nullptr;
    if (env->GetUndefined(&undefinedRef) != ANI_OK) {
        return nullptr;
    }
    ani_array array = nullptr;
    if (env->Array_New(request->deviceList.size(), undefinedRef, &array) != ANI_OK) {
        return nullptr;
    }
    for (size_t i = 0; i < request->deviceList.size(); ++i) {
        NWebDevicePermissionDeviceIdentifier device;
        device.vendor_id = request->deviceList[i].vendorId;
        device.product_id = request->deviceList[i].productId;
        device.device_key = request->deviceList[i].deviceKey;
        device.device_name = request->deviceList[i].deviceName;
        ani_ref item = AniDevicePerm_CreateDeviceIdentifierInner(env, device);
        if (item == nullptr || env->Array_Set(array, i, item) != ANI_OK) {
            return nullptr;
        }
    }
    return static_cast<ani_ref>(array);
}

void Select(ani_env *env, ani_object object, ani_object deviceObj)
{
    if (env == nullptr) {
        WVLOG_E("select nil env");
        return;
    }
    auto *request = UnwrapRequest(env, object);
    if (request == nullptr) {
        WVLOG_E("select unwrap request failed");
        return;
    }
    if (request->answered) {
        WVLOG_W("select already answered, requestId=%{public}s", request->requestId.c_str());
        return;
    }
    WebDeviceIdentifierAni device;
    if (!AniDevicePerm_ParseDeviceIdentifier(env, deviceObj, device)) {
        WVLOG_E("select parse device failed, requestId=%{public}s", request->requestId.c_str());
        return;
    }
    // The selected device must come from getDeviceList(); a device outside
    // the list is treated as cancel (interface definition, state machine).
    bool inList = false;
    for (const auto &candidate : request->deviceList) {
        if (candidate.deviceKey == device.deviceKey) {
            inList = true;
            device = candidate;
            break;
        }
    }
    request->answered = true;
    if (!inList) {
        WVLOG_W("select device not in device list, treating as cancel, requestId=%{public}s "
                "deviceKey=%{public}s",
                request->requestId.c_str(), device.deviceKey.c_str());
        NotifyKernelCancel(request);
        return;
    }
    NotifyKernelSelect(request, device);
}

void RequestCancel(ani_env *env, ani_object object)
{
    if (env == nullptr) {
        WVLOG_E("cancel nil env");
        return;
    }
    auto *request = UnwrapRequest(env, object);
    if (request == nullptr) {
        WVLOG_E("cancel unwrap request failed");
        return;
    }
    if (request->answered) {
        WVLOG_W("cancel already answered, requestId=%{public}s", request->requestId.c_str());
        return;
    }
    request->answered = true;
    NotifyKernelCancel(request);
}

// ---- WebDevicePermissionQuery native methods ----

void Reply(ani_env *env, ani_object object, ani_object configArray)
{
    if (env == nullptr) {
        WVLOG_E("reply nil env");
        return;
    }
    auto *holder = UnwrapQuery(env, object);
    if (holder == nullptr) {
        WVLOG_E("reply unwrap query failed");
        return;
    }
    if (holder->replied) {
        WVLOG_W("reply already replied");
        return;
    }
    holder->replied = true;
    std::string config;
    if (configArray != nullptr) {
        ani_boolean isUndefined = ANI_TRUE;
        if (env->Reference_IsUndefined(configArray, &isUndefined) == ANI_OK && !isUndefined &&
            IsArrayObject(env, configArray)) {
            SerializeConfigArray(env, configArray, config);
        } else {
            WVLOG_W("reply called with non-array argument, expected Array<WebDevicePermissionConfig>");
        }
    } else {
        WVLOG_W("reply called with no argument, expected Array<WebDevicePermissionConfig>");
    }
    if (holder->callback) {
        holder->callback->OnReply(config);
    }
}

void QueryCancel(ani_env *env, ani_object object)
{
    if (env == nullptr) {
        WVLOG_E("cancel nil env");
        return;
    }
    auto *holder = UnwrapQuery(env, object);
    if (holder == nullptr) {
        WVLOG_E("cancel unwrap query failed");
        return;
    }
    if (holder->replied) {
        WVLOG_W("cancel already replied/cancelled");
        return;
    }
    holder->replied = true;
    // cancel() keeps the application's current config. It is sent as the
    // JSON "null" sentinel so the kernel can distinguish it from reply([]),
    // which serializes to "[]" and clears everything.
    if (holder->callback) {
        holder->callback->OnReply("null");
    }
}
} // namespace

// Reads vendorId, productId, deviceKey and the optional deviceName from an
// application-provided WebDeviceIdentifier object. Exposed (non-static) for
// unit testing: primitive int fields must be read with the typed ani getter
// (Object_GetFieldByName_Int), not the ref getter.
bool AniDevicePerm_ParseDeviceIdentifier(ani_env *env, ani_object obj, WebDeviceIdentifierAni &out)
{
    if (env == nullptr || obj == nullptr) {
        return false;
    }
    if (!GetIntField(env, obj, "vendorId", out.vendorId) ||
        !GetIntField(env, obj, "productId", out.productId) ||
        !GetStringField(env, obj, "deviceKey", out.deviceKey)) {
        WVLOG_E("ParseDeviceIdentifier required fields missing or invalid");
        return false;
    }
    GetStringField(env, obj, "deviceName", out.deviceName);
    if (out.vendorId < 0 || out.vendorId > DEVICE_PERM_MAX_DEVICE_ID ||
        out.productId < 0 || out.productId > DEVICE_PERM_MAX_DEVICE_ID) {
        WVLOG_E("ParseDeviceIdentifier ids out of range vendor=%{public}d product=%{public}d",
                out.vendorId, out.productId);
        return false;
    }
    if (out.deviceKey.length() > DEVICE_PERM_MAX_DEVICE_KEY_LENGTH) {
        WVLOG_E("ParseDeviceIdentifier deviceKey too long, len=%{public}zu", out.deviceKey.length());
        return false;
    }
    return true;
}

// ---- JS object builders used by the delegate dispatch (JS thread only) ----

ani_ref AniDevicePerm_CreateDeviceIdentifierInner(
    ani_env *env, const NWebDevicePermissionDeviceIdentifier &device)
{
    if (env == nullptr) {
        return nullptr;
    }
    ani_object obj = nullptr;
    if (!CreateObjectVoid(env, ANI_CLASS_WEB_DEVICE_IDENTIFIER_INNER, obj)) {
        return nullptr;
    }
    if (env->Object_SetPropertyByName_Int(obj, "vendorId", static_cast<ani_int>(device.vendor_id)) != ANI_OK ||
        env->Object_SetPropertyByName_Int(obj, "productId", static_cast<ani_int>(device.product_id)) != ANI_OK ||
        !SetStringProperty(env, obj, "deviceKey", device.device_key) ||
        !SetStringProperty(env, obj, "deviceName", device.device_name)) {
        return nullptr;
    }
    return static_cast<ani_ref>(obj);
}

ani_ref AniDevicePerm_CreateRequestInfoInner(
    ani_env *env, int32_t hardwareType, const std::string &origin, bool isIncognito)
{
    if (env == nullptr) {
        return nullptr;
    }
    ani_object obj = nullptr;
    if (!CreateObjectVoid(env, ANI_CLASS_WEB_DEVICE_PERMISSION_REQUEST_INFO_INNER, obj)) {
        return nullptr;
    }
    ani_enum_item hwTypeItem = nullptr;
    if (!GetEnumItemByValue(env, ANI_ENUM_WEB_HARDWARE_TYPE, hardwareType, hwTypeItem)) {
        WVLOG_E("CreateRequestInfoInner GetEnumItemByValue failed for hardwareType=%{public}d",
                hardwareType);
        return nullptr;
    }
    if (env->Object_SetPropertyByName_Ref(obj, "hardwareType", hwTypeItem) != ANI_OK) {
        return nullptr;
    }
    if (!SetStringProperty(env, obj, "origin", origin)) {
        return nullptr;
    }
    if (env->Object_SetPropertyByName_Boolean(obj, "incognito",
        static_cast<ani_boolean>(isIncognito)) != ANI_OK) {
        return nullptr;
    }
    return static_cast<ani_ref>(obj);
}

ani_ref AniDevicePerm_CreateRevokeEventInner(
    ani_env *env, const NWebDevicePermissionRevokedEvent &event)
{
    if (env == nullptr) {
        return nullptr;
    }
    ani_object obj = nullptr;
    if (!CreateObjectVoid(env, ANI_CLASS_WEB_DEVICE_PERMISSION_REVOKE_EVENT_INNER, obj)) {
        return nullptr;
    }
    ani_enum_item hwTypeItem = nullptr;
    if (!GetEnumItemByValue(env, ANI_ENUM_WEB_HARDWARE_TYPE,
                            static_cast<int32_t>(event.hardware_type), hwTypeItem)) {
        return nullptr;
    }
    ani_ref device = AniDevicePerm_CreateDeviceIdentifierInner(env, event.device);
    if (device == nullptr) {
        return nullptr;
    }
    if (env->Object_SetPropertyByName_Ref(obj, "hardwareType", hwTypeItem) != ANI_OK ||
        !SetStringProperty(env, obj, "origin", event.origin) ||
        env->Object_SetPropertyByName_Boolean(obj, "incognito",
            static_cast<ani_boolean>(event.is_incognito)) != ANI_OK ||
        env->Object_SetPropertyByName_Ref(obj, "device", device) != ANI_OK) {
        return nullptr;
    }
    return static_cast<ani_ref>(obj);
}

ani_ref AniDevicePerm_CreateListUpdateEventInner(
    ani_env *env, const NWebDeviceListUpdateEvent &event)
{
    if (env == nullptr) {
        return nullptr;
    }
    ani_object obj = nullptr;
    if (!CreateObjectVoid(env, ANI_CLASS_WEB_DEVICE_LIST_UPDATE_EVENT_INNER, obj)) {
        return nullptr;
    }
    ani_enum_item actionItem = nullptr;
    if (!GetEnumItemByValue(env, ANI_ENUM_WEB_DEVICE_LIST_UPDATE_ACTION,
                            static_cast<int32_t>(event.action), actionItem)) {
        return nullptr;
    }
    ani_ref undefinedRef = nullptr;
    if (env->GetUndefined(&undefinedRef) != ANI_OK) {
        return nullptr;
    }
    ani_array array = nullptr;
    if (env->Array_New(event.devices.size(), undefinedRef, &array) != ANI_OK) {
        return nullptr;
    }
    for (size_t i = 0; i < event.devices.size(); ++i) {
        ani_ref item = AniDevicePerm_CreateDeviceIdentifierInner(env, event.devices[i]);
        if (item == nullptr || env->Array_Set(array, i, item) != ANI_OK) {
            return nullptr;
        }
    }
    if (!SetStringProperty(env, obj, "requestId", event.request_id) ||
        env->Object_SetPropertyByName_Ref(obj, "action", actionItem) != ANI_OK ||
        env->Object_SetPropertyByName_Ref(obj, "devices", static_cast<ani_ref>(array)) != ANI_OK) {
        return nullptr;
    }
    return static_cast<ani_ref>(obj);
}

bool AniDevicePerm_WrapRequest(ani_env *env, WebDevicePermissionRequestAni *request, ani_ref &out)
{
    if (env == nullptr || request == nullptr) {
        return false;
    }
    ani_object obj = nullptr;
    if (!CreateObjectVoid(env, ANI_CLASS_WEB_DEVICE_PERMISSION_REQUEST, obj)) {
        return false;
    }
    if (!AniParseUtils::Wrap(env, obj, ANI_CLASS_WEB_DEVICE_PERMISSION_REQUEST,
                             reinterpret_cast<ani_long>(request))) {
        return false;
    }
    out = static_cast<ani_ref>(obj);
    return true;
}

bool AniDevicePerm_WrapQuery(ani_env *env, WebDevicePermissionQueryHolderAni *holder, ani_ref &out)
{
    if (env == nullptr || holder == nullptr) {
        return false;
    }
    ani_object obj = nullptr;
    if (!CreateObjectVoid(env, ANI_CLASS_WEB_DEVICE_PERMISSION_QUERY, obj)) {
        return false;
    }
    if (!AniParseUtils::Wrap(env, obj, ANI_CLASS_WEB_DEVICE_PERMISSION_QUERY,
                             reinterpret_cast<ani_long>(holder))) {
        return false;
    }
    out = static_cast<ani_ref>(obj);
    return true;
}

ani_status StsWebDevicePermissionRequestInit(ani_env *env)
{
    if (env == nullptr) {
        WVLOG_E("StsWebDevicePermissionRequestInit env is nullptr");
        return ANI_ERROR;
    }
    ani_class requestCls = nullptr;
    ani_status status = env->FindClass(ANI_CLASS_WEB_DEVICE_PERMISSION_REQUEST, &requestCls);
    if (status != ANI_OK || requestCls == nullptr) {
        WVLOG_E("StsWebDevicePermissionRequestInit find class failed, status: %{public}d", status);
        return ANI_ERROR;
    }
    std::array allMethods = {
        ani_native_function { "getRequestInfo", nullptr, reinterpret_cast<void *>(GetRequestInfo) },
        ani_native_function { "getRequestId", nullptr, reinterpret_cast<void *>(GetRequestId) },
        ani_native_function { "getDeviceList", nullptr, reinterpret_cast<void *>(GetDeviceList) },
        ani_native_function { "select", nullptr, reinterpret_cast<void *>(Select) },
        ani_native_function { "cancel", nullptr, reinterpret_cast<void *>(RequestCancel) },
    };
    status = env->Class_BindNativeMethods(requestCls, allMethods.data(), allMethods.size());
    if (status != ANI_OK) {
        WVLOG_E("StsWebDevicePermissionRequestInit Class_BindNativeMethods failed, status: %{public}d",
                status);
        return ANI_ERROR;
    }
    return ANI_OK;
}

ani_status StsWebDevicePermissionQueryInit(ani_env *env)
{
    if (env == nullptr) {
        WVLOG_E("StsWebDevicePermissionQueryInit env is nullptr");
        return ANI_ERROR;
    }
    ani_class queryCls = nullptr;
    ani_status status = env->FindClass(ANI_CLASS_WEB_DEVICE_PERMISSION_QUERY, &queryCls);
    if (status != ANI_OK || queryCls == nullptr) {
        WVLOG_E("StsWebDevicePermissionQueryInit find class failed, status: %{public}d", status);
        return ANI_ERROR;
    }
    std::array allMethods = {
        ani_native_function { "reply", nullptr, reinterpret_cast<void *>(Reply) },
        ani_native_function { "cancel", nullptr, reinterpret_cast<void *>(QueryCancel) },
    };
    status = env->Class_BindNativeMethods(queryCls, allMethods.data(), allMethods.size());
    if (status != ANI_OK) {
        WVLOG_E("StsWebDevicePermissionQueryInit Class_BindNativeMethods failed, status: %{public}d",
                status);
        return ANI_ERROR;
    }
    return ANI_OK;
}

} // namespace NWeb
} // namespace OHOS

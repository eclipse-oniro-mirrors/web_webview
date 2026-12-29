/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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
#include "webview_javascript_result_callback.h"

#include <sys/mman.h>
#include <unistd.h>

#include <array>

#include "securec.h"
#include "webview_log.h"
#include "ohos_adapter_helper.h"

#define MAX_FLOWBUF_DATA_SIZE 52428800 /* 50MB */
#define MAX_ENTRIES 10
#define HEADER_SIZE (MAX_ENTRIES * 8)  /* 10 * (int position + int length) */
#define INDEX_SIZE 2

using namespace OHOS::NWeb;

namespace OHOS::Webview {

constexpr uint64_t WEBVIEW_FDSAN_TAG = static_cast<uint64_t>(LOG_DOMAIN) << 32 | 0x1ULL;

std::unordered_map<int32_t, WebviewJavaScriptResultCallBackImpl*> g_webviewJsResultCallbackMap;
std::mutex g_objectMtx;

namespace {
template<class Value>
bool ParseFlowbuf(const void* mapping, size_t mappingSize, const std::vector<std::shared_ptr<Value>>& args,
    std::vector<std::string>& argv)
{
    std::array<int, MAX_ENTRIES * INDEX_SIZE> header {};
    if (mapping == nullptr || mappingSize < sizeof(header)) {
        return false;
    }
    if (memcpy_s(header.data(), sizeof(header), mapping, sizeof(header)) != EOK) {
        return false;
    }
    auto data = static_cast<const char*>(mapping) + sizeof(header);
    const size_t capacity = mappingSize - sizeof(header);
    size_t offset = 0;
    size_t nextArg = 0;
    for (size_t entry = 0; entry < MAX_ENTRIES; ++entry) {
        const int index = header[entry * INDEX_SIZE];
        const int length = header[entry * INDEX_SIZE + 1];
        if (length == 0) {
            break;
        }
        if (index < 0 || length < 0 || static_cast<size_t>(index) < argv.size() ||
            static_cast<size_t>(index) - argv.size() > args.size() - nextArg ||
            static_cast<size_t>(length) > capacity - offset) {
            return false;
        }
        while (argv.size() < static_cast<size_t>(index)) {
            if (!args[nextArg]) {
                return false;
            }
            argv.push_back(args[nextArg++]->GetString());
        }
        const size_t size = static_cast<size_t>(length);
        std::string text(data + offset, size);
        if (text.back() != '\0') {
            return false;
        }
        // Keep the C-string convention for embedded terminators, within the copied slot.
        text.resize(text.find('\0'));
        argv.push_back(std::move(text));
        offset += size;
    }
    for (; nextArg < args.size(); ++nextArg) {
        if (!args[nextArg]) {
            return false;
        }
        argv.push_back(args[nextArg]->GetString());
    }
    return true;
}

void CloseFlowbuf(int fd)
{
    fdsan_exchange_owner_tag(fd, 0, WEBVIEW_FDSAN_TAG);
    fdsan_close_with_tag(fd, WEBVIEW_FDSAN_TAG);
}
}

bool vectorEqual(const std::vector<std::string>& v1, const std::vector<std::string>& v2)
{
    if (v1.size() != v2.size()) {
        return false;
    }
    int size = static_cast<int>(v1.size());
    for (int i = 0; i < size; i++) {
        if (v1[i] != v2[i]) {
            return false;
        }
    }
    return true;
}

WebviewJavaScriptResultCallBackImpl::WebviewJavaScriptResultCallBackImpl(int32_t nwebId, bool checkedProxy)
    : nwebId_(nwebId), checkedProxy_(checkedProxy)
{
    std::unique_lock<std::mutex> lk(g_objectMtx);
    g_webviewJsResultCallbackMap.emplace(nwebId, this);
}

WebviewJavaScriptResultCallBackImpl::~WebviewJavaScriptResultCallBackImpl()
{
    std::unique_lock<std::mutex> lk(g_objectMtx);
    g_webviewJsResultCallbackMap.erase(nwebId_);
}

bool WebviewJavaScriptResultCallBackImpl::FindObjectIdInJsTd(
    const std::vector<std::function<char*(const char*)>>& cjFuncs,
    const std::vector<std::string>& methodList, JavaScriptOb::ObjectID& objectId)
{
    std::lock_guard<std::mutex> lock(objectMutex_);
    return FindObjectIdInJsTdLocked(cjFuncs, methodList, objectId);
}

bool WebviewJavaScriptResultCallBackImpl::FindObjectIdInJsTdLocked(
    const std::vector<std::function<char*(const char*)>>& cjFuncs,
    const std::vector<std::string>& methodList, JavaScriptOb::ObjectID& objectId)
{
    objectId = static_cast<JavaScriptOb::ObjectID>(JavaScriptOb::JavaScriptObjIdErrorCode::WEBVIEWCONTROLLERERROR);
    for (const auto& pair : objects_) {
        bool result;
        if (pair.second == nullptr) {
            result = false;
        } else {
            result = (pair.second->GetFuncs().size() == cjFuncs.size())
                && vectorEqual(pair.second->GetMethodNames(), methodList);
        }
        if (result) {
            objectId = pair.first;
            return true;
        }
    }
    return false;
}

JavaScriptOb::ObjectID WebviewJavaScriptResultCallBackImpl::AddObject(
    const std::vector<std::function<char*(const char*)>>& cjFuncs)
{
    std::lock_guard<std::mutex> lock(objectMutex_);
    return AddObjectLocked(cjFuncs);
}

JavaScriptOb::ObjectID WebviewJavaScriptResultCallBackImpl::AddObjectLocked(
    const std::vector<std::function<char*(const char*)>>& cjFuncs)
{
    auto new_object = JavaScriptOb::CreateNamed(cjFuncs);
    JavaScriptOb::ObjectID objectId = nextObjectId_++;
    WEBVIEWLOGD("WebviewJavaScriptResultCallBackImpl::AddObject objectId = "
            "%{public}d",
        static_cast<int32_t>(objectId));
    objects_[objectId] = new_object;
    return objectId;
}

JavaScriptOb::ObjectID WebviewJavaScriptResultCallBackImpl::AddNamedObject(
    const std::vector<std::function<char*(const char*)>>& cjFuncs,
    const std::vector<std::string>& methodList, const std::string& objName)
{
    std::lock_guard<std::mutex> lock(objectMutex_);
    return AddNamedObjectLocked(cjFuncs, methodList, objName);
}

JavaScriptOb::ObjectID WebviewJavaScriptResultCallBackImpl::AddNamedObjectLocked(
    const std::vector<std::function<char*(const char*)>>& cjFuncs,
    const std::vector<std::string>& methodList, const std::string& objName)
{
    JavaScriptOb::ObjectID objectId;
    NamedObjectMap::iterator iter = namedObjects_.find(objName);
    // A matching method list does not identify a Cangjie closure or its owning proxy.
    bool methodName = !checkedProxy_ && FindObjectIdInJsTdLocked(cjFuncs, methodList, objectId);
    if (methodName && iter != namedObjects_.end() && iter->second == objectId) {
        // Nothing to do.
        return objectId;
    }
    if (iter != namedObjects_.end()) {
        RemoveNamedObjectLocked(iter->first);
    }
    if (methodName && objects_[objectId] != nullptr) {
        objects_[objectId]->AddName();
    } else {
        objectId = AddObjectLocked(cjFuncs);
        if (checkedProxy_) {
            objects_.at(objectId)->AddName();
        }
    }
    namedObjects_[objName] = objectId;
    return objectId;
}

bool WebviewJavaScriptResultCallBackImpl::RemoveNamedObject(const std::string& name)
{
    std::lock_guard<std::mutex> lock(objectMutex_);
    return RemoveNamedObjectLocked(name);
}

bool WebviewJavaScriptResultCallBackImpl::RemoveNamedObjectLocked(const std::string& name)
{
    WEBVIEWLOGD("WebviewJavaScriptResultCallBackImpl::RemoveNamedObject called, "
            "name = %{public}s",
        name.c_str());
    NamedObjectMap::iterator iter = namedObjects_.find(name);
    if (iter == namedObjects_.end()) {
        return false;
    }
    if (objects_[iter->second]) {
        objects_[iter->second]->RemoveName();
    }
    namedObjects_.erase(iter);
    return true;
}

JavaScriptOb::ObjectID WebviewJavaScriptResultCallBackImpl::RegisterJavaScriptProxy(
    const std::vector<std::function<char*(const char*)>>& cjFuncs,
    const std::string& objName, const std::vector<std::string>& methodList, const std::string& permission)
{
    std::lock_guard<std::mutex> lock(objectMutex_);
    JavaScriptOb::ObjectID objId = AddNamedObjectLocked(cjFuncs, methodList, objName);
    // set up named object method
    auto namedIter = namedObjects_.find(objName);
    if (namedIter != namedObjects_.end()) {
        auto objectIter = objects_.find(namedIter->second);
        if (objectIter != objects_.end() && objectIter->second != nullptr) {
            objectIter->second->SetMethods(methodList);
            objectIter->second->SetPermission(permission);
        }
    }
    WEBVIEWLOGD("WebviewJavaScriptResultCallBackImpl::RegisterJavaScriptProxy called, "
            "objectId = %{public}d",
        static_cast<int32_t>(objId));
    return objId;
}

std::shared_ptr<JavaScriptOb> WebviewJavaScriptResultCallBackImpl::FindObject(JavaScriptOb::ObjectID objectId)
{
    std::lock_guard<std::mutex> lock(objectMutex_);
    auto iter = objects_.find(objectId);
    if (iter != objects_.end()) {
        return iter->second;
    }
    WEBVIEWLOGE("WebviewJavaScriptResultCallBackImpl::FindObject Unknown object: objectId = "
            "%{public}d",
        objectId);
    return nullptr;
}

std::shared_ptr<NWebValue> WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultSelf(
    std::vector<std::shared_ptr<NWebValue>> args, const std::string& method, const std::string& objName,
    int32_t routingId, int32_t objectId)
{
    std::shared_ptr<NWebValue> ret = std::make_shared<NWebValue>(NWebValue::Type::NONE);
    std::shared_ptr<JavaScriptOb> jsObj = FindObject(objectId);
    if (!jsObj) {
        return ret;
    }
    WEBVIEWLOGI("WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultSelf");
    std::string argv;
    if (args.size() == 0) {
        argv = "";
    } else {
        argv = args[0]->GetString();
    }
    auto callback = jsObj->FindMethod(method);
    if (!callback) {
        WEBVIEWLOGE("WebviewJavaScriptResultCallBackImpl::ExecuteGetJavaScriptResult callback null");
        return ret;
    }
    auto argCj = MallocCString(argv);
    if (argCj == nullptr) {
        return ret;
    }
    char* cjRet = callback(argCj);
    if (checkedProxy_ && cjRet == nullptr) {
        return ret;
    }
    std::string strVal = std::string(cjRet);
    free(cjRet);
    ret->SetType(NWebValue::Type::STRING);
    ret->SetString(strVal);
    return ret;
}

std::shared_ptr<NWebValue> WebviewJavaScriptResultCallBackImpl::GetJavaScriptResult(
    std::vector<std::shared_ptr<NWebValue>> args, const std::string& method, const std::string& objName,
    int32_t routingId, int32_t objectId)
{
    WEBVIEWLOGD("GetJavaScriptResult method = %{public}s", method.c_str());
    std::shared_ptr<NWebValue> ret = std::make_shared<NWebValue>(NWebValue::Type::NONE);
    std::shared_ptr<JavaScriptOb> jsObj = FindObject(objectId);
    if (!jsObj || jsObj->HasMethod(method) == -1) {
        return ret;
    }

    return GetJavaScriptResultSelf(args, method, objName, routingId, objectId);
}

char* WebviewJavaScriptResultCallBackImpl::FlowbufStrAtIndex(
    void* mem, int flowbufIndex, int* argIndex, int* strLen)
{
    int* header = static_cast<int*>(mem); // Cast the memory block to int* for easier access
    int offset = 0;
    if (argIndex == nullptr) {
        return nullptr;
    }
    if (flowbufIndex >=  MAX_ENTRIES) {
        *argIndex = -1;
        return nullptr;
    }

    int* entry = header + (flowbufIndex * INDEX_SIZE);
    if (entry == nullptr) {
        return nullptr;
    }
    if (*(entry + 1) == 0) { // Check if length is 0, indicating unused entry
        *argIndex = -1;
        return nullptr;
    }

    int i = 0;
    for (i = 0; i < flowbufIndex; i++) {
        offset += *(header + (i * INDEX_SIZE) + 1);
    }
    if (strLen == nullptr) {
        return nullptr;
    }
    *strLen = *(header + (i * INDEX_SIZE) + 1) - 1;

    *argIndex = *entry;

    char* dataSegment = static_cast<char*>(mem) + HEADER_SIZE;
    char* currentString = dataSegment + offset;
    return currentString;
}

bool WebviewJavaScriptResultCallBackImpl::ConstructArgv(void* ashmem,
    std::vector<std::shared_ptr<NWebValue>> args,
    std::vector<std::string>& argv,
    std::shared_ptr<JavaScriptOb> jsObj,
    int32_t routingId)
{
    int argIndex = -1;
    int currIndex = 0;
    int flowbufIndex = 0;
    int strLen = 0;
    char* flowbufStr = FlowbufStrAtIndex(ashmem, flowbufIndex, &argIndex, &strLen);
    flowbufIndex++;
    while (argIndex == currIndex) {
        argv.push_back(std::string(flowbufStr));
        currIndex ++;
        flowbufStr = FlowbufStrAtIndex(ashmem, flowbufIndex, &argIndex, &strLen);
        flowbufIndex++;
    }

    for (std::shared_ptr<NWebValue> input : args) {
        while (argIndex == currIndex) {
            argv.push_back(std::string(flowbufStr));
            currIndex ++;
            flowbufStr = FlowbufStrAtIndex(ashmem, flowbufIndex, &argIndex, &strLen);
            flowbufIndex++;
        }
        argv.push_back(input->GetString());
        currIndex++;
    }

    while (argIndex == currIndex) {
        argv.push_back(std::string(flowbufStr));
        currIndex ++;
        flowbufStr = FlowbufStrAtIndex(ashmem, flowbufIndex, &argIndex, &strLen);
        flowbufIndex++;
    }
    return true;
}

std::shared_ptr<NWebValue> WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultSelfHelper(
    std::shared_ptr<JavaScriptOb> jsObj,
    const std::string& method,
    int32_t routingId,
    std::vector<std::string> argv)
{
    std::shared_ptr<NWebValue> ret = std::make_shared<NWebValue>(NWebValue::Type::NONE);
    auto callback = jsObj->FindMethod(method);
    if (!callback) {
        WEBVIEWLOGE("WebviewJavaScriptResultCallBack::ExecuteGetJavaScriptResult callback null");
        return ret;
    }
    std::string arg;
    if (argv.size() == 0) {
        arg = "";
    } else {
        arg = argv[0];
    }
    auto argCj = MallocCString(arg);
    if (argCj == nullptr) {
        return ret;
    }
    char* cjRet = callback(argCj);
    if (checkedProxy_ && cjRet == nullptr) {
        return ret;
    }
    std::string strVal = std::string(cjRet);
    free(cjRet);
    ret->SetType(NWebValue::Type::STRING);
    ret->SetString(strVal);
    return ret;
}

std::shared_ptr<NWebValue> WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultSelfFlowbuf(
    std::vector<std::shared_ptr<NWebValue>> args, const std::string& method, int fd,
    int32_t routingId, std::shared_ptr<JavaScriptOb> jsObj)
{
    // fd 由调用方 GetJavaScriptResultFlowbuf 通过 fdsan_exchange_owner_tag 接管，此处直接使用。
    std::shared_ptr<NWebValue> ret = std::make_shared<NWebValue>(NWebValue::Type::NONE);
    auto flowbufferAdapter = OhosAdapterHelper::GetInstance().CreateFlowbufferAdapter();
    if (!flowbufferAdapter) {
        fdsan_close_with_tag(fd, WEBVIEW_FDSAN_TAG);
        return ret;
    }
    auto ashmem = flowbufferAdapter->CreateAshmemWithFd(fd, MAX_FLOWBUF_DATA_SIZE + HEADER_SIZE, PROT_READ);
    if (!ashmem) {
        fdsan_close_with_tag(fd, WEBVIEW_FDSAN_TAG);
        return ret;
    }

    std::vector<std::string> argv = {};
    if (checkedProxy_) {
        fdsan_close_with_tag(fd, WEBVIEW_FDSAN_TAG);
        if (!ParseFlowbuf(ashmem, MAX_FLOWBUF_DATA_SIZE + HEADER_SIZE, args, argv)) {
            WEBVIEWLOGE("Invalid JavaScript proxy shared buffer");
            return ret;
        }
    } else {
        if (!ConstructArgv(ashmem, args, argv, jsObj, routingId)) {
            fdsan_close_with_tag(fd, WEBVIEW_FDSAN_TAG);
            return ret;
        }
        fdsan_close_with_tag(fd, WEBVIEW_FDSAN_TAG);
    }

    ret = GetJavaScriptResultSelfHelper(jsObj, method, routingId, argv);
    return ret;
}

std::shared_ptr<NWebValue> WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultFlowbuf(
    std::vector<std::shared_ptr<NWebValue>> args, const std::string& method, const std::string& objName, int fd,
    int32_t routingId, int32_t objectId)
{
    fdsan_exchange_owner_tag(fd, 0, WEBVIEW_FDSAN_TAG);
    (void)objName; // to be compatible with older webcontroller, classname may be empty
    WEBVIEWLOGD("GetJavaScriptResult method = %{public}s", method.c_str());
    std::shared_ptr<NWebValue> ret = std::make_shared<NWebValue>(NWebValue::Type::NONE);
    std::shared_ptr<JavaScriptOb> jsObj = FindObject(objectId);
    if (!jsObj || jsObj->HasMethod(method) == -1) {
        fdsan_close_with_tag(fd, WEBVIEW_FDSAN_TAG);
        return ret;
    }
    if (!checkedProxy_) {
        jsObj = FindObject(objectId);
    }
    return GetJavaScriptResultSelfFlowbuf(std::move(args), method, fd, routingId, std::move(jsObj));
}

std::shared_ptr<NWebValue> WebviewJavaScriptResultCallBackImpl::GetJavaScriptObjectMethods(int32_t objectId)
{
    auto ret = std::make_shared<NWebValue>(NWebValue::Type::LIST);
    std::shared_ptr<JavaScriptOb> jsObj = FindObject(objectId);
    if (!jsObj) {
        return ret;
    }
    auto methods = jsObj->GetMethodNames();
    for (auto& method : methods) {
        ret->AddListValue(NWebValue(method));
    }
    return ret;
}

bool WebviewJavaScriptResultCallBackImpl::HasJavaScriptObjectMethods(int32_t objectId, const std::string& methodName)
{
    bool ret = false;
    std::shared_ptr<JavaScriptOb> jsObj = FindObject(objectId);
    if (!jsObj) {
        return false;
    }
    if (jsObj->HasMethod(methodName) != -1) {
        ret = true;
    } else {
        WEBVIEWLOGD("WebviewJavaScriptResultCallBackImpl::HasJavaScriptObjectMethods cannot find "
                "object");
    }
    return ret;
}

bool WebviewJavaScriptResultCallBackImpl::DeleteJavaScriptRegister(const std::string &objName)
{
    return RemoveNamedObject(objName);
}

void WebviewJavaScriptResultCallBackImpl::RemoveJavaScriptObjectHolder(int32_t holder, JavaScriptOb::ObjectID objectId)
{}

void WebviewJavaScriptResultCallBackImpl::RemoveTransientJavaScriptObject()
{
    if (!checkedProxy_) {
        return;
    }
    // The current page can still refer to an unregistered or replaced proxy until navigation.
    std::vector<std::shared_ptr<JavaScriptOb>> retired;
    std::lock_guard<std::mutex> lock(objectMutex_);
    for (auto it = objects_.begin(); it != objects_.end();) {
        if (it->second && it->second->IsNamed()) {
            ++it;
        } else {
            retired.push_back(std::move(it->second));
            it = objects_.erase(it);
        }
    }
}

void WebviewJavaScriptResultCallBackImpl::ConstructArgvV2(void* ashmem,
    const std::vector<std::shared_ptr<NWebHapValue>>& args, std::vector<std::string>& argv,
    std::shared_ptr<JavaScriptOb> jsObj, int32_t routingId, int32_t frameChildId)
{
    int argIndex = -1;
    int currIndex = 0;
    int flowbufIndex = 0;
    int strLen = 0;
    char* flowbufStr = FlowbufStrAtIndex(ashmem, flowbufIndex, &argIndex, &strLen);
    flowbufIndex++;
    while (argIndex == currIndex) {
        argv.push_back(std::string(flowbufStr));
        currIndex++;
        flowbufStr = FlowbufStrAtIndex(ashmem, flowbufIndex, &argIndex, &strLen);
        flowbufIndex++;
    }

    for (auto& input : args) {
        while (argIndex == currIndex) {
            argv.push_back(std::string(flowbufStr));
            currIndex++;
            flowbufStr = FlowbufStrAtIndex(ashmem, flowbufIndex, &argIndex, &strLen);
            flowbufIndex++;
        }
        argv.push_back(input->GetString());
        currIndex++;
    }

    while (argIndex == currIndex) {
        argv.push_back(std::string(flowbufStr));
        currIndex++;
        flowbufStr = FlowbufStrAtIndex(ashmem, flowbufIndex, &argIndex, &strLen);
        flowbufIndex++;
    }
}

void WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultSelfHelperV2(std::shared_ptr<JavaScriptOb> jsObj,
    const std::string& method, int32_t routingId, int32_t frameChildId, const std::vector<std::string>& argv,
    std::shared_ptr<NWebHapValue> result)
{
    (void)frameChildId;
    auto callback = jsObj->FindMethod(method);
    if (!callback) {
        WEBVIEWLOGE("WebviewJavaScriptResultCallBack::ExecuteGetJavaScriptResult callback null");
        return;
    }

    std::string arg = (argv.size() == 0) ? "" : argv[0];
    auto argCj = MallocCString(arg);
    if (argCj == nullptr) {
        return;
    }

    char* cjRet = callback(argCj);
    if (checkedProxy_ && cjRet == nullptr) {
        return;
    }
    result->SetType(NWebHapValue::Type::STRING);
    result->SetString(cjRet);
    free(cjRet);
}

void WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultV2(const std::vector<std::shared_ptr<NWebHapValue>>& args,
    const std::string& method, const std::string& objectName, int32_t routingId, int32_t objectId,
    std::shared_ptr<NWebHapValue> result)
{
    if (!result) {
        return;
    }

    WEBVIEWLOGD("GetJavaScriptResult method = %{public}s", method.c_str());
    result->SetType(NWebHapValue::Type::NONE);
    std::shared_ptr<JavaScriptOb> jsObj = FindObject(objectId);
    if (!jsObj || jsObj->HasMethod(method) == -1) {
        return;
    }

    WEBVIEWLOGI("WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultV2");
    auto callback = jsObj->FindMethod(method);
    if (!callback) {
        WEBVIEWLOGE("WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultV2 callback null");
        return;
    }

    std::string argv = (args.size() == 0) ? "" : args[0]->GetString();
    auto argCj = MallocCString(argv);
    if (argCj == nullptr) {
        return;
    }

    char* cjRet = callback(argCj);
    if (checkedProxy_ && cjRet == nullptr) {
        return;
    }
    result->SetType(NWebHapValue::Type::STRING);
    result->SetString(cjRet);
    free(cjRet);
}

void WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultFlowbufV2(
    const std::vector<std::shared_ptr<NWebHapValue>>& args, const std::string& method, const std::string& objectName,
    int fd, int32_t routingId, int32_t objectId, std::shared_ptr<NWebHapValue> result)
{
    fdsan_exchange_owner_tag(fd, 0, WEBVIEW_FDSAN_TAG);
    if (!result) {
        fdsan_close_with_tag(fd, WEBVIEW_FDSAN_TAG);
        return;
    }
    (void)objectName; // to be compatible with older webcontroller, classname may be empty

    WEBVIEWLOGD("GetJavaScriptResult method = %{public}s", method.c_str());
    result->SetType(NWebHapValue::Type::NONE);
    std::shared_ptr<JavaScriptOb> jsObj = FindObject(objectId);
    if (!jsObj || jsObj->HasMethod(method) == -1) {
        fdsan_close_with_tag(fd, WEBVIEW_FDSAN_TAG);
        return;
    }

    auto flowbufferAdapter = OhosAdapterHelper::GetInstance().CreateFlowbufferAdapter();
    if (!flowbufferAdapter) {
        fdsan_close_with_tag(fd, WEBVIEW_FDSAN_TAG);
        return;
    }

    auto ashmem = flowbufferAdapter->CreateAshmemWithFd(fd, MAX_FLOWBUF_DATA_SIZE + HEADER_SIZE, PROT_READ);
    if (!ashmem) {
        fdsan_close_with_tag(fd, WEBVIEW_FDSAN_TAG);
        return;
    }

    std::vector<std::string> argv = {};
    if (checkedProxy_) {
        fdsan_close_with_tag(fd, WEBVIEW_FDSAN_TAG);
        if (!ParseFlowbuf(ashmem, MAX_FLOWBUF_DATA_SIZE + HEADER_SIZE, args, argv)) {
            WEBVIEWLOGE("Invalid JavaScript proxy shared buffer");
            return;
        }
    } else {
        ConstructArgvV2(ashmem, args, argv, jsObj, routingId, -1);
        fdsan_close_with_tag(fd, WEBVIEW_FDSAN_TAG);
    }

    GetJavaScriptResultSelfHelperV2(jsObj, method, routingId, -1, argv, result);
}

void WebviewJavaScriptResultCallBackImpl::GetJavaScriptObjectMethodsV2(
    int32_t objectId, std::shared_ptr<NWebHapValue> result)
{
    if (!result) {
        return;
    }

    result->SetType(NWebHapValue::Type::NONE);
    std::shared_ptr<JavaScriptOb> jsObj = FindObject(objectId);
    if (!jsObj) {
        return;
    }

    auto methods = jsObj->GetMethodNames();
    for (auto& method : methods) {
        std::shared_ptr<NWebHapValue> child = result->NewChildValue();
        if (child) {
            child->SetString(method);
            result->SaveListChildValue();
        }
    }
}

void WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultV3(
    const std::vector<std::shared_ptr<NWebHapValue>>& args, const std::string& method,
    const std::string& objectName, std::shared_ptr<NWeb::NWebJsCallInfo> callInfo,
    std::shared_ptr<NWebHapValue> result)
{
    (void)objectName; // to be compatible with older webcontroller, classname may be empty
    if (!result || !callInfo) {
        return;
    }

    int32_t objectId = callInfo->GetObjectId();

    WEBVIEWLOGD("GetJavaScriptResultV3 method = %{public}s", method.c_str());
    result->SetType(NWebHapValue::Type::NONE);
    std::shared_ptr<JavaScriptOb> jsObj = FindObject(objectId);
    if (!jsObj || jsObj->HasMethod(method) == -1) {
        return;
    }

    WEBVIEWLOGI("WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultV3");
    auto callback = jsObj->FindMethod(method);
    if (!callback) {
        WEBVIEWLOGE("WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultV3 callback null");
        return;
    }

    std::string argv = (args.size() == 0) ? "" : args[0]->GetString();
    auto argCj = MallocCString(argv);
    if (argCj == nullptr) {
        return;
    }

    char* cjRet = callback(argCj);
    if (checkedProxy_ && cjRet == nullptr) {
        return;
    }
    result->SetType(NWebHapValue::Type::STRING);
    result->SetString(cjRet);
    free(cjRet);
}

void WebviewJavaScriptResultCallBackImpl::GetJavaScriptResultFlowbufV3(
    const std::vector<std::shared_ptr<NWebHapValue>>& args, const std::string& method,
    const std::string& objectName, std::shared_ptr<NWeb::NWebJsCallInfo> callInfo,
    std::shared_ptr<NWebHapValue> result)
{
    if (!result || !callInfo) {
        return;
    }
    (void)objectName; // to be compatible with older webcontroller, classname may be empty

    int32_t objectId = callInfo->GetObjectId();
    int32_t routingId = callInfo->GetRoutingId();
    int32_t frameChildId = callInfo->GetFrameChildId();
    int fd = callInfo->GetFd();

    WEBVIEWLOGD("GetJavaScriptResultFlowbufV3 method = %{public}s", method.c_str());
    result->SetType(NWebHapValue::Type::NONE);
    std::shared_ptr<JavaScriptOb> jsObj = FindObject(objectId);
    if (!jsObj || jsObj->HasMethod(method) == -1) {
        return;
    }

    auto flowbufferAdapter = OhosAdapterHelper::GetInstance().CreateFlowbufferAdapter();
    if (!flowbufferAdapter) {
        return;
    }

    auto ashmem = flowbufferAdapter->CreateAshmemWithFd(fd, MAX_FLOWBUF_DATA_SIZE + HEADER_SIZE, PROT_READ);
    if (!ashmem) {
        return;
    }

    std::vector<std::string> argv = {};
    if (checkedProxy_) {
        CloseFlowbuf(fd);
        if (!ParseFlowbuf(ashmem, MAX_FLOWBUF_DATA_SIZE + HEADER_SIZE, args, argv)) {
            WEBVIEWLOGE("Invalid JavaScript proxy shared buffer");
            return;
        }
    } else {
        ConstructArgvV2(ashmem, args, argv, jsObj, routingId, frameChildId);
        CloseFlowbuf(fd);
    }

    GetJavaScriptResultSelfHelperV2(jsObj, method, routingId, frameChildId, argv, result);
}

} // namespace OHOS::Webview

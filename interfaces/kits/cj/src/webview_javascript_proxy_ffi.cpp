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

#include "webview_ffi.h"

#include <cstdlib>

#include "cj_lambda.h"
#include "web_errors.h"
#include "webview_controller_impl.h"
#include "webview_log.h"

using namespace OHOS::FFI;
using namespace OHOS::NWeb;

namespace OHOS::Webview {
namespace {
std::function<char*(const char*)> WrapCheckedProxyCallback(int64_t id)
{
    auto handle = RemoteData::Create<CJLambdaRemoteData>(id);
    if (!handle) {
        auto release = CJFFIFnInvoker::GetInstance()->GetCJFuncs().atCOHOSFFIReleaseFFIData;
        if (release != nullptr) {
            release(id);
        }
        WEBVIEWLOGE("Failed to retain JavaScript proxy callback");
        return {};
    }

    return [handle](const char* input) -> char* {
        auto invoker = CJFFIFnInvoker::GetInstance()->GetCJFuncs().atCOHOSFFICallbackInvoker;
        char notInvoked = 0;
        char* result = &notInvoked;
        if (invoker != nullptr) {
            void* args[] = { &input };
            invoker(handle->GetID(), 1, args, &result);
        }
        if (result == &notInvoked) {
            // The Cangjie closure did not acquire the argument.
            free(const_cast<char*>(input));
            return nullptr;
        }
        return result;
    };
}
}

std::function<char*(const char*)> WebviewControllerImpl::WrapJavaScriptProxyCallback(long long id) const
{
    if (checkedJavaScriptProxy_) {
        return WrapCheckedProxyCallback(id);
    }
    return CJLambda::Create(reinterpret_cast<char*(*)(const char*)>(id));
}

extern "C" {
    int64_t FfiOHOSWebviewCtlConstructorWithCheckedProxy(char* cWebTag)
    {
        const int64_t id = FfiOHOSWebviewCtlConstructorWithWebTag(cWebTag);
        auto controller = FFIData::GetData<WebviewControllerImpl>(id);
        if (controller) {
            controller->EnableCheckedJavaScriptProxy();
        }
        return id;
    }

    int32_t FfiOHOSWebviewCtlRegisterJavaScriptProxyChecked(int64_t id, CArrI64 cFuncIds,
        const char* cName, CArrString cMethodList)
    {
        std::vector<std::function<char*(const char*)>> callbacks;
        // Acquire the handles before validating the controller so early failure releases them as well.
        for (int64_t i = 0; i < cFuncIds.size; ++i) {
            callbacks.push_back(WrapCheckedProxyCallback(cFuncIds.head[i]));
        }
        auto controller = FFIData::GetData<WebviewControllerImpl>(id);
        if (!controller || !controller->IsInit()) {
            return NWebError::INIT_ERROR;
        }
        for (const auto& callback : callbacks) {
            if (!callback) {
                return NWebError::NEW_OOM;
            }
        }
        std::vector<std::string> methods;
        for (int64_t i = 0; i < cMethodList.size; ++i) {
            methods.emplace_back(cMethodList.head[i]);
        }
        controller->SetNWebJavaScriptResultCallBack();
        controller->RegisterJavaScriptProxy(callbacks, cName, methods);
        return NWebError::NO_ERROR;
    }
} // extern "C"
} // namespace OHOS::Webview

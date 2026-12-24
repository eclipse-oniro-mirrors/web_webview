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
#include "web_history_list.h"

#include <mutex>
#include <set>

namespace OHOS {
namespace NWeb {

namespace {
std::mutex g_webHistoryListMutex;
std::set<WebHistoryList*>& GetWebHistoryListRegistry()
{
    static std::set<WebHistoryList*> registry;
    return registry;
}
} // namespace

WebHistoryList::WebHistoryList(std::shared_ptr<NWebHistoryList> sptrHistoryList)
    : sptrHistoryList_(sptrHistoryList)
{
    std::lock_guard<std::mutex> lock(g_webHistoryListMutex);
    GetWebHistoryListRegistry().insert(this);
}

WebHistoryList::~WebHistoryList()
{
    std::lock_guard<std::mutex> lock(g_webHistoryListMutex);
    GetWebHistoryListRegistry().erase(this);
}

WebHistoryList* WebHistoryList::IncRefCountIfValid(int64_t addr)
{
    WebHistoryList* historyList = reinterpret_cast<WebHistoryList*>(addr);
    if (historyList == nullptr) {
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(g_webHistoryListMutex);
    if (GetWebHistoryListRegistry().find(historyList) == GetWebHistoryListRegistry().end()) {
        WVLOG_E("web history list %{private}016llx is not a valid live history list",
            static_cast<unsigned long long>(addr));
        return nullptr;
    }
    historyList->IncRefCount();
    return historyList;
}

void WebHistoryList::Release(WebHistoryList* historyList)
{
    if (historyList == nullptr) {
        return;
    }
    bool needDelete = false;
    {
        std::lock_guard<std::mutex> lock(g_webHistoryListMutex);
        if (GetWebHistoryListRegistry().find(historyList) == GetWebHistoryListRegistry().end()) {
            WVLOG_E("web history list %{private}016llx is not a valid live history list",
                reinterpret_cast<unsigned long long>(historyList));
            return;
        }
        needDelete = historyList->DecRefCount() <= 0;
        if (needDelete) {
            GetWebHistoryListRegistry().erase(historyList);
        }
    }
    if (needDelete) {
        delete historyList;
    }
}

std::shared_ptr<NWebHistoryItem> WebHistoryList::GetItem(int32_t index)
{
    if (!sptrHistoryList_) {
        return nullptr;
    }
    return sptrHistoryList_->GetItem(index);
}

int32_t WebHistoryList::GetListSize()
{
    int32_t listSize = 0;

    if (!sptrHistoryList_) {
        return listSize;
    }
    listSize = sptrHistoryList_->GetListSize();
    return listSize;
}

} // namespace NWeb
} // namespace OHOS
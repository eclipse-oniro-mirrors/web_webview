/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include <cstring>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <securec.h>
#include <unordered_map>

#include "application_context.h"
#include "nweb.h"
#include "ohos_adapter_helper.h"
#include "rdb_sql_utils.h"

#define private public
#include "ohos_web_permission_data_base_adapter_impl.h"
#undef private

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AbilityRuntime;
using namespace OHOS::NativeRdb;

namespace OHOS {
namespace {
const std::string TEST_ORIGIN = "test_origin";
const std::string NO_EXIST_ORIGIN = "no_exist_origin";
const std::string WEB_PATH = "/web";
const int32_t TIME_SECONDS_THREE = 3;
const int32_t DATABASE_DIR_PERMISSION = 0700;
std::shared_ptr<NWeb::OhosWebPermissionDataBaseAdapter> g_dataBaseNull = nullptr;
std::shared_ptr<AbilityRuntime::ApplicationContext> g_applicationContext = nullptr;
} // namespace

namespace AbilityRuntime {
std::shared_ptr<ApplicationContext> Context::GetApplicationContext()
{
    return g_applicationContext;
}
} // namespace AbilityRuntime

namespace NWeb {
class PermissionDataBaseAdapterTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();

    static void InitPermissionDataBase(void);
};

class ApplicationContextMock : public ApplicationContext {
public:
    MOCK_CONST_METHOD0(GetBundleName, std::string());
    MOCK_METHOD0(GetCacheDir, std::string());
};

void PermissionDataBaseAdapterTest::InitPermissionDataBase(void)
{
    auto& dataBase = OhosWebPermissionDataBaseAdapterImpl::GetInstance();
    dataBase.ClearAllPermission(WebPermissionType::GEOLOCATION);
    dataBase.SetPermissionByOrigin(TEST_ORIGIN, WebPermissionType::GEOLOCATION, true);
}

void PermissionDataBaseAdapterTest::SetUpTestCase(void)
{
    bool result = true;
    ApplicationContextMock *contextMock = new ApplicationContextMock();
    ASSERT_NE(contextMock, nullptr);
    EXPECT_CALL(*contextMock, GetBundleName())
        .Times(1)
        .WillRepeatedly(::testing::Return("com.example.testapplication"));
    EXPECT_CALL(*contextMock, GetCacheDir())
        .Times(TIME_SECONDS_THREE)
        .WillRepeatedly(::testing::Return("/data"));

    g_applicationContext.reset(contextMock);
    g_dataBaseNull.reset(new OhosWebPermissionDataBaseAdapterImpl());
    std::string databaseDir = g_applicationContext->GetCacheDir() + WEB_PATH;
    if (access(databaseDir.c_str(), F_OK) != 0) {
        result = mkdir(databaseDir.c_str(), DATABASE_DIR_PERMISSION) == 0;
        EXPECT_TRUE(result);
    }
    InitPermissionDataBase();
    g_applicationContext.reset();
    g_dataBaseNull.reset(new OhosWebPermissionDataBaseAdapterImpl());
    if (g_dataBaseNull == nullptr) {
        result = false;
    }
    EXPECT_TRUE(result);
}

void PermissionDataBaseAdapterTest::TearDownTestCase(void)
{
    system("rm -rf /data/web");
}

void PermissionDataBaseAdapterTest::SetUp(void)
{}

void PermissionDataBaseAdapterTest::TearDown(void)
{}

/**
 * @tc.name: PermissionDataBaseAdapterTest_GetInstance_001
 * @tc.desc: GetInstance.
 * @tc.type: FUNC
 * @tc.require: issueI5LW79
 */
HWTEST_F(PermissionDataBaseAdapterTest, PermissionDataBaseAdapterTest_GetInstance_001, TestSize.Level1)
{
    bool result = true;
    OhosWebPermissionDataBaseAdapterImpl::GetInstance();
    EXPECT_TRUE(result);
}

/**
 * @tc.name: PermissionDataBaseAdapterTest_ExistPermissionByOrigin_002
 * @tc.desc: ExistPermissionByOrigin.
 * @tc.type: FUNC
 * @tc.require: issueI5LW79
 */
HWTEST_F(PermissionDataBaseAdapterTest, PermissionDataBaseAdapterTest_ExistPermissionByOrigin_002, TestSize.Level1)
{
    bool result = true;
    auto& dataBase = OhosWebPermissionDataBaseAdapterImpl::GetInstance();
    result = dataBase.ExistPermissionByOrigin("", WebPermissionType::GEOLOCATION);
    EXPECT_FALSE(result);
    result = dataBase.ExistPermissionByOrigin(NO_EXIST_ORIGIN, WebPermissionType::GEOLOCATION);
    EXPECT_FALSE(result);
    result = dataBase.ExistPermissionByOrigin(TEST_ORIGIN, WebPermissionType::NONE_TYPE);
    EXPECT_FALSE(result);
    result = dataBase.ExistPermissionByOrigin(TEST_ORIGIN, WebPermissionType::GEOLOCATION);
    EXPECT_TRUE(result);
    if (g_dataBaseNull) {
        result = g_dataBaseNull->ExistPermissionByOrigin(TEST_ORIGIN, WebPermissionType::NONE_TYPE);
        EXPECT_FALSE(result);
        result = g_dataBaseNull->ExistPermissionByOrigin("", WebPermissionType::NONE_TYPE);
        EXPECT_FALSE(result);
    }
}

/**
 * @tc.name: PermissionDataBaseAdapterTest_GetPermissionResultByOrigin_003
 * @tc.desc: GetPermissionResultByOrigin.
 * @tc.type: FUNC
 * @tc.require: issueI5LW79
 */
HWTEST_F(PermissionDataBaseAdapterTest, PermissionDataBaseAdapterTest_GetPermissionResultByOrigin_003, TestSize.Level1)
{
    bool result = true;
    bool state = false;
    auto& dataBase = OhosWebPermissionDataBaseAdapterImpl::GetInstance();
    result = dataBase.GetPermissionResultByOrigin("", WebPermissionType::GEOLOCATION, state);
    EXPECT_FALSE(result);
    result = dataBase.GetPermissionResultByOrigin(NO_EXIST_ORIGIN, WebPermissionType::GEOLOCATION, state);
    EXPECT_FALSE(result);
    result = dataBase.GetPermissionResultByOrigin(TEST_ORIGIN, WebPermissionType::NONE_TYPE, state);
    EXPECT_FALSE(result);
    result = dataBase.GetPermissionResultByOrigin(TEST_ORIGIN, WebPermissionType::GEOLOCATION, state);
    EXPECT_TRUE(result);
    if (g_dataBaseNull) {
        result = g_dataBaseNull->GetPermissionResultByOrigin(TEST_ORIGIN, WebPermissionType::GEOLOCATION, state);
        EXPECT_FALSE(result);
        result = g_dataBaseNull->GetPermissionResultByOrigin("", WebPermissionType::GEOLOCATION, state);
        EXPECT_FALSE(result);
    }
}

/**
 * @tc.name: PermissionDataBaseAdapterTest_SetPermissionByOrigin_004
 * @tc.desc: SetPermissionByOrigin.
 * @tc.type: FUNC
 * @tc.require: issueI5LW79
 */
HWTEST_F(PermissionDataBaseAdapterTest, PermissionDataBaseAdapterTest_SetPermissionByOrigin_004, TestSize.Level1)
{
    bool result = true;
    auto& dataBase = OhosWebPermissionDataBaseAdapterImpl::GetInstance();
    dataBase.SetPermissionByOrigin("", WebPermissionType::GEOLOCATION, false);
    dataBase.SetPermissionByOrigin(NO_EXIST_ORIGIN, WebPermissionType::GEOLOCATION, false);
    dataBase.SetPermissionByOrigin(TEST_ORIGIN, WebPermissionType::NONE_TYPE, false);
    dataBase.SetPermissionByOrigin(TEST_ORIGIN, WebPermissionType::GEOLOCATION, false);
    if (g_dataBaseNull) {
        g_dataBaseNull->SetPermissionByOrigin(TEST_ORIGIN, WebPermissionType::GEOLOCATION, false);
        g_dataBaseNull->SetPermissionByOrigin("", WebPermissionType::GEOLOCATION, false);
    }
    EXPECT_TRUE(result);
}

/**
 * @tc.name: PermissionDataBaseAdapterTest_ClearPermissionByOrigin_005
 * @tc.desc: ClearPermissionByOrigin.
 * @tc.type: FUNC
 * @tc.require: issueI5LW79
 */
HWTEST_F(PermissionDataBaseAdapterTest, PermissionDataBaseAdapterTest_ClearPermissionByOrigin_005, TestSize.Level1)
{
    bool result = true;
    auto& dataBase = OhosWebPermissionDataBaseAdapterImpl::GetInstance();
    dataBase.ClearPermissionByOrigin("", WebPermissionType::GEOLOCATION);
    dataBase.ClearPermissionByOrigin(NO_EXIST_ORIGIN, WebPermissionType::GEOLOCATION);
    dataBase.ClearPermissionByOrigin(TEST_ORIGIN, WebPermissionType::NONE_TYPE);
    dataBase.ClearPermissionByOrigin(TEST_ORIGIN, WebPermissionType::GEOLOCATION);
    if (g_dataBaseNull) {
        g_dataBaseNull->ClearPermissionByOrigin(TEST_ORIGIN, WebPermissionType::GEOLOCATION);
        g_dataBaseNull->ClearPermissionByOrigin("", WebPermissionType::GEOLOCATION);
    }
    EXPECT_TRUE(result);
    InitPermissionDataBase();
}

/**
 * @tc.name: PermissionDataBaseAdapterTest_ClearAllPermission_006
 * @tc.desc: ClearAllPermission.
 * @tc.type: FUNC
 * @tc.require: issueI5LW79
 */
HWTEST_F(PermissionDataBaseAdapterTest, PermissionDataBaseAdapterTest_ClearAllPermission_006, TestSize.Level1)
{
    bool result = true;
    auto& dataBase = OhosWebPermissionDataBaseAdapterImpl::GetInstance();
    dataBase.ClearAllPermission(WebPermissionType::NONE_TYPE);
    dataBase.ClearAllPermission(WebPermissionType::GEOLOCATION);
    if (g_dataBaseNull) {
        g_dataBaseNull->ClearAllPermission(WebPermissionType::GEOLOCATION);
    }
    EXPECT_TRUE(result);
    InitPermissionDataBase();
}

/**
 * @tc.name: PermissionDataBaseAdapterTest_GetOriginsByPermission_007
 * @tc.desc: GetOriginsByPermission.
 * @tc.type: FUNC
 * @tc.require: issueI5LW79
 */
HWTEST_F(PermissionDataBaseAdapterTest, PermissionDataBaseAdapterTest_GetOriginsByPermission_007, TestSize.Level1)
{
    bool result = true;
    std::vector<std::string> origins;
    auto& dataBase = OhosWebPermissionDataBaseAdapterImpl::GetInstance();
    dataBase.GetOriginsByPermission(WebPermissionType::NONE_TYPE, origins);
    dataBase.GetOriginsByPermission(WebPermissionType::GEOLOCATION, origins);
    if (g_dataBaseNull) {
        g_dataBaseNull->GetOriginsByPermission(WebPermissionType::GEOLOCATION, origins);
    }
    EXPECT_TRUE(result);
}

/**
 * @tc.name: PermissionDataBaseAdapterTest_CallBack_008
 * @tc.desc: CallBack.
 * @tc.type: FUNC
 * @tc.require: issueI5LW79
 */
HWTEST_F(PermissionDataBaseAdapterTest, PermissionDataBaseAdapterTest_CallBack_008, TestSize.Level1)
{
    bool result = true;
    std::string name = "web_permission_test.db";
    std::string bundleName = "com.example.testapplication1";
    std::string databaseDir = "/data";
    int32_t errorCode = E_OK;
    std::string realPath = RdbSqlUtils::GetDefaultDatabasePath(databaseDir, name, errorCode);
    RdbStoreConfig config("");
    config.SetPath(std::move(realPath));
    config.SetBundleName(bundleName);
    config.SetName(std::move(name));
    config.SetArea(1);

    errorCode = NativeRdb::E_OK;
    PermissionDataBaseRdbOpenCallBack callBack;
    auto rdbStore = RdbHelper::GetRdbStore(config, 1, callBack, errorCode);
    if (rdbStore == nullptr) {
        result = false;
    } else {
        callBack.OnCreate(*(rdbStore.get()));
        callBack.OnUpgrade(*(rdbStore.get()), 1, 1);
    }
    EXPECT_TRUE(result);
}

namespace {
const std::string QUERY_FAIL_ORIGIN = "query_fail_origin";
const std::string QUERY_FAIL_BUNDLE_NAME = "com.example.testapplication";
const std::string QUERY_FAIL_DATABASE_DIR = "/data/web";
const int32_t QUERY_FAIL_RDB_VERSION = 1;

// Open callback that creates a deliberately wrong schema, so that column lookups and
// typed value reads inside the adapter fail while the query itself still succeeds.
class QueryFailRdbOpenCallBack : public RdbOpenCallback {
public:
    explicit QueryFailRdbOpenCallBack(std::string createSql) : createSql_(std::move(createSql)) {}

    ~QueryFailRdbOpenCallBack() override = default;

    int32_t OnCreate(RdbStore& store) override
    {
        return store.ExecuteSql(createSql_);
    }

    int32_t OnUpgrade(RdbStore&, int32_t, int32_t) override
    {
        return E_OK;
    }

private:
    std::string createSql_;
};

std::shared_ptr<RdbStore> CreateStoreWithSchema(const std::string& dbName, const std::string& createSql)
{
    int32_t errorCode = E_OK;
    std::string realPath = RdbSqlUtils::GetDefaultDatabasePath(QUERY_FAIL_DATABASE_DIR, dbName, errorCode);
    RdbStoreConfig config("");
    config.SetPath(std::move(realPath));
    config.SetBundleName(QUERY_FAIL_BUNDLE_NAME);
    config.SetName(dbName);
    config.SetArea(1);
    QueryFailRdbOpenCallBack callBack(createSql);
    auto store = RdbHelper::GetRdbStore(config, QUERY_FAIL_RDB_VERSION, callBack, errorCode);
    if (store != nullptr) {
        // Make sure the expected schema is in place even when the db file survived a previous run.
        store->ExecuteSql(createSql);
    }
    return store;
}

// Swaps rdbStore_ of the singleton for the duration of one test case and restores it afterwards,
// so the failure injection cannot leak into the other test cases of this target.
class RdbStoreSwap {
public:
    RdbStoreSwap(OhosWebPermissionDataBaseAdapterImpl& adapter, std::shared_ptr<RdbStore> store)
        : adapter_(adapter), originalStore_(adapter.rdbStore_)
    {
        adapter_.rdbStore_ = std::move(store);
    }

    ~RdbStoreSwap()
    {
        adapter_.rdbStore_ = originalStore_;
    }

    RdbStoreSwap(const RdbStoreSwap&) = delete;
    RdbStoreSwap& operator=(const RdbStoreSwap&) = delete;

private:
    OhosWebPermissionDataBaseAdapterImpl& adapter_;
    std::shared_ptr<RdbStore> originalStore_;
};
} // namespace

/**
 * @tc.name: PermissionDataBaseAdapterTest_GetPermissionResultByOrigin_QueryFailColumn_009
 * @tc.desc: Query succeeds but the result column is missing. The adapter must keep returning true with
 *           result == false (the pre-existing silent behaviour) instead of reporting a lookup failure,
 *           otherwise callers turn it into INVALID_ORIGIN and reject the JS promise.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionDataBaseAdapterTest, PermissionDataBaseAdapterTest_GetPermissionResultByOrigin_QueryFailColumn_009,
    TestSize.Level1)
{
    const std::string dbName = "web_permission_missing_result.db";
    auto store = CreateStoreWithSchema(dbName,
        "CREATE TABLE IF NOT EXISTS geolocation (_id INTEGER PRIMARY KEY, origin TEXT, "
        "UNIQUE (origin) ON CONFLICT REPLACE);");
    ASSERT_NE(store, nullptr);
    ASSERT_EQ(store->ExecuteSql("INSERT OR REPLACE INTO geolocation (origin) VALUES ('query_fail_origin')"), E_OK);

    auto& dataBase = OhosWebPermissionDataBaseAdapterImpl::GetInstance();
    RdbStoreSwap swap(dataBase, store);

    bool state = true;
    bool result = dataBase.GetPermissionResultByOrigin(QUERY_FAIL_ORIGIN, WebPermissionType::GEOLOCATION, state);
    EXPECT_TRUE(result);
    EXPECT_FALSE(state);
}

/**
 * @tc.name: PermissionDataBaseAdapterTest_GetPermissionResultByOrigin_QueryFailType_010
 * @tc.desc: Query succeeds but reading the result value fails (non numeric text in the result column).
 *           The adapter must keep returning true with result == false.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionDataBaseAdapterTest, PermissionDataBaseAdapterTest_GetPermissionResultByOrigin_QueryFailType_010,
    TestSize.Level1)
{
    const std::string dbName = "web_permission_result_type.db";
    auto store = CreateStoreWithSchema(dbName,
        "CREATE TABLE IF NOT EXISTS geolocation (_id INTEGER PRIMARY KEY, origin TEXT, result TEXT, "
        "UNIQUE (origin) ON CONFLICT REPLACE);");
    ASSERT_NE(store, nullptr);
    ASSERT_EQ(store->ExecuteSql(
        "INSERT OR REPLACE INTO geolocation (origin, result) VALUES ('query_fail_origin', 'not_a_number')"), E_OK);

    auto& dataBase = OhosWebPermissionDataBaseAdapterImpl::GetInstance();
    RdbStoreSwap swap(dataBase, store);

    bool state = true;
    bool result = dataBase.GetPermissionResultByOrigin(QUERY_FAIL_ORIGIN, WebPermissionType::GEOLOCATION, state);
    EXPECT_TRUE(result);
    EXPECT_FALSE(state);
}

/**
 * @tc.name: PermissionDataBaseAdapterTest_GetOriginsByPermission_QueryFailColumn_011
 * @tc.desc: Query succeeds but the origin column is missing. GetOriginsByPermission must return an empty
 *           list without crashing and without pushing an empty origin.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionDataBaseAdapterTest, PermissionDataBaseAdapterTest_GetOriginsByPermission_QueryFailColumn_011,
    TestSize.Level1)
{
    const std::string dbName = "web_permission_missing_origin.db";
    auto store = CreateStoreWithSchema(dbName,
        "CREATE TABLE IF NOT EXISTS geolocation (_id INTEGER PRIMARY KEY, result INTEGER, "
        "UNIQUE (result) ON CONFLICT REPLACE);");
    ASSERT_NE(store, nullptr);
    ASSERT_EQ(store->ExecuteSql("INSERT OR REPLACE INTO geolocation (result) VALUES (1)"), E_OK);

    auto& dataBase = OhosWebPermissionDataBaseAdapterImpl::GetInstance();
    RdbStoreSwap swap(dataBase, store);

    std::vector<std::string> origins;
    dataBase.GetOriginsByPermission(WebPermissionType::GEOLOCATION, origins);
    EXPECT_TRUE(origins.empty());
}
} // namespace NWeb
} // namespace OHOS
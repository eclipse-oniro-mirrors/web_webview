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

#include "application_context.h"
#include "rdb_sql_utils.h"

#define private public
#include "ohos_web_data_base_adapter_impl.h"
#undef private

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AbilityRuntime;
using namespace OHOS::NativeRdb;

namespace OHOS {
namespace {
const std::string TEST_HOST = "test_host";
const std::string TEST_REALME = "test_realme";
const char* TEST = "test";
const std::string WEB_PATH = "/web";
const int32_t TIME_SECONDS_THREE = 3;
const int32_t DATABASE_DIR_PERMISSION = 0700;
std::shared_ptr<NWeb::OhosWebDataBaseAdapter> g_dataBaseNull = nullptr;
std::shared_ptr<AbilityRuntime::ApplicationContext> g_applicationContext = nullptr;
} // namespace

namespace AbilityRuntime {
std::shared_ptr<ApplicationContext> Context::GetApplicationContext()
{
    return g_applicationContext;
}
} // namespace AbilityRuntime

namespace NWeb {
class WebDataBaseAdapterImplTest : public testing::Test {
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

void WebDataBaseAdapterImplTest::InitPermissionDataBase(void)
{
    auto& dataBase = OhosWebDataBaseAdapterImpl::GetInstance();
    dataBase.DeleteHttpAuthCredentials();
    dataBase.SaveHttpAuthCredentials(TEST_HOST, TEST_REALME, TEST, TEST);
}

void WebDataBaseAdapterImplTest::SetUpTestCase(void)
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
    g_dataBaseNull.reset(new OhosWebDataBaseAdapterImpl());
    std::string databaseDir = g_applicationContext->GetCacheDir() + WEB_PATH;
    if (access(databaseDir.c_str(), F_OK) != 0) {
        result = mkdir(databaseDir.c_str(), DATABASE_DIR_PERMISSION) == 0;
        EXPECT_TRUE(result);
    }
    InitPermissionDataBase();
    g_applicationContext.reset();
    g_dataBaseNull.reset(new OhosWebDataBaseAdapterImpl());
    if (g_dataBaseNull == nullptr) {
        result = false;
    }
    EXPECT_TRUE(result);
}

void WebDataBaseAdapterImplTest::TearDownTestCase(void)
{
    system("rm -rf /data/web");
}

void WebDataBaseAdapterImplTest::SetUp(void)
{}

void WebDataBaseAdapterImplTest::TearDown(void)
{}

class AbsSharedResultSetMock : public ResultSet {
public:
    MOCK_METHOD0(GoToFirstRow, int());
};

/**
 * @tc.name: WebDataBaseAdapterImplTest_ExistHttpAuthCredentials_001
 * @tc.desc: Test the ExistHttpAuthCredentials.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(WebDataBaseAdapterImplTest, WebDataBaseAdapterImplTest_ExistHttpAuthCredentials_001, TestSize.Level1)
{
    bool result = true;
    auto& dataBase = OhosWebDataBaseAdapterImpl::GetInstance();
    result = dataBase.ExistHttpAuthCredentials();
    EXPECT_TRUE(result);
    if (g_dataBaseNull) {
        result = g_dataBaseNull->ExistHttpAuthCredentials();
        EXPECT_FALSE(result);
        g_dataBaseNull->DeleteHttpAuthCredentials();
        g_dataBaseNull->SaveHttpAuthCredentials(TEST_HOST, TEST_REALME, TEST, TEST);
    }
    dataBase.DeleteHttpAuthCredentials();
    result = dataBase.ExistHttpAuthCredentials();
    EXPECT_FALSE(result);
    InitPermissionDataBase();
}

/**
 * @tc.name: WebDataBaseAdapterImplTest_SaveHttpAuthCredentials_002
 * @tc.desc: Test the SaveHttpAuthCredentials.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(WebDataBaseAdapterImplTest, WebDataBaseAdapterImplTest_SaveHttpAuthCredentials_002, TestSize.Level1)
{
    auto& dataBase = OhosWebDataBaseAdapterImpl::GetInstance();
    EXPECT_NE(dataBase.rdbStore_, nullptr);
    dataBase.SaveHttpAuthCredentials("", TEST_REALME, TEST, TEST);
    dataBase.SaveHttpAuthCredentials(TEST_HOST, "", TEST, TEST);
    dataBase.SaveHttpAuthCredentials(TEST_HOST, TEST_REALME, "", TEST);
    dataBase.SaveHttpAuthCredentials(TEST_HOST, TEST_REALME, TEST, "");
    dataBase.SaveHttpAuthCredentials(TEST_HOST, TEST_REALME, TEST, nullptr);
    dataBase.SaveHttpAuthCredentials("", "", "", nullptr);
    dataBase.SaveHttpAuthCredentials(TEST_HOST, "", "", nullptr);
    dataBase.SaveHttpAuthCredentials(TEST_HOST, TEST_REALME, "", nullptr);
    dataBase.SaveHttpAuthCredentials("", TEST_REALME, TEST, nullptr);
    dataBase.SaveHttpAuthCredentials(TEST_HOST, TEST_REALME, "", nullptr);
    dataBase.SaveHttpAuthCredentials(TEST_HOST, "", TEST, nullptr);
    dataBase.SaveHttpAuthCredentials("", "", TEST, TEST);
    dataBase.SaveHttpAuthCredentials("", TEST_REALME, "", TEST);
    dataBase.SaveHttpAuthCredentials(TEST_HOST, "", "", TEST);
    dataBase.SaveHttpAuthCredentials(TEST_HOST, TEST_REALME, TEST, TEST);
}

/**
 * @tc.name: WebDataBaseAdapterImplTest_GetHttpAuthCredentials_004
 * @tc.desc: Test the GetHttpAuthCredentials.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(WebDataBaseAdapterImplTest, WebDataBaseAdapterImplTest_GetHttpAuthCredentials_004, TestSize.Level1)
{
    std::string username;
    constexpr int32_t maxLength = 256;
    char password[maxLength + 1] = {0};
    auto& dataBase = OhosWebDataBaseAdapterImpl::GetInstance();
    EXPECT_NE(dataBase.rdbStore_, nullptr);
    dataBase.GetHttpAuthCredentials("", TEST_REALME, username, password, maxLength + 1);
    dataBase.GetHttpAuthCredentials(TEST_HOST, "", username, password, maxLength + 1);
    dataBase.GetHttpAuthCredentials(TEST_HOST, TEST_REALME, username, nullptr, maxLength + 1);
    dataBase.GetHttpAuthCredentials(TEST_HOST, TEST_REALME, username, password, maxLength + 1);
    dataBase.GetHttpAuthCredentials("", "", username, password, maxLength + 1);
    dataBase.GetHttpAuthCredentials("", TEST_REALME, username, nullptr, maxLength + 1);
    dataBase.GetHttpAuthCredentials("", TEST_REALME, username, nullptr, 0);
    dataBase.GetHttpAuthCredentials(TEST_HOST, TEST_REALME, username, password, 0);
    dataBase.GetHttpAuthCredentials("TEST_HOST", "TEST_REALME", username, password, maxLength + 1);
    if (g_dataBaseNull) {
        g_dataBaseNull->GetHttpAuthCredentials(TEST_HOST, TEST_REALME, username, password, -1);
        g_dataBaseNull->GetHttpAuthCredentials(TEST_HOST, TEST_REALME, username, password, maxLength + 1);
        g_dataBaseNull->GetHttpAuthCredentials("", TEST_REALME, username, password, maxLength + 1);
        g_dataBaseNull->GetHttpAuthCredentials(TEST_HOST, "", username, password, maxLength + 1);
        g_dataBaseNull->GetHttpAuthCredentials(TEST_HOST, TEST_REALME, username, nullptr, maxLength + 1);
        g_dataBaseNull->GetHttpAuthCredentials("", "", username, password, maxLength + 1);
        g_dataBaseNull->GetHttpAuthCredentials("", TEST_REALME, username, nullptr, maxLength + 1);
        g_dataBaseNull->GetHttpAuthCredentials("", TEST_REALME, username, nullptr, 0);
        g_dataBaseNull->GetHttpAuthCredentials(TEST_HOST, TEST_REALME, username, password, 0);
    }
    (void)memset_s(password, maxLength + 1, 0, maxLength + 1);
}

/**
 * @tc.name: WebDataBaseAdapterImplTest_CallBack_005
 * @tc.desc: Test the CallBack.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(WebDataBaseAdapterImplTest, WebDataBaseAdapterImplTest_CallBack_005, TestSize.Level1)
{
    bool result = true;
    std::string name = "web_test.db";
    std::string bundleName = "com.example";
    std::string databaseDir = "/data";
    int32_t errorCode = E_OK;
    std::string realPath = RdbSqlUtils::GetDefaultDatabasePath(databaseDir, name, errorCode);
    RdbStoreConfig config("");
    config.SetPath(std::move(realPath));
    config.SetBundleName(bundleName);
    config.SetName(std::move(name));
    config.SetArea(1);

    errorCode = NativeRdb::E_OK;
    DataBaseRdbOpenCallBack callBack;
    auto rdbStore = RdbHelper::GetRdbStore(config, 1, callBack, errorCode);
    if (rdbStore == nullptr) {
        result = false;
    } else {
        callBack.OnCreate(*(rdbStore.get()));
        callBack.OnUpgrade(*(rdbStore.get()), 1, 1);
    }
    EXPECT_TRUE(result);
    auto baseAdapter = std::make_shared<OhosWebDataBaseAdapterImpl>(rdbStore);
    EXPECT_NE(baseAdapter, nullptr);
}

/**
 * @tc.name: WebDataBaseAdapterImplTest_SaveHttpAuthCredentials_006
 * @tc.desc: This SaveHttpAuthCredentials fails scenario.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(WebDataBaseAdapterImplTest, WebDataBaseAdapterImplTest_SaveHttpAuthCredentials_006, TestSize.Level1)
{
    auto& dataBase = OhosWebDataBaseAdapterImpl::GetInstance();
    dataBase.SaveHttpAuthCredentials(TEST_HOST, TEST_REALME, TEST, TEST);
    bool result = dataBase.ExistHttpAuthCredentials();
    EXPECT_TRUE(result);
}

namespace {
const std::string AUTH_FAIL_BUNDLE_NAME = "com.example.testapplication";
const std::string AUTH_FAIL_DATABASE_DIR = "/data/web";
const int32_t AUTH_FAIL_RDB_VERSION = 1;

class AuthFailRdbOpenCallBack : public RdbOpenCallback {
public:
    explicit AuthFailRdbOpenCallBack(std::string createSql) : createSql_(std::move(createSql)) {}

    ~AuthFailRdbOpenCallBack() override = default;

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

std::shared_ptr<RdbStore> CreateAuthStoreWithSchema(const std::string& dbName, const std::string& createSql)
{
    int32_t errorCode = E_OK;
    std::string realPath = RdbSqlUtils::GetDefaultDatabasePath(AUTH_FAIL_DATABASE_DIR, dbName, errorCode);
    RdbStoreConfig config("");
    config.SetPath(std::move(realPath));
    config.SetBundleName(AUTH_FAIL_BUNDLE_NAME);
    config.SetName(dbName);
    config.SetArea(1);
    AuthFailRdbOpenCallBack callBack(createSql);
    auto store = RdbHelper::GetRdbStore(config, AUTH_FAIL_RDB_VERSION, callBack, errorCode);
    if (store != nullptr) {
        // Keep the intended schema even if the db file survived a previous run.
        store->ExecuteSql(createSql);
    }
    return store;
}
} // namespace

/**
 * @tc.name: WebDataBaseAdapterImplTest_GetHttpAuthCredentials_QueryFailColumn_007
 * @tc.desc: Query succeeds but neither the username nor the password column exists. The adapter must not
 *           crash and must leave username empty and the password buffer untouched.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(WebDataBaseAdapterImplTest, WebDataBaseAdapterImplTest_GetHttpAuthCredentials_QueryFailColumn_007,
    TestSize.Level1)
{
    const std::string dbName = "web_httpauth_missing_cred.db";
    auto store = CreateAuthStoreWithSchema(dbName,
        "CREATE TABLE IF NOT EXISTS httpauth (_id INTEGER PRIMARY KEY, host TEXT, realm TEXT, "
        "UNIQUE (host, realm) ON CONFLICT REPLACE);");
    ASSERT_NE(store, nullptr);
    ASSERT_EQ(store->ExecuteSql("INSERT OR REPLACE INTO httpauth (host, realm) VALUES ('test_host', 'test_realme')"),
        E_OK);

    OhosWebDataBaseAdapterImpl dataBase(store);
    constexpr int32_t maxLength = 256;
    char password[maxLength + 1];
    (void)memset_s(password, maxLength + 1, 0xFF, maxLength + 1);
    std::string username;

    dataBase.GetHttpAuthCredentials(TEST_HOST, TEST_REALME, username, password, maxLength + 1);
    // Username read is the first failure point, so username keeps its incoming (empty) value
    // and the password buffer is never written.
    EXPECT_TRUE(username.empty());
    EXPECT_EQ(static_cast<uint8_t>(password[0]), 0xFF);
    (void)memset_s(password, maxLength + 1, 0, maxLength + 1);
}

/**
 * @tc.name: WebDataBaseAdapterImplTest_GetHttpAuthCredentials_QueryFailColumn_008
 * @tc.desc: Query succeeds, username column exists but the password column is missing. The username must
 *           still be delivered to the caller while the password buffer stays untouched.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(WebDataBaseAdapterImplTest, WebDataBaseAdapterImplTest_GetHttpAuthCredentials_QueryFailColumn_008,
    TestSize.Level1)
{
    const std::string dbName = "web_httpauth_missing_pwd.db";
    auto store = CreateAuthStoreWithSchema(dbName,
        "CREATE TABLE IF NOT EXISTS httpauth (_id INTEGER PRIMARY KEY, host TEXT, realm TEXT, username TEXT, "
        "UNIQUE (host, realm) ON CONFLICT REPLACE);");
    ASSERT_NE(store, nullptr);
    ASSERT_EQ(store->ExecuteSql(
        "INSERT OR REPLACE INTO httpauth (host, realm, username) VALUES ('test_host', 'test_realme', 'test')"), E_OK);

    OhosWebDataBaseAdapterImpl dataBase(store);
    constexpr int32_t maxLength = 256;
    char password[maxLength + 1];
    (void)memset_s(password, maxLength + 1, 0xFF, maxLength + 1);
    std::string username;

    dataBase.GetHttpAuthCredentials(TEST_HOST, TEST_REALME, username, password, maxLength + 1);
    EXPECT_EQ(username, TEST);
    EXPECT_EQ(static_cast<uint8_t>(password[0]), 0xFF);
    (void)memset_s(password, maxLength + 1, 0, maxLength + 1);
}
} // namespace NWeb
} // namespace OHOS
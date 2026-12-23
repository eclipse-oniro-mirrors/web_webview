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

#define private public
#include "aafwk_app_mgr_client_adapter_impl.h"
#include "aafwk_render_scheduler_impl.h"
#include "aafwk_browser_client_adapter_impl.h"
#include "aafwk_browser_host_impl.h"
#include "producer_surface.h"
#include "surface_transaction.h"
#include "oh_surface_control.h"
#undef private

#include "native_window.h"
#include "aafwk_render_scheduler_host_adapter.h"
#include "app_mgr_client.h"
#include "ohos_adapter_helper.h"
#include "process_uid_define.h"
#include "surface_utils.h"
#include "ui/rs_surface_node.h"
#include "iconsumer_surface.h"
#include "ipc_object_stub.h"
#include "ipc_types.h"
#include "message_parcel.h"
#include "parameters.h"
#include "surface.h"
#include "transaction/rs_transaction.h"
#include "web_surface_registry.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace AppExecFwk;
using namespace OHOS::NWeb;

// Local implementation of ark_web_errno functions for test linking
// (not exported from nweb_ohos_adapter shared library)
enum ArkWebInterfaceResult { TEST_ARK_RESULT_OK = 0, RESULT_NOT_IMPL, RESULT_CPPTOC_ERROR, RESULT_CTOCPP_ERROR };
static thread_local ArkWebInterfaceResult g_arkWebErrno = static_cast<ArkWebInterfaceResult>(0);
void ArkWebSetErrno(ArkWebInterfaceResult result) { g_arkWebErrno = result; }
ArkWebInterfaceResult ArkWebGetErrno() { return g_arkWebErrno; }

namespace OHOS::NWeb {
namespace {
const int NWEB_ERROR = -1;
const int RESULT_OK = 0;
constexpr int GET_TIMES_MAX_CNT = 5;
constexpr uint64_t TEST_DELEGATE_NODE_ID = 123456;
std::shared_ptr<AafwkAppMgrClientAdapterImpl> g_adapter;
} // namespace

using QuerySurfaceResult = std::pair<sptr<IRemoteObject>, sptr<IRemoteObject>>;

class NWebAafwkAdapterTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void NWebAafwkAdapterTest::SetUpTestCase(void)
{}

void NWebAafwkAdapterTest::TearDownTestCase(void)
{}

void NWebAafwkAdapterTest::SetUp(void)
{}

void NWebAafwkAdapterTest::TearDown(void)
{}

class MockAppMgrClient : public AppMgrClient {
public:
    MOCK_METHOD6(StartRenderProcess, int(const std::string&, int32_t, int32_t, int32_t, pid_t&, bool));
    MOCK_METHOD2(GetRenderProcessTerminationStatus, int(pid_t, int &));
    MOCK_METHOD1(SaveBrowserChannel, int(sptr<IRemoteObject>));
};

class RenderScheduler : public AafwkRenderSchedulerHostAdapter {
public:
    void NotifyBrowserFd(int32_t ipcFd, int32_t sharedFd, int32_t crashFd);
    void NotifyBrowser(int32_t ipcFd, int32_t sharedFd, int32_t crashFd,
        std::shared_ptr<AafwkBrowserClientAdapter> adapter);
};

void RenderScheduler::NotifyBrowserFd(int32_t ipcFd, int32_t sharedFd, int32_t crashFd)
{
    (void)ipcFd;
    (void)sharedFd;
    (void)crashFd;
}

void RenderScheduler::NotifyBrowser(int32_t ipcFd, int32_t sharedFd, int32_t crashFd,
    std::shared_ptr<AafwkBrowserClientAdapter> adapter)
{
    (void)ipcFd;
    (void)sharedFd;
    (void)crashFd;
    (void)adapter;
}

class MockBrowserClient : public BrowserClient {
public:
    explicit MockBrowserClient(const sptr<IRemoteObject> &impl);

    QuerySurfaceResult QueryRenderSurface(int32_t surfaceId, uint64_t& nodeId);

    void ReportThread(int32_t status, int32_t process_id, int32_t thread_id, int32_t role);

    void PassSurface(sptr<Surface>surface, int64_t surface_id);

    void DestroyRenderSurface(int32_t surface_id);

    std::string QueryBufferTypeLeak(int32_t surface_id);

    void UpdateDelegateContainerNode(uint64_t parentNodeId,
        const std::shared_ptr<Rosen::RSSurfaceNode>& surfaceNode, bool isAddNode) override
    {
        (void)parentNodeId;
        (void)surfaceNode;
        (void)isAddNode;
    }
};

QuerySurfaceResult MockBrowserClient::QueryRenderSurface(int32_t surfaceId, uint64_t& nodeId)
{
    (void)surfaceId;
    (void)nodeId;
    return { nullptr, nullptr };
}

void MockBrowserClient::ReportThread(int32_t status, int32_t process_id, int32_t thread_id, int32_t role)
{
    (void)status;
    (void)process_id;
    (void)thread_id;
    (void)role;
}

void MockBrowserClient::PassSurface(sptr<Surface>surface, int64_t surface_id)
{
    (void)surface;
    (void)surface_id;
}

void MockBrowserClient::DestroyRenderSurface(int32_t surface_id)
{
    (void)surface_id;
}

std::string MockBrowserClient::QueryBufferTypeLeak(int32_t surface_id)
{
    (void)surface_id;
    return "";
}

class MockMessageParcel : public MessageParcel {
public:
    MOCK_METHOD(bool, WriteInterfaceToken, (const std::string& token), ());

    MOCK_METHOD(void, WriteInt32, (int32_t value), ());

    MOCK_METHOD(sptr<IRemoteObject>, ReadRemoteObject, (), ());
};

class MockIRemoteObject : public IRemoteObject {
public:
    MockIRemoteObject() : IRemoteObject(u"mock_i_remote_object") {}

    ~MockIRemoteObject() {}

    MOCK_METHOD(int32_t, SendRequest,
        (uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option), (override));
    
    int32_t GetObjectRefCount() override
    {
        return 0;
    }

    bool IsProxyObject() const override
    {
        return true;
    }

    bool CheckObjectLegality() const override
    {
        return true;
    }

    bool AddDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        return true;
    }

    bool RemoveDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        return true;
    }

    bool Marshalling(Parcel &parcel) const override
    {
        return true;
    }

    sptr<IRemoteBroker> AsInterface() override
    {
        return nullptr;
    }

    int Dump(int fd, const std::vector<std::u16string> &args) override
    {
        return 0;
    }

    std::u16string GetObjectDescriptor() const
    {
        std::u16string descriptor = std::u16string();
        return descriptor;
    }
};

class MockIBrowser : public IBrowser {
public:
    MOCK_METHOD(QuerySurfaceResult, QueryRenderSurface, (int32_t surfaceId, uint64_t& nodeId), (override));

    MOCK_METHOD(void, ReportThread, (int32_t status, int32_t process_id,
        int32_t thread_id, int32_t role), (override));

    MOCK_METHOD(void, PassSurface, (sptr<Surface> surface, int64_t surface_id), (override));

    MOCK_METHOD(void, DestroyRenderSurface, (int32_t surface_id), (override));

    MOCK_METHOD(std::string, QueryBufferTypeLeak, (int32_t surface_id), (override));

    MOCK_METHOD(void, UpdateDelegateContainerNode,
        (uint64_t parentNodeId, const std::shared_ptr<Rosen::RSSurfaceNode>& surfaceNode, bool isAddNode), (override));

    MOCK_METHOD(sptr<IRemoteObject>, AsObject, (), (override));
};

class AafwkBrowserHostAdapterImpl : public AafwkBrowserHostAdapter {
public:
    void* GetSurfaceFromKernel(int32_t surface_id);
    void DestroySurfaceFromKernel(int32_t surface_id);
    void* GetSurfaceFromKernelWithRef(int32_t surface_id);
};

void* AafwkBrowserHostAdapterImpl::GetSurfaceFromKernel(int32_t surface_id)
{
    if (surface_id == 0) {
        return nullptr;
    }
    auto cSurface = IConsumerSurface::Create("test");
    auto producer = cSurface->GetProducer();
    auto pSurface = Surface::CreateSurfaceAsProducer(producer);
    OHNativeWindow* window = ::CreateNativeWindowFromSurface(&pSurface);
    return window;
};

void AafwkBrowserHostAdapterImpl::DestroySurfaceFromKernel(int32_t surface_id)
{
    (void)surface_id;
};

void* AafwkBrowserHostAdapterImpl::GetSurfaceFromKernelWithRef(int32_t surface_id)
{
    if (surface_id == 0) {
        return nullptr;
    }
    auto cSurface = IConsumerSurface::Create("test");
    auto producer = cSurface->GetProducer();
    auto pSurface = Surface::CreateSurfaceAsProducer(producer);
    OHNativeWindow* window = ::CreateNativeWindowFromSurface(&pSurface);
    return window;
};

/**
 * @tc.name: NWebInputEvent_AafwkAppMgrClientAdapterImpl_001.
 * @tc.desc: Test the AafwkAppMgrClientAdapterImpl.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebInputEvent_AafwkAppMgrClientAdapterImpl_001, TestSize.Level1)
{
    int result = 0;
    g_adapter = std::make_shared<AafwkAppMgrClientAdapterImpl>();
    if (g_adapter == nullptr) {
        result = -1;
    }
    EXPECT_EQ(RESULT_OK, result);
}

/**
 * @tc.name: NWebAafwkAdapter_StartRenderProcess_002.
 * @tc.desc: Test the StartRenderProcess.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_StartRenderProcess_002, TestSize.Level1)
{
    MockAppMgrClient *mock = new MockAppMgrClient();
    g_adapter->appMgrClient_.reset((AppMgrClient *)mock);
    EXPECT_CALL(*mock, StartRenderProcess(::testing::_, ::testing::_, ::testing::_,
                                          ::testing::_, ::testing::_, ::testing::_))
        .Times(1)
        .WillRepeatedly(::testing::Return(0));
    std::string renderParam = "test";
    int32_t ipcFd = 0;
    int32_t sharedFd = 0;
    int32_t crashFd = 0;
    pid_t renderPid = 0;
    int result = g_adapter->StartRenderProcess(renderParam, ipcFd, sharedFd, crashFd, renderPid);
    EXPECT_EQ(RESULT_OK, result);
}

/**
 * @tc.name: NWebAafwkAdapter_StartRenderProcess_003.
 * @tc.desc: Test the StartRenderProcess Exception scenarios.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_StartRenderProcess_003, TestSize.Level1)
{
    MockAppMgrClient *mock = new MockAppMgrClient();
    g_adapter->appMgrClient_.reset((AppMgrClient *)mock);
    EXPECT_CALL(*mock, StartRenderProcess(::testing::_, ::testing::_, ::testing::_,
                                          ::testing::_, ::testing::_, ::testing::_))
        .Times(1)
        .WillRepeatedly(::testing::Return(1));
    std::string renderParam = "test";
    int32_t ipcFd = 0;
    int32_t sharedFd = 0;
    pid_t renderPid = 0;
    int32_t crashFd = 0;
    int result = g_adapter->StartRenderProcess(renderParam, ipcFd, sharedFd, crashFd, renderPid);
    EXPECT_NE(RESULT_OK, result);
}

/**
 * @tc.name: NWebAafwkAdapter_StartRenderProcess_004.
 * @tc.desc: Test the StartRenderProcess Exception scenarios.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_StartRenderProcess_004, TestSize.Level1)
{
    MockAppMgrClient *mock = new MockAppMgrClient();
    g_adapter->appMgrClient_.reset((AppMgrClient *)mock);
    EXPECT_CALL(*mock, StartRenderProcess(::testing::_, ::testing::_, ::testing::_,
                                          ::testing::_, ::testing::_, ::testing::_))
        .Times(1)
        .WillRepeatedly(::testing::Return(1));
    std::string renderParam = "test";
    int32_t ipcFd = 0;
    int32_t sharedFd = 0;
    pid_t renderPid = 0;
    int32_t crashFd = 0;
    int result = g_adapter->StartRenderProcess(renderParam, ipcFd, sharedFd, crashFd, renderPid);
    EXPECT_NE(RESULT_OK, result);
}

/**
 * @tc.name: NWebAafwkAdapter_StartRenderProcess_005.
 * @tc.desc: Test the StartRenderProcess Exception scenarios.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_StartRenderProcess_005, TestSize.Level1)
{
    MockAppMgrClient *mock = new MockAppMgrClient();
    g_adapter->appMgrClient_.reset((AppMgrClient *)mock);
    EXPECT_CALL(*mock, StartRenderProcess(::testing::_, ::testing::_, ::testing::_,
                                          ::testing::_, ::testing::_, ::testing::_))
        .Times(10)
        .WillRepeatedly(::testing::Return(8454244));
    std::string renderParam = "test";
    int32_t ipcFd = 0;
    int32_t sharedFd = 0;
    pid_t renderPid = 0;
    int32_t crashFd = 0;
    int result = g_adapter->StartRenderProcess(renderParam, ipcFd, sharedFd, crashFd, renderPid);
    EXPECT_NE(RESULT_OK, result);
}


/**
 * @tc.name: NWebAafwkAdapter_AttachRenderProcess_004.
 * @tc.desc: Test the AttachRenderProcess.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_AttachRenderProcess_004, TestSize.Level1)
{
    int red = 0;
    std::shared_ptr<RenderScheduler> render = std::make_shared<RenderScheduler>();
    if (render == nullptr) {
        red = -1;
    }
    EXPECT_EQ(RESULT_OK, red);
    g_adapter->AttachRenderProcess(render);
    std::shared_ptr<RenderScheduler> renderd = nullptr;
    g_adapter->AttachRenderProcess(renderd);
    EXPECT_NE(g_adapter, nullptr);
}

/**
 * @tc.name: NWebAafwkAdapter_GetRenderProcessTerminationStatus_005.
 * @tc.desc: Test the GetRenderProcessTerminationStatus.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_GetRenderProcessTerminationStatus_005, TestSize.Level1)
{
    int statused = 1;
    MockAppMgrClient *mock = new MockAppMgrClient();
    g_adapter->appMgrClient_.reset((AppMgrClient *)mock);
    EXPECT_CALL(*mock, GetRenderProcessTerminationStatus(::testing::_, ::testing::_))
        .Times(1)
        .WillRepeatedly(
            ::testing::DoAll(
                ::testing::SetArgReferee<1>(statused),
                ::testing::Return(0)
            )
        );
    pid_t red = 1;
    int result = g_adapter->GetRenderProcessTerminationStatus(red, statused);
    EXPECT_EQ(RESULT_OK, result);
}

/**
 * @tc.name: NWebAafwkAdapter_GetRenderProcessTerminationStatus_006.
 * @tc.desc: Test the GetRenderProcessTerminationStatus Exception scenarios.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_GetRenderProcessTerminationStatus_006, TestSize.Level1)
{
    int statused = 1;
    MockAppMgrClient *mock = new MockAppMgrClient();
    g_adapter->appMgrClient_.reset((AppMgrClient *)mock);
    EXPECT_CALL(*mock, GetRenderProcessTerminationStatus(::testing::_, ::testing::_))
        .Times(1)
        .WillRepeatedly(
            ::testing::DoAll(
                ::testing::SetArgReferee<1>(statused),
                ::testing::Return(1)
            )
        );
    pid_t red = 1;
    int result = g_adapter->GetRenderProcessTerminationStatus(red, statused);
    EXPECT_NE(RESULT_OK, result);
}

/**
 * @tc.name: NWebAafwkAdapter_GetRenderProcessTerminationStatus_007.
 * @tc.desc: Test the GetRenderProcessTerminationStatus Exception scenarios.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_GetRenderProcessTerminationStatus_007, TestSize.Level1)
{
    int statused = -1;
    MockAppMgrClient *mock = new MockAppMgrClient();
    g_adapter->appMgrClient_.reset((AppMgrClient *)mock);
    EXPECT_CALL(*mock, GetRenderProcessTerminationStatus(::testing::_, ::testing::_))
        .Times(GET_TIMES_MAX_CNT)
        .WillRepeatedly(
            ::testing::DoAll(
                ::testing::SetArgReferee<1>(statused),
                ::testing::Return(0)
            )
        );
    pid_t red = 1;
    int result = g_adapter->GetRenderProcessTerminationStatus(red, statused);
    EXPECT_NE(RESULT_OK, result);
}

/**
 * @tc.name: NWebAafwkAdapter_StartRenderProcess_008.
 * @tc.desc: In this scence StartRenderProcess will be fail.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_StartRenderProcess_008, TestSize.Level1)
{
    g_adapter->appMgrClient_ = nullptr;
    std::string renderParam = "test";
    int32_t ipcFd = 0;
    int32_t sharedFd = 0;
    pid_t renderPid = 0;
    int32_t crashFd = 0;
    int result = g_adapter->StartRenderProcess(renderParam, ipcFd, sharedFd, crashFd, renderPid);
    EXPECT_NE(RESULT_OK, result);
    result = 0;
    std::shared_ptr<RenderScheduler> render = std::make_shared<RenderScheduler>();
    if (render == nullptr) {
        result = -1;
    }
    EXPECT_EQ(RESULT_OK, result);
    g_adapter->AttachRenderProcess(render);
    int statused = 0;
    pid_t red = 1;
    result = g_adapter->GetRenderProcessTerminationStatus(red, statused);
    EXPECT_NE(RESULT_OK, result);
}

/**
 * @tc.name: NWebAafwkAdapter_NotifyBrowserFd_RegisterGpuService_001.
 * @tc.desc: Test NotifyBrowserFd with the delegated compositing param enabled:
 *           the gpu service host is registered to the browser host through a
 *           REGISTER_GPU_SERVICE request. This test must run before
 *           NWebAafwkAdapter_NotifyBrowserFd_009 because the param is read once
 *           into a function-local static.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_NotifyBrowserFd_RegisterGpuService_001, TestSize.Level1)
{
    OHOS::system::SetParameter("web.delegatedCompositing.enable", "true");

    std::shared_ptr<AafwkRenderSchedulerHostAdapter> adapter = std::make_shared<RenderScheduler>();
    ASSERT_NE(adapter, nullptr);
    std::shared_ptr<AafwkRenderSchedulerImpl> render = std::make_shared<AafwkRenderSchedulerImpl>(adapter);
    ASSERT_NE(render, nullptr);

    // With a non-null browser remote, the enabled path sends REGISTER_GPU_SERVICE
    sptr<MockIRemoteObject> mockRemote = new MockIRemoteObject();
    ASSERT_NE(mockRemote, nullptr);
    EXPECT_CALL(*mockRemote, SendRequest(
        static_cast<uint32_t>(IBrowser::Message::REGISTER_GPU_SERVICE), _, _, _))
        .WillOnce(Return(RESULT_OK));
    render->NotifyBrowserFd(1, 2, 3, mockRemote);

    // Reset the globally registered gpu service (HandleRegisterGpuService is not
    // reached with the mock remote, but keep the state clean for other tests).
    WebGpuChannelRegistry::Instance().SetGpuService(nullptr);

    // Restore the param so other test binaries on the same device are not
    // affected (system params persist); the value read by this process is
    // already cached in the function-local static of NotifyBrowserFd.
    OHOS::system::SetParameter("web.delegatedCompositing.enable", "false");
}

/**
 * @tc.name: NWebAafwkAdapter_NotifyBrowserFd_009.
 * @tc.desc: Test the NotifyBrowserFd.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_NotifyBrowserFd_009, TestSize.Level1)
{
    int result = 0;
    std::shared_ptr<AafwkRenderSchedulerHostAdapter> adapter = std::make_shared<RenderScheduler>();
    if (adapter == nullptr) {
        result = -1;
    }
    EXPECT_EQ(RESULT_OK, result);
    result = 0;
    std::shared_ptr<AafwkRenderSchedulerImpl> render = std::make_shared<AafwkRenderSchedulerImpl>(adapter);
    if (render == nullptr) {
        result = -1;
    }
    EXPECT_EQ(RESULT_OK, result);
    int32_t ipcFd = 1;
    int32_t sharedFd = 2;
    int32_t crashFd = 3;
    render->NotifyBrowserFd(ipcFd, sharedFd, crashFd, nullptr);
    EXPECT_NE(render, nullptr);

    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    render->NotifyBrowserFd(ipcFd, sharedFd, crashFd, host);
    EXPECT_NE(render, nullptr);

    sptr<IRemoteObject> browser = nullptr;
    auto client = new BrowserClient(browser);
    ASSERT_NE(client, nullptr);
    MessageParcel data;

    client->WriteInterfaceToken(data);
    EXPECT_NE(client, nullptr);
    render->renderSchedulerHostAdapter_ = nullptr;
    render->NotifyBrowserFd(ipcFd, sharedFd, crashFd, nullptr);
    EXPECT_NE(render, nullptr);
}

/**
 * @tc.name: NWebAafwkAdapter_QueryRenderSurface_SendRequestFail_001.
 * @tc.desc: Test QueryRenderSurface when SendRequest fails.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_QueryRenderSurface_SendRequestFail_001, TestSize.Level1)
{
    sptr<MockIRemoteObject> mockImpl = new MockIRemoteObject();
    auto mockClient = new BrowserClient(mockImpl);
    ASSERT_NE(mockClient, nullptr);
    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
    EXPECT_CALL(*mockImpl, SendRequest(_, _, _, _)).WillOnce(Return(NWEB_ERROR));
    auto result = mockClient->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    delete mockClient;
}

/**
 * @tc.name: NWebAafwkAdapter_QueryRenderSurface_012.
 * @tc.desc: test query render surface.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_QueryRenderSurface_012, TestSize.Level1)
{
    sptr<IRemoteObject> impl;
    auto client = new BrowserClient(impl);
    ASSERT_NE(client, nullptr);
    int32_t surfaceId = 0;
    uint64_t nodeId = 0;
    auto result1 = client->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_EQ(result1.first, nullptr);
    EXPECT_EQ(result1.second, nullptr);

    sptr<MockIRemoteObject> mockImpl = new MockIRemoteObject();
    auto mockClient = new BrowserClient(mockImpl);
    ASSERT_NE(mockClient, nullptr);
    EXPECT_CALL(*mockImpl, SendRequest(_, _, _, _)).WillOnce(Return(NWEB_ERROR));
    auto result2 = mockClient->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_EQ(result2.first, nullptr);
    EXPECT_EQ(result2.second, nullptr);
    delete mockClient;
}

/**
 * @tc.name: NWebAafwkAdapter_ReportThread_013.
 * @tc.desc: test report thread.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_ReportThread_013, TestSize.Level1)
{
    sptr<IRemoteObject> impl;
    auto client = new BrowserClient(impl);
    ASSERT_NE(client, nullptr);
    int32_t status = 0;
    int32_t process_id = 0;
    int32_t thread_id = 0;
    int32_t role = 0;
    client->ReportThread(status, process_id, thread_id, role);
    EXPECT_NE(client, nullptr);

    sptr<MockIRemoteObject> mockImpl = new MockIRemoteObject();
    auto mockClient = new BrowserClient(mockImpl);
    ASSERT_NE(mockClient, nullptr);
    EXPECT_CALL(*mockImpl, SendRequest(_, _, _, _)).WillOnce(Return(NWEB_ERROR));
    mockClient->ReportThread(status, process_id, thread_id, role);
    EXPECT_NE(mockClient, nullptr);
    delete mockClient;
}

/**
 * @tc.name: NWebAafwkAdapter_PassSurface_014.
 * @tc.desc: test pass surface.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_PassSurface_014, TestSize.Level1)
{
    sptr<IRemoteObject> impl;
    auto client = new BrowserClient(impl);
    ASSERT_NE(client, nullptr);
    sptr<Surface> surface;
    int64_t surface_id = 0;
    client->PassSurface(surface, surface_id);
    EXPECT_NE(client, nullptr);
    auto cSurface = IConsumerSurface::Create("test");
    auto producer = cSurface->GetProducer();
    auto pSurface = Surface::CreateSurfaceAsProducer(producer);
    client->PassSurface(pSurface, surface_id);
    EXPECT_NE(client, nullptr);
}

/**
 * @tc.name: NWebAafwkAdapter_DestroyRenderSurface_015.
 * @tc.desc: test destroy render surface.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_DestroyRenderSurface_015, TestSize.Level1)
{
    sptr<IRemoteObject> impl;
    auto client = new BrowserClient(impl);
    ASSERT_NE(client, nullptr);
    int32_t surface_id = 0;
    client->DestroyRenderSurface(surface_id);
    EXPECT_NE(client, nullptr);

    sptr<MockIRemoteObject> mockImpl = new MockIRemoteObject();
    auto mockClient = new BrowserClient(mockImpl);
    ASSERT_NE(mockClient, nullptr);
    EXPECT_CALL(*mockImpl, SendRequest(_, _, _, _)).WillOnce(Return(NWEB_ERROR));
    mockClient->DestroyRenderSurface(surface_id);
    EXPECT_NE(mockClient, nullptr);
    delete mockClient;
}

/**
 * @tc.name: NWebAafwkAdapter_QueryRenderSurface_016.
 * @tc.desc: test query render surface.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_QueryRenderSurface_016, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserClientAdapterImpl> clientAdapter = std::make_shared<AafwkBrowserClientAdapterImpl>();
    ASSERT_NE(clientAdapter, nullptr);
    int32_t surfaceId = 0;
    clientAdapter->GetInstance().browserHost_ = nullptr;
    auto result1 = clientAdapter->QueryRenderSurface(surfaceId);
    EXPECT_EQ(result1, nullptr);

    sptr<MockIBrowser> mockBrowser = new MockIBrowser();
    clientAdapter->GetInstance().browserHost_ = mockBrowser;
    EXPECT_CALL(*mockBrowser, QueryRenderSurface(_, _))
        .WillOnce(::testing::Return(QuerySurfaceResult(nullptr, nullptr)));
    auto result2 = clientAdapter->QueryRenderSurface(surfaceId);
    EXPECT_EQ(result2, nullptr);
    auto cSurface = IConsumerSurface::Create("test");
    sptr<IRemoteObject> surfaceObj = cSurface->GetProducer()->AsObject();
    EXPECT_CALL(*mockBrowser, QueryRenderSurface(_, _))
        .WillOnce(::testing::Return(QuerySurfaceResult(surfaceObj, nullptr)));
    auto result3 = clientAdapter->QueryRenderSurface(surfaceId);
    EXPECT_NE(result3, nullptr);
}

/**
 * @tc.name: NWebAafwkAdapter_ReportThread_017.
 * @tc.desc: test report thread.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_ReportThread_017, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserClientAdapterImpl> clientAdapter = std::make_shared<AafwkBrowserClientAdapterImpl>();
    ASSERT_NE(clientAdapter, nullptr);
    ResSchedStatusAdapter status = ResSchedStatusAdapter::THREAD_CREATED;
    int32_t process_id = 0;
    int32_t thread_id = 0;
    ResSchedRoleAdapter role = ResSchedRoleAdapter::USER_INTERACT;
    clientAdapter->GetInstance().browserHost_ = nullptr;
    clientAdapter->ReportThread(status, process_id, thread_id, role);
    EXPECT_NE(clientAdapter, nullptr);
    sptr<MockIBrowser> mockBrowser = new MockIBrowser();
    EXPECT_CALL(*mockBrowser, ReportThread(0, 0, 0, 0));
    clientAdapter->GetInstance().browserHost_ = mockBrowser;
    clientAdapter->ReportThread(status, process_id, thread_id, role);
    EXPECT_NE(clientAdapter, nullptr);
}

/**
 * @tc.name: NWebAafwkAdapter_PassSurface_018.
 * @tc.desc: test pass surface.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_PassSurface_018, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserClientAdapterImpl> clientAdapter = std::make_shared<AafwkBrowserClientAdapterImpl>();
    ASSERT_NE(clientAdapter, nullptr);
    int64_t surface_id = 0;
    clientAdapter->GetInstance().browserHost_ = nullptr;
    clientAdapter->PassSurface(surface_id);
    EXPECT_NE(clientAdapter, nullptr);
    sptr<MockIBrowser> mockBrowser = new MockIBrowser();
    clientAdapter->GetInstance().browserHost_ = mockBrowser;
    clientAdapter->PassSurface(surface_id);
    EXPECT_NE(clientAdapter, nullptr);

    auto cSurface = IConsumerSurface::Create("test");
    auto producer = cSurface->GetProducer();
    auto pSurface = Surface::CreateSurfaceAsProducer(producer);
    SurfaceUtils* utils = SurfaceUtils::GetInstance();
    utils->Add(surface_id, pSurface);
    ASSERT_NE(utils->GetSurface(surface_id), nullptr);
    clientAdapter->PassSurface(surface_id);
    utils->Remove(surface_id);
}

/**
 * @tc.name: NWebAafwkAdapter_DestroyRenderSurface_019.
 * @tc.desc: test destroy render surface.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_DestroyRenderSurface_019, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserClientAdapterImpl> clientAdapter = std::make_shared<AafwkBrowserClientAdapterImpl>();
    ASSERT_NE(clientAdapter, nullptr);
    int32_t surface_id = 0;
    clientAdapter->GetInstance().browserHost_ = nullptr;
    clientAdapter->DestroyRenderSurface(surface_id);
    sptr<MockIBrowser> mockBrowser = new MockIBrowser();
    EXPECT_CALL(*mockBrowser, DestroyRenderSurface(surface_id)).Times(2);
    clientAdapter->GetInstance().browserHost_ = mockBrowser;
    clientAdapter->DestroyRenderSurface(surface_id);

    auto cSurface = IConsumerSurface::Create("test");
    auto producer = cSurface->GetProducer();
    auto pSurface = Surface::CreateSurfaceAsProducer(producer);
    OHNativeWindow* window = ::CreateNativeWindowFromSurface(&pSurface);
    clientAdapter->window_map_.emplace(surface_id, window);
    clientAdapter->DestroyRenderSurface(surface_id);
}

/**
 * @tc.name: NWebAafwkAdapter_browserHost_020.
 * @tc.desc: test browser host.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_browserHost_020, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);
    uint32_t code = 0;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    int result1 = host->OnRemoteRequest(code, data, reply, option);
    EXPECT_NE(result1, 0);
    code = 1;
    data.WriteInterfaceToken(BrowserHost::GetDescriptor());
    int result2 = host->OnRemoteRequest(code, data, reply, option);
    EXPECT_NE(result2, 0);
    code = 100;
    data.WriteInterfaceToken(BrowserHost::GetDescriptor());
    int result3 = host->OnRemoteRequest(code, data, reply, option);
    EXPECT_NE(result3, 0);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_browserHost_021.
 * @tc.desc: test browser host.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_browserHost_021, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);
    MessageParcel data;
    MessageParcel reply;
    int result = host->HandleQueryRenderSurface(data, reply);
    EXPECT_NE(result, 0);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_browserHost_022.
 * @tc.desc: test browser host.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_browserHost_022, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);
    MessageParcel data;
    MessageParcel reply;
    int result = host->HandleReportThread(data, reply);
    EXPECT_EQ(result, 0);
    delete host;
}

HWTEST_F(NWebAafwkAdapterTest, SurfaceLeaseKeepsOnlyItsOwnReference, TestSize.Level1)
{
    sptr<AafwkBrowserHostImpl> host = new AafwkBrowserHostImpl(nullptr);
    auto consumer = IConsumerSurface::Create("surface_lease_test");
    ASSERT_NE(consumer, nullptr);
    auto producer = consumer->GetProducer();
    ASSERT_NE(producer, nullptr);
    const uint64_t id = producer->GetUniqueId();
    ASSERT_NE(id, 0u);
    auto acquire = [&]() -> sptr<IRemoteObject> {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        if (!data.WriteInterfaceToken(IBrowser::GetDescriptor()) ||
            !data.WriteRemoteObject(producer->AsObject()) || !data.WriteUint64(id)) {
            return nullptr;
        }
        int ret = host->OnRemoteRequest(static_cast<uint32_t>(IBrowser::Message::ACQUIRE_SURFACE_LEASE),
            data, reply, option);
        EXPECT_EQ(ret, NO_ERROR);
        return reply.ReadRemoteObject();
    };

    auto first = acquire();
    ASSERT_NE(first, nullptr);
    auto second = acquire();
    ASSERT_NE(second, nullptr);
    EXPECT_TRUE(host->surface_map_.empty());
    auto* utils = SurfaceUtils::GetInstance();
    ASSERT_NE(utils, nullptr);
    first = nullptr;
    auto inFlight = utils->GetSurface(id);
    ASSERT_NE(inFlight, nullptr);
    second = nullptr;
    EXPECT_EQ(utils->GetSurface(id), inFlight);
    inFlight = nullptr;
    EXPECT_EQ(utils->GetSurface(id), nullptr);
}

HWTEST_F(NWebAafwkAdapterTest, SurfaceLeaseRejectsWrongId, TestSize.Level1)
{
    sptr<AafwkBrowserHostImpl> host = new AafwkBrowserHostImpl(nullptr);
    auto consumer = IConsumerSurface::Create("surface_lease_wrong_id");
    ASSERT_NE(consumer, nullptr);
    auto producer = consumer->GetProducer();
    ASSERT_NE(producer, nullptr);
    MessageParcel data;
    MessageParcel reply;
    ASSERT_TRUE(data.WriteRemoteObject(producer->AsObject()));
    ASSERT_TRUE(data.WriteUint64(producer->GetUniqueId() + 1));
    EXPECT_NE(host->HandleAcquireSurfaceLease(data, reply), NO_ERROR);
    EXPECT_TRUE(host->surface_map_.empty());
}

HWTEST_F(NWebAafwkAdapterTest, SurfaceLeaseIgnoresDuplicateRelease, TestSize.Level1)
{
    AafwkBrowserClientAdapterImpl adapter;
    sptr<IRemoteObject> first = new IPCObjectStub();
    sptr<IRemoteObject> second = new IPCObjectStub();
    adapter.leases_.emplace(1, first);
    adapter.leases_.emplace(2, second);
    adapter.ReleaseSurfaceLease(1);
    adapter.ReleaseSurfaceLease(1);
    ASSERT_EQ(adapter.leases_.size(), 1u);
    EXPECT_EQ(adapter.leases_.at(2), second);
    adapter.ReleaseSurfaceLease(2);
    EXPECT_TRUE(adapter.leases_.empty());
}

/**
 * @tc.name: NWebAafwkAdapter_browserHost_023.
 * @tc.desc: test browser host.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_browserHost_023, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);
    MessageParcel data;
    MessageParcel reply;
    int result1 = host->HandlePassSurface(data, reply);
    EXPECT_EQ(result1, 0);

    auto cSurface = IConsumerSurface::Create("test");
    data.WriteRemoteObject(cSurface->GetProducer()->AsObject());
    int result2 = host->HandlePassSurface(data, reply);
    EXPECT_EQ(result2, 0);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_browserHost_024.
 * @tc.desc: test browser host.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_browserHost_024, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);
    MessageParcel data;
    MessageParcel reply;
    int result = host->HandleDestroyRenderSurface(data, reply);
    EXPECT_EQ(result, 0);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_browserHost_025.
 * @tc.desc: test browser host.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_browserHost_025, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);
    int32_t surfaceId = 0;
    uint64_t nodeId = 0;
    auto result1 = host->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_EQ(result1.first, nullptr);
    EXPECT_EQ(result1.second, nullptr);

    auto mockHostAdapter = std::make_shared<AafwkBrowserHostAdapterImpl>();
    auto mockHost = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(mockHost, nullptr);
    auto result2 = mockHost->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_EQ(result2.first, nullptr);
    EXPECT_EQ(result2.second, nullptr);
    auto result3 = mockHost->QueryRenderSurface(1, nodeId);
    EXPECT_NE(result3.first, nullptr);
    delete host;
    delete mockHost;
}

/**
 * @tc.name: NWebAafwkAdapter_browserHost_026.
 * @tc.desc: test browser host.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_browserHost_026, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);
    int32_t status = 0;
    int32_t process_id = 0;
    int32_t thread_id = 0;
    int32_t role = 0;
    host->ReportThread(status, process_id, thread_id, role);
    EXPECT_NE(host, nullptr);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_browserHost_027.
 * @tc.desc: test browser host.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_browserHost_027, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);
    sptr<Surface> surface;
    int64_t surface_id = 0;
    host->PassSurface(surface, surface_id);
    EXPECT_NE(host, nullptr);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_browserHost_028.
 * @tc.desc: test browser host.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_browserHost_028, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);
    int32_t surface_id = 0;
    host->DestroyRenderSurface(surface_id);
    EXPECT_NE(host, nullptr);
    delete host;

    auto mockHostAdapter = std::make_shared<AafwkBrowserHostAdapterImpl>();
    auto mockHost = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(mockHost, nullptr);
    mockHost->DestroyRenderSurface(surface_id);
    EXPECT_NE(mockHost, nullptr);
    delete mockHost;
}

/**
 * @tc.name: NWebAafwkAdapter_StartChildProcess_001.
 * @tc.desc: Test the StartChildProcess Exception scenarios.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_StartChildProcess_001, TestSize.Level1)
{
    MockAppMgrClient *mock = new MockAppMgrClient();
    g_adapter->appMgrClient_.reset((AppMgrClient *)mock);
    EXPECT_CALL(*mock, StartRenderProcess(::testing::_, ::testing::_, ::testing::_,
                                          ::testing::_, ::testing::_, ::testing::_))
        .Times(1)
        .WillRepeatedly(::testing::Return(1));
    std::string renderParam = "test";
    int32_t ipcFd = 0;
    int32_t sharedFd = 0;
    pid_t renderPid = 0;
    int32_t crashFd = 0;
    std::string processtype = "gpu-process";
    int result = g_adapter->StartChildProcess(renderParam, ipcFd, sharedFd, crashFd, renderPid, processtype);
    EXPECT_NE(RESULT_OK, result);
}

/**
 * @tc.name: NWebAafwkAdapter_StartChildProcess_002.
 * @tc.desc: Test the StartChildProcess Exception scenarios.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_StartChildProcess_002, TestSize.Level1)
{
    MockAppMgrClient *mock = new MockAppMgrClient();
    g_adapter->appMgrClient_.reset((AppMgrClient *)mock);
    EXPECT_CALL(*mock, StartRenderProcess(::testing::_, ::testing::_, ::testing::_,
                                          ::testing::_, ::testing::_, ::testing::_))
        .Times(1)
        .WillRepeatedly(::testing::Return(0));
    std::string renderParam = "test";
    int32_t ipcFd = 0;
    int32_t sharedFd = 0;
    pid_t renderPid = 0;
    int32_t crashFd = 0;
    std::string processtype = "gpu-process";
    int result = g_adapter->StartChildProcess(renderParam, ipcFd, sharedFd, crashFd, renderPid, processtype);
    EXPECT_EQ(RESULT_OK, result);
}

/**
 * @tc.name: NWebAafwkAdapter_StartChildProcess_003.
 * @tc.desc: Test the StartChildProcess Exception scenarios.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_StartChildProcess_003, TestSize.Level1)
{
    MockAppMgrClient *mock = new MockAppMgrClient();
    g_adapter->appMgrClient_.reset((AppMgrClient *)mock);
    EXPECT_CALL(*mock, StartRenderProcess(::testing::_, ::testing::_, ::testing::_,
                                          ::testing::_, ::testing::_, ::testing::_))
        .Times(10)
        .WillRepeatedly(::testing::Return(8454244));
    std::string renderParam = "test";
    int32_t ipcFd = 0;
    int32_t sharedFd = 0;
    pid_t renderPid = 0;
    int32_t crashFd = 0;
    std::string processtype = "gpu-process";
    int result = g_adapter->StartChildProcess(renderParam, ipcFd, sharedFd, crashFd, renderPid, processtype);
    EXPECT_NE(RESULT_OK, result);
}

/**
 * @tc.name: NWebAafwkAdapter_StartChildProcess_004.
 * @tc.desc: In this scence StartChildProcess will be fail.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_StartChildProcess_004, TestSize.Level1)
{
    g_adapter->SaveBrowserConnect(nullptr);
    auto adapter = std::make_shared<AafwkBrowserHostAdapterImpl>();
    g_adapter->SaveBrowserConnect(adapter);
    g_adapter->appMgrClient_ = nullptr;
    std::string renderParam = "test";
    int32_t ipcFd = 0;
    int32_t sharedFd = 0;
    pid_t renderPid = 0;
    int32_t crashFd = 0;
    std::string processtype = "gpu-process";
    int result = g_adapter->StartChildProcess(renderParam, ipcFd, sharedFd, crashFd, renderPid, processtype);
    EXPECT_NE(RESULT_OK, result);
    g_adapter->SaveBrowserConnect(adapter);
}

/**
 * @tc.name: NWebAafwkAdapter_IsRenderProcessByUid_001.
 * @tc.desc: Test IsRenderProcessByUid interface (cover valid/invalid UID, boundary value, appMgrClient_ null/valid scenarios).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_IsRenderProcessByUid_001, TestSize.Level1)
{
    g_adapter->appMgrClient_ = nullptr;
    int validRenderUid = 100 * BASE_USER_RANGE_FOR_NWEB + 105000;
    int invalidRenderUid = 100 * BASE_USER_RANGE_FOR_NWEB + 99999;
    int boundaryStartUid = 100 * BASE_USER_RANGE_FOR_NWEB + START_ID_FOR_RENDER_PROCESS_ISOLATION;
    int boundaryEndUid = 100 * BASE_USER_RANGE_FOR_NWEB + END_ID_FOR_RENDER_PROCESS_ISOLATION;
    int boundaryOverUid = 100 * BASE_USER_RANGE_FOR_NWEB + (END_ID_FOR_RENDER_PROCESS_ISOLATION + 1);
    int zeroUid = 0;
    EXPECT_TRUE(g_adapter->IsRenderProcessByUid(validRenderUid));
    EXPECT_FALSE(g_adapter->IsRenderProcessByUid(invalidRenderUid));
    EXPECT_TRUE(g_adapter->IsRenderProcessByUid(boundaryStartUid));
    EXPECT_TRUE(g_adapter->IsRenderProcessByUid(boundaryEndUid));
    EXPECT_FALSE(g_adapter->IsRenderProcessByUid(boundaryOverUid));
    EXPECT_FALSE(g_adapter->IsRenderProcessByUid(zeroUid));
    MockAppMgrClient *mock = new MockAppMgrClient();
    g_adapter->appMgrClient_.reset((AppMgrClient *)mock);
    EXPECT_TRUE(g_adapter->IsRenderProcessByUid(validRenderUid));
    EXPECT_FALSE(g_adapter->IsRenderProcessByUid(invalidRenderUid));
    EXPECT_TRUE(g_adapter->IsRenderProcessByUid(boundaryStartUid));
    EXPECT_TRUE(g_adapter->IsRenderProcessByUid(boundaryEndUid));
    EXPECT_FALSE(g_adapter->IsRenderProcessByUid(boundaryOverUid));
    EXPECT_FALSE(g_adapter->IsRenderProcessByUid(zeroUid));
}

/**
 * @tc.name: NWebAafwkAdapter_QueryRenderSurface_WriteInterfaceTokenFail_001.
 * @tc.desc: Test QueryRenderSurface when WriteInterfaceToken fails.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_QueryRenderSurface_WriteInterfaceTokenFail_001, TestSize.Level1)
{
    sptr<MockIRemoteObject> mockImpl = new MockIRemoteObject();
    auto mockClient = new BrowserClient(mockImpl);
    ASSERT_NE(mockClient, nullptr);
    
    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
    
    EXPECT_CALL(*mockImpl, SendRequest(_, _, _, _))
        .WillOnce([](uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) {
            return NWEB_ERROR;
        });
    
    auto result = mockClient->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    delete mockClient;
}

/**
 * @tc.name: NWebAafwkAdapter_HandleQueryRenderSurface_WriteRemoteObjectFail_005.
 * @tc.desc: Test HandleQueryRenderSurface when WriteRemoteObject fails.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_HandleQueryRenderSurface_WriteRemoteObjectFail_005, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);
    
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt32(1);
    
    int result = host->HandleQueryRenderSurface(data, reply);
    EXPECT_NE(result, 0);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_NodeIdPresent_009.
 * @tc.desc: Test QueryRenderSurface when nodeId is present in surface UserData.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_NodeIdPresent_009, TestSize.Level1)
{
    class MockBrowserHostAdapterWithNodeId : public AafwkBrowserHostAdapter {
    public:
        void* GetSurfaceFromKernel(int32_t surface_id) override {
            auto cSurface = IConsumerSurface::Create("test_with_nodeid");
            auto producer = cSurface->GetProducer();
            auto pSurface = Surface::CreateSurfaceAsProducer(producer);
            OHNativeWindow* window = ::CreateNativeWindowFromSurface(&pSurface);
            if (window && window->surface) {
                window->surface->SetUserData("delegate_node_id", std::to_string(TEST_DELEGATE_NODE_ID));
            }
            return window;
        }
        void DestroySurfaceFromKernel(int32_t surface_id) override {}
        void* GetSurfaceFromKernelWithRef(int32_t surface_id) override {
            return GetSurfaceFromKernel(surface_id);
        }
    };
    
    auto mockHostAdapter = std::make_shared<MockBrowserHostAdapterWithNodeId>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);
    
    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
    
    auto result = host->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_NE(result.first, nullptr);
    EXPECT_EQ(nodeId, TEST_DELEGATE_NODE_ID);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_RSHandlePresent_010.
 * @tc.desc: Test QueryRenderSurface when RSHandle is present in surface UserData.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_RSHandlePresent_010, TestSize.Level1)
{
    sptr<MockIRemoteObject> mockRSHandle = new MockIRemoteObject();
    
    class MockBrowserHostAdapterWithRSHandle : public AafwkBrowserHostAdapter {
    public:
        sptr<IRemoteObject> rsHandle_;
        MockBrowserHostAdapterWithRSHandle(sptr<IRemoteObject> handle) : rsHandle_(handle) {}
        
        void* GetSurfaceFromKernel(int32_t surface_id) override {
            auto cSurface = IConsumerSurface::Create("test_with_rshandle");
            auto producer = cSurface->GetProducer();
            auto pSurface = Surface::CreateSurfaceAsProducer(producer);
            OHNativeWindow* window = ::CreateNativeWindowFromSurface(&pSurface);
            if (window && window->surface) {
                window->surface->SetUserData("delegate_node_id", std::to_string(TEST_DELEGATE_NODE_ID));
                uint64_t handle = reinterpret_cast<uint64_t>(rsHandle_.GetRefPtr());
                window->surface->SetUserData("delegate_connect_to_render", std::to_string(handle));
            }
            return window;
        }
        void DestroySurfaceFromKernel(int32_t surface_id) override {}
        void* GetSurfaceFromKernelWithRef(int32_t surface_id) override {
            return GetSurfaceFromKernel(surface_id);
        }
    };
    
    auto mockHostAdapter = std::make_shared<MockBrowserHostAdapterWithRSHandle>(mockRSHandle);
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);
    
    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
    
    auto result = host->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_NE(result.first, nullptr);
    EXPECT_NE(result.second, nullptr);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_RSHandleZero_011.
 * @tc.desc: Test QueryRenderSurface when RSHandle value is 0.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_RSHandleZero_011, TestSize.Level1)
{
    class MockBrowserHostAdapterWithZeroRSHandle : public AafwkBrowserHostAdapter {
    public:
        void* GetSurfaceFromKernel(int32_t surface_id) override {
            auto cSurface = IConsumerSurface::Create("test_with_zero_rshandle");
            auto producer = cSurface->GetProducer();
            auto pSurface = Surface::CreateSurfaceAsProducer(producer);
            OHNativeWindow* window = ::CreateNativeWindowFromSurface(&pSurface);
            if (window && window->surface) {
                window->surface->SetUserData("delegate_node_id", std::to_string(TEST_DELEGATE_NODE_ID));
                window->surface->SetUserData("delegate_connect_to_render", "0");
            }
            return window;
        }
        void DestroySurfaceFromKernel(int32_t surface_id) override {}
        void* GetSurfaceFromKernelWithRef(int32_t surface_id) override {
            return GetSurfaceFromKernel(surface_id);
        }
    };
    
    auto mockHostAdapter = std::make_shared<MockBrowserHostAdapterWithZeroRSHandle>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);
    
    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
    
    auto result = host->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_NE(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_ProducerNull_012.
 * @tc.desc: Test QueryRenderSurface when surface producer is nullptr.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_ProducerNull_012, TestSize.Level1)
{
    class MockBrowserHostAdapterNoProducer : public AafwkBrowserHostAdapter {
    public:
        void* GetSurfaceFromKernel(int32_t surface_id) override {
            OHNativeWindow* window = new OHNativeWindow();
            window->surface = nullptr;
            return window;
        }
        void DestroySurfaceFromKernel(int32_t surface_id) override {}
        void* GetSurfaceFromKernelWithRef(int32_t surface_id) override {
            return GetSurfaceFromKernel(surface_id);
        }
    };
    
    auto mockHostAdapter = std::make_shared<MockBrowserHostAdapterNoProducer>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);
    
    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
    
    auto result = host->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_WindowNull_013.
 * @tc.desc: Test QueryRenderSurface when GetSurfaceFromKernelWithRef returns nullptr.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_WindowNull_013, TestSize.Level1)
{
    class MockBrowserHostAdapterWindowNull : public AafwkBrowserHostAdapter {
    public:
        void* GetSurfaceFromKernel(int32_t surface_id) override { return nullptr; }
        void DestroySurfaceFromKernel(int32_t surface_id) override {}
        void* GetSurfaceFromKernelWithRef(int32_t surface_id) override { return nullptr; }
    };
    
    auto mockHostAdapter = std::make_shared<MockBrowserHostAdapterWindowNull>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);
    
    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
    
    auto result = host->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_NodeIdEmpty_014.
 * @tc.desc: Test QueryRenderSurface when delegate_node_id UserData is empty string.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_NodeIdEmpty_014, TestSize.Level1)
{
    class MockBrowserHostAdapterNodeIdEmpty : public AafwkBrowserHostAdapter {
    public:
        void* GetSurfaceFromKernel(int32_t surface_id) override {
            auto cSurface = IConsumerSurface::Create("test_nodeid_empty");
            auto producer = cSurface->GetProducer();
            auto pSurface = Surface::CreateSurfaceAsProducer(producer);
            OHNativeWindow* window = ::CreateNativeWindowFromSurface(&pSurface);
            if (window && window->surface) {
                window->surface->SetUserData("delegate_node_id", "");
            }
            return window;
        }
        void DestroySurfaceFromKernel(int32_t surface_id) override {}
        void* GetSurfaceFromKernelWithRef(int32_t surface_id) override {
            return GetSurfaceFromKernel(surface_id);
        }
    };
    
    auto mockHostAdapter = std::make_shared<MockBrowserHostAdapterNodeIdEmpty>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);
    
    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
    
    auto result = host->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_NE(result.first, nullptr);
    EXPECT_EQ(nodeId, 0);
    EXPECT_EQ(result.second, nullptr);
    delete host;
}

/**
 * @tc.name: QueryRenderSurface_ReadNodeIdFail_020.
 * @tc.desc: Test BrowserClient::QueryRenderSurface when reply has no uint64 nodeId.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_QueryRenderSurface_ReadNodeIdFail_020, TestSize.Level1)
{
    sptr<MockIRemoteObject> mockImpl = new MockIRemoteObject();
    auto mockClient = new BrowserClient(mockImpl);
    ASSERT_NE(mockClient, nullptr);
 
    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
 
    sptr<IRemoteObject> realStub = new IPCObjectStub(u"test_stub");
    EXPECT_CALL(*mockImpl, SendRequest(_, _, _, _))
        .WillOnce([realStub](uint32_t, MessageParcel &data, MessageParcel &reply, MessageOption &) {
            reply.WriteRemoteObject(realStub);
            return NO_ERROR;
        });
 
    auto result = mockClient->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_NE(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
    delete mockClient;
}
 
/**
 * @tc.name: QueryRenderSurface_RSHandleMapEmplace_021.
 * @tc.desc: Test AafwkBrowserClientAdapterImpl::QueryRenderSurface when rsHandleObj is not nullptr,
 *           covering rsHandleMap_.emplace branch.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, QueryRenderSurface_RSHandleMapEmplace_021, TestSize.Level1)
{
    auto& clientAdapter = AafwkBrowserClientAdapterImpl::GetInstance();
 
    sptr<MockIRemoteObject> mockRSHandle = new MockIRemoteObject();
    auto cSurface = IConsumerSurface::Create("test_rshandle_emplace");
    sptr<IRemoteObject> surfaceObj = cSurface->GetProducer()->AsObject();
 
    sptr<MockIBrowser> mockBrowser = new MockIBrowser();
    clientAdapter.browserHost_ = mockBrowser;
 
    int32_t surfaceId = 100;
    EXPECT_CALL(*mockBrowser, QueryRenderSurface(_, _))
        .WillOnce(::testing::Return(QuerySurfaceResult(surfaceObj, mockRSHandle)));
 
    // Clear any existing rsHandleMap_ entry for this surfaceId
    clientAdapter.rsHandleMap_.erase(surfaceId);
 
    auto result = clientAdapter.QueryRenderSurface(surfaceId);
    EXPECT_NE(result, nullptr);
 
    // Verify rsHandleMap_ contains the entry for this surfaceId
    auto it = clientAdapter.rsHandleMap_.find(surfaceId);
    EXPECT_NE(it, clientAdapter.rsHandleMap_.end());
    EXPECT_EQ(it->second.GetRefPtr(), mockRSHandle.GetRefPtr());
 
    // Clean up: remove from window_map_ and rsHandleMap_
    clientAdapter.window_map_.erase(surfaceId);
    clientAdapter.rsHandleMap_.erase(surfaceId);
    clientAdapter.browserHost_ = nullptr;
}
 
/**
 * @tc.name: BrowserHostImpl_QueryRenderSurface_WithRefFalse_022.
 * @tc.desc: Test AafwkBrowserHostImpl::QueryRenderSurface when GetSurfaceFromKernelWithRef
 *           fails (ArkWebGetErrno != RESULT_OK), falling back to GetSurfaceFromKernel,
 *           covering the withRef=false path where OH_NativeWindow_NativeObjectUnreference
 *           is NOT called.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, BrowserHostImpl_QueryRenderSurface_WithRefFalse_022, TestSize.Level1)
{
    class MockBrowserHostAdapterWithRefFail : public AafwkBrowserHostAdapter {
    public:
        void* GetSurfaceFromKernel(int32_t surface_id) override {
            auto cSurface = IConsumerSurface::Create("test_withref_false_fallback");
            auto producer = cSurface->GetProducer();
            auto pSurface = Surface::CreateSurfaceAsProducer(producer);
            OHNativeWindow* window = ::CreateNativeWindowFromSurface(&pSurface);
            if (window && window->surface) {
                window->surface->SetUserData("delegate_node_id", std::to_string(TEST_DELEGATE_NODE_ID));
            }
            return window;
        }
        void DestroySurfaceFromKernel(int32_t surface_id) override {}
        void* GetSurfaceFromKernelWithRef(int32_t surface_id) override {
            ArkWebSetErrno(RESULT_NOT_IMPL);
            return nullptr;
        }
    };
 
    auto mockHostAdapter = std::make_shared<MockBrowserHostAdapterWithRefFail>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);
 
    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
 
    auto result = host->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_NE(result.first, nullptr);
    EXPECT_EQ(nodeId, TEST_DELEGATE_NODE_ID);
 
    delete host;
}
 
/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_NodeIdInvalid_023.
 * @tc.desc: Test QueryRenderSurface when delegate_node_id UserData is non-empty but
 *           not a valid uint64, covering parseUint64 failure path and nodeId reset to 0.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, BrowserHostImpl_QueryRenderSurface_NodeIdInvalid_023, TestSize.Level1)
{
    class MockBrowserHostAdapterNodeIdInvalid : public AafwkBrowserHostAdapter {
    public:
        void* GetSurfaceFromKernel(int32_t surface_id) override {
            auto cSurface = IConsumerSurface::Create("test_nodeid_invalid");
            auto producer = cSurface->GetProducer();
            auto pSurface = Surface::CreateSurfaceAsProducer(producer);
            OHNativeWindow* window = ::CreateNativeWindowFromSurface(&pSurface);
            if (window && window->surface) {
                window->surface->SetUserData("delegate_node_id", "not_a_number");
            }
            return window;
        }
        void DestroySurfaceFromKernel(int32_t surface_id) override {}
        void* GetSurfaceFromKernelWithRef(int32_t surface_id) override {
            return GetSurfaceFromKernel(surface_id);
        }
    };
 
    auto mockHostAdapter = std::make_shared<MockBrowserHostAdapterNodeIdInvalid>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);
 
    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
 
    auto result = host->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_NE(result.first, nullptr);
    EXPECT_EQ(nodeId, 0);
 
    delete host;
}
 
/**
 * @tc.name: BrowserHostImpl_QueryRenderSurface_ProducerNullNotNullSurface_024.
 * @tc.desc: Test QueryRenderSurface when surface is not null but GetProducer() returns nullptr,
 *           covering the "Surface producer is null" warning path.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, BrowserHostImpl_QueryRenderSurface_ProducerNullNotNullSurface_024, TestSize.Level1)
{
    class MockBrowserHostAdapterSurfaceNoProducer : public AafwkBrowserHostAdapter {
    public:
        void* GetSurfaceFromKernel(int32_t surface_id) override {
            OHNativeWindow* window = new OHNativeWindow();
            auto cSurface = IConsumerSurface::Create("test_no_producer");
            auto producer = cSurface->GetProducer();
            auto pSurface = Surface::CreateSurfaceAsProducer(producer);
            window->surface = pSurface;
            if (window->surface) {
                auto* prodSurface = static_cast<ProducerSurface*>(window->surface.GetRefPtr());
                if (prodSurface) {
                    prodSurface->producer_ = nullptr;
                }
            }
            return window;
        }
        void DestroySurfaceFromKernel(int32_t surface_id) override {}
        void* GetSurfaceFromKernelWithRef(int32_t surface_id) override {
            return GetSurfaceFromKernel(surface_id);
        }
    };
 
    auto mockHostAdapter = std::make_shared<MockBrowserHostAdapterSurfaceNoProducer>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);
 
    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
 
    auto result = host->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_EQ(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
 
    delete host;
}
 
/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_RSHandleZero_025.
 * @tc.desc: Test QueryRenderSurface when delegate_connect_to_render is "0",
 *           parseUint64 succeeds but rawHandle is 0, covering the else branch
 *           where rsHandle remains nullptr.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_RSHandleZero_025, TestSize.Level1)
{
    class MockBrowserHostAdapterRSHandleZero : public AafwkBrowserHostAdapter {
    public:
        void* GetSurfaceFromKernel(int32_t surface_id) override {
            auto cSurface = IConsumerSurface::Create("test_rshandle_zero");
            auto producer = cSurface->GetProducer();
            auto pSurface = Surface::CreateSurfaceAsProducer(producer);
            OHNativeWindow* window = ::CreateNativeWindowFromSurface(&pSurface);
            if (window && window->surface) {
                window->surface->SetUserData("delegate_node_id", std::to_string(TEST_DELEGATE_NODE_ID));
                window->surface->SetUserData("delegate_connect_to_render", "0");
            }
            return window;
        }
        void DestroySurfaceFromKernel(int32_t surface_id) override {}
        void* GetSurfaceFromKernelWithRef(int32_t surface_id) override {
            return GetSurfaceFromKernel(surface_id);
        }
    };
 
    auto mockHostAdapter = std::make_shared<MockBrowserHostAdapterRSHandleZero>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);
 
    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
 
    auto result = host->QueryRenderSurface(surfaceId, nodeId);
    // parseUint64("0") succeeds but rawHandle == 0 -> rsHandle stays nullptr
    EXPECT_NE(result.first, nullptr);
    EXPECT_EQ(result.second, nullptr);
 
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserClient_UpdateDelegateContainerNode_NullRemote_001.
 * @tc.desc: Test BrowserClient::UpdateDelegateContainerNode when Remote() returns nullptr.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserClient_UpdateDelegateContainerNode_NullRemote_001,
    TestSize.Level1)
{
    sptr<IRemoteObject> impl;
    auto client = new BrowserClient(impl);
    ASSERT_NE(client, nullptr);
    uint64_t parentNodeId = 100;
    bool isAddNode = true;
    // surfaceNode is nullptr, should write hasSurfaceNode=false then return early (Remote is null)
    client->UpdateDelegateContainerNode(parentNodeId, nullptr, isAddNode);
    EXPECT_NE(client, nullptr);
    delete client;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserClient_UpdateDelegateContainerNode_SendRequestFail_002.
 * @tc.desc: Test BrowserClient::UpdateDelegateContainerNode when SendRequest fails.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserClient_UpdateDelegateContainerNode_SendRequestFail_002,
    TestSize.Level1)
{
    sptr<MockIRemoteObject> mockImpl = new MockIRemoteObject();
    auto mockClient = new BrowserClient(mockImpl);
    ASSERT_NE(mockClient, nullptr);
    uint64_t parentNodeId = 100;
    bool isAddNode = true;
    EXPECT_CALL(*mockImpl, SendRequest(_, _, _, _)).WillOnce(Return(NWEB_ERROR));
    mockClient->UpdateDelegateContainerNode(parentNodeId, nullptr, isAddNode);
    EXPECT_NE(mockClient, nullptr);
    delete mockClient;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserClient_UpdateDelegateContainerNode_Success_003.
 * @tc.desc: Test BrowserClient::UpdateDelegateContainerNode when SendRequest succeeds with surfaceNode=nullptr.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserClient_UpdateDelegateContainerNode_Success_003, TestSize.Level1)
{
    sptr<MockIRemoteObject> mockImpl = new MockIRemoteObject();
    auto mockClient = new BrowserClient(mockImpl);
    ASSERT_NE(mockClient, nullptr);
    uint64_t parentNodeId = 200;
    bool isAddNode = false;
    EXPECT_CALL(*mockImpl, SendRequest(_, _, _, _))
        .WillOnce([](uint32_t, MessageParcel &, MessageParcel &, MessageOption &) {
            return NO_ERROR;
        });
    mockClient->UpdateDelegateContainerNode(parentNodeId, nullptr, isAddNode);
    EXPECT_NE(mockClient, nullptr);
    delete mockClient;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserClient_UpdateDelegateContainerNode_WithSurfaceNode_004.
 * @tc.desc: Test BrowserClient::UpdateDelegateContainerNode when surfaceNode is non-null,
 *           covering the Marshalling branch (hasSurfaceNode=true).
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserClient_UpdateDelegateContainerNode_WithSurfaceNode_004,
    TestSize.Level1)
{
    sptr<MockIRemoteObject> mockImpl = new MockIRemoteObject();
    auto mockClient = new BrowserClient(mockImpl);
    ASSERT_NE(mockClient, nullptr);
    uint64_t parentNodeId = 300;
    bool isAddNode = true;
    OHOS::Rosen::RSSurfaceNodeConfig config;
    config.SurfaceNodeName = "delegate_test_node";
    auto surfaceNode = OHOS::Rosen::RSSurfaceNode::Create(config, false);
    ASSERT_NE(surfaceNode, nullptr);
    EXPECT_CALL(*mockImpl, SendRequest(_, _, _, _))
        .WillOnce([](uint32_t, MessageParcel &, MessageParcel &, MessageOption &) {
            return NO_ERROR;
        });
    mockClient->UpdateDelegateContainerNode(parentNodeId, surfaceNode, isAddNode);
    EXPECT_NE(mockClient, nullptr);
    delete mockClient;
}

/**
 * @tc.name: NWebAafwkAdapter_UpdateDelegateContainerNode_NullBrowserHost_005.
 * @tc.desc: Test AafwkBrowserClientAdapterImpl::UpdateDelegateContainerNode when browserHost_ is nullptr.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_UpdateDelegateContainerNode_NullBrowserHost_005, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserClientAdapterImpl> clientAdapter = std::make_shared<AafwkBrowserClientAdapterImpl>();
    ASSERT_NE(clientAdapter, nullptr);
    clientAdapter->GetInstance().browserHost_ = nullptr;
    uint64_t parentNodeId = 100;
    bool isAddNode = true;
    // Should early-return without crash
    clientAdapter->UpdateDelegateContainerNode(parentNodeId, nullptr, isAddNode);
    EXPECT_NE(clientAdapter, nullptr);
}

/**
 * @tc.name: NWebAafwkAdapter_UpdateDelegateContainerNode_WithMockBrowser_006.
 * @tc.desc: Test AafwkBrowserClientAdapterImpl::UpdateDelegateContainerNode with mock browserHost_.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_UpdateDelegateContainerNode_WithMockBrowser_006, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserClientAdapterImpl> clientAdapter = std::make_shared<AafwkBrowserClientAdapterImpl>();
    ASSERT_NE(clientAdapter, nullptr);
    sptr<MockIBrowser> mockBrowser = new MockIBrowser();
    clientAdapter->GetInstance().browserHost_ = mockBrowser;
    uint64_t parentNodeId = 100;
    bool isAddNode = true;
    EXPECT_CALL(*mockBrowser, UpdateDelegateContainerNode(parentNodeId, ::testing::_, isAddNode)).Times(1);
    clientAdapter->UpdateDelegateContainerNode(parentNodeId, nullptr, isAddNode);
    EXPECT_NE(clientAdapter, nullptr);
    clientAdapter->GetInstance().browserHost_ = nullptr;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHost_HandleUpdateDelegateContainerNode_NoSurfaceNode_007.
 * @tc.desc: Test BrowserHost::HandleUpdateDelegateContainerNode with hasSurfaceNode=false.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHost_HandleUpdateDelegateContainerNode_NoSurfaceNode_007,
    TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);

    MessageParcel data;
    MessageParcel reply;
    uint64_t parentNodeId = 500;
    bool isAddNode = true;
    bool hasSurfaceNode = false;
    data.WriteUint64(parentNodeId);
    data.WriteBool(isAddNode);
    data.WriteBool(hasSurfaceNode);

    int result = host->HandleUpdateDelegateContainerNode(data, reply);
    EXPECT_EQ(result, 0);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHost_HandleUpdateDelegateContainerNode_WithSurfaceNode_008.
 * @tc.desc: Test BrowserHost::HandleUpdateDelegateContainerNode with hasSurfaceNode=true,
 *           exercising the Unmarshalling path.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHost_HandleUpdateDelegateContainerNode_WithSurfaceNode_008,
    TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);

    MessageParcel data;
    MessageParcel reply;
    uint64_t parentNodeId = 600;
    bool isAddNode = false;
    bool hasSurfaceNode = true;
    // Write a dummy surfaceNode parcel (Unmarshalling may return nullptr in test env)
    OHOS::Rosen::RSSurfaceNodeConfig config;
    config.SurfaceNodeName = "handle_test_node";
    auto surfaceNode = OHOS::Rosen::RSSurfaceNode::Create(config, false);
    data.WriteUint64(parentNodeId);
    data.WriteBool(isAddNode);
    data.WriteBool(hasSurfaceNode);
    if (surfaceNode) {
        surfaceNode->Marshalling(data);
    }

    int result = host->HandleUpdateDelegateContainerNode(data, reply);
    EXPECT_EQ(result, 0);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHost_OnRemoteRequest_UpdateDelegateContainerNode_009.
 * @tc.desc: Test BrowserHost::OnRemoteRequest with code 6 (UPDATE_DELEGATE_CONTAINER_NODE).
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHost_OnRemoteRequest_UpdateDelegateContainerNode_009,
    TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);

    uint32_t code = static_cast<uint32_t>(IBrowser::Message::UPDATE_DELEGATE_CONTAINER_NODE);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(BrowserHost::GetDescriptor());
    data.WriteUint64(700);
    data.WriteBool(true);
    data.WriteBool(false); // hasSurfaceNode=false

    int result = host->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(result, 0);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_UpdateDelegateContainerNode_NotInMap_010.
 * @tc.desc: Test AafwkBrowserHostImpl::UpdateDelegateContainerNode when parentNodeId
 *           is not in rsUIContextMap_ (rsUIContext stays nullptr).
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_UpdateDelegateContainerNode_NotInMap_010,
    TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);

    // rsUIContextMap_ is empty, rsUIContext will be nullptr
    // UpdateDelegateContainerNodeOnClient will early-return since rsUIContext is nullptr
    host->UpdateDelegateContainerNode(999, nullptr, true);
    EXPECT_NE(host, nullptr);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_UpdateDelegateContainerNode_InMap_011.
 * @tc.desc: Test AafwkBrowserHostImpl::UpdateDelegateContainerNode when parentNodeId
 *           is in rsUIContextMap_ (rsUIContext is nullptr from map).
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_UpdateDelegateContainerNode_InMap_011, TestSize.Level1)
{
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);

    // Pre-populate rsUIContextMap_ with a nullptr entry
    uint64_t parentNodeId = 800;
    host->rsUIContextMap_[parentNodeId] = nullptr;
    // rsUIContext is nullptr from map, surfaceNode is nullptr
    // UpdateDelegateContainerNodeOnClient -> RemoveDelegateContainerNodeOnClient will early-return
    host->UpdateDelegateContainerNode(parentNodeId, nullptr, false);
    EXPECT_NE(host, nullptr);
    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_ContextTokenEmpty_012.
 * @tc.desc: Test QueryRenderSurface when delegate_context_token is empty,
 *           rsUIContext stays nullptr but rsUIContextMap_ and surfaceIdToNodeId_ are populated.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_ContextTokenEmpty_012,
    TestSize.Level1)
{
    class MockBrowserHostAdapterTokenEmpty : public AafwkBrowserHostAdapter {
    public:
        void* GetSurfaceFromKernel(int32_t surface_id) override {
            auto cSurface = IConsumerSurface::Create("test_token_empty");
            auto producer = cSurface->GetProducer();
            auto pSurface = Surface::CreateSurfaceAsProducer(producer);
            OHNativeWindow* window = ::CreateNativeWindowFromSurface(&pSurface);
            if (window && window->surface) {
                window->surface->SetUserData("delegate_node_id", std::to_string(TEST_DELEGATE_NODE_ID));
                window->surface->SetUserData("delegate_context_token", "");
            }
            return window;
        }
        void DestroySurfaceFromKernel(int32_t surface_id) override {}
        void* GetSurfaceFromKernelWithRef(int32_t surface_id) override {
            return GetSurfaceFromKernel(surface_id);
        }
    };

    auto mockHostAdapter = std::make_shared<MockBrowserHostAdapterTokenEmpty>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);

    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
    auto result = host->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_NE(result.first, nullptr);
    EXPECT_EQ(nodeId, TEST_DELEGATE_NODE_ID);

    // Verify maps are populated
    EXPECT_EQ(host->surfaceIdToNodeId_.count(surfaceId), 1u);
    EXPECT_EQ(host->rsUIContextMap_.count(TEST_DELEGATE_NODE_ID), 1u);
    EXPECT_EQ(host->rsUIContextMap_[TEST_DELEGATE_NODE_ID], nullptr);

    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_ContextTokenZero_013.
 * @tc.desc: Test QueryRenderSurface when delegate_context_token is "0",
 *           parseUint64 succeeds but contextToken==0, rsUIContext stays nullptr.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_ContextTokenZero_013,
    TestSize.Level1)
{
    class MockBrowserHostAdapterTokenZero : public AafwkBrowserHostAdapter {
    public:
        void* GetSurfaceFromKernel(int32_t surface_id) override {
            auto cSurface = IConsumerSurface::Create("test_token_zero");
            auto producer = cSurface->GetProducer();
            auto pSurface = Surface::CreateSurfaceAsProducer(producer);
            OHNativeWindow* window = ::CreateNativeWindowFromSurface(&pSurface);
            if (window && window->surface) {
                window->surface->SetUserData("delegate_node_id", std::to_string(TEST_DELEGATE_NODE_ID));
                window->surface->SetUserData("delegate_context_token", "0");
            }
            return window;
        }
        void DestroySurfaceFromKernel(int32_t surface_id) override {}
        void* GetSurfaceFromKernelWithRef(int32_t surface_id) override {
            return GetSurfaceFromKernel(surface_id);
        }
    };

    auto mockHostAdapter = std::make_shared<MockBrowserHostAdapterTokenZero>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);

    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
    auto result = host->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_NE(result.first, nullptr);
    EXPECT_EQ(host->rsUIContextMap_[TEST_DELEGATE_NODE_ID], nullptr);

    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_ContextTokenInvalid_014.
 * @tc.desc: Test QueryRenderSurface when delegate_context_token is non-numeric,
 *           parseUint64 fails, rsUIContext stays nullptr.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_QueryRenderSurface_ContextTokenInvalid_014,
    TestSize.Level1)
{
    class MockBrowserHostAdapterTokenInvalid : public AafwkBrowserHostAdapter {
    public:
        void* GetSurfaceFromKernel(int32_t surface_id) override {
            auto cSurface = IConsumerSurface::Create("test_token_invalid");
            auto producer = cSurface->GetProducer();
            auto pSurface = Surface::CreateSurfaceAsProducer(producer);
            OHNativeWindow* window = ::CreateNativeWindowFromSurface(&pSurface);
            if (window && window->surface) {
                window->surface->SetUserData("delegate_node_id", std::to_string(TEST_DELEGATE_NODE_ID));
                window->surface->SetUserData("delegate_context_token", "not_a_number");
            }
            return window;
        }
        void DestroySurfaceFromKernel(int32_t surface_id) override {}
        void* GetSurfaceFromKernelWithRef(int32_t surface_id) override {
            return GetSurfaceFromKernel(surface_id);
        }
    };

    auto mockHostAdapter = std::make_shared<MockBrowserHostAdapterTokenInvalid>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);

    int32_t surfaceId = 1;
    uint64_t nodeId = 0;
    auto result = host->QueryRenderSurface(surfaceId, nodeId);
    EXPECT_NE(result.first, nullptr);
    EXPECT_EQ(host->rsUIContextMap_[TEST_DELEGATE_NODE_ID], nullptr);

    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_DestroyRenderSurface_MapCleanup_015.
 * @tc.desc: Test DestroyRenderSurface cleans up rsUIContextMap_ and surfaceIdToNodeId_
 *           when surfaceId exists in surfaceIdToNodeId_.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_DestroyRenderSurface_MapCleanup_015, TestSize.Level1)
{
    auto mockHostAdapter = std::make_shared<AafwkBrowserHostAdapterImpl>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);

    int32_t surfaceId = 42;
    uint64_t nodeId = 999;
    // Pre-populate maps
    host->surfaceIdToNodeId_[surfaceId] = nodeId;
    host->rsUIContextMap_[nodeId] = nullptr;

    // DestroyRenderSurface will clean up maps
    host->DestroyRenderSurface(surfaceId);

    // Verify maps are cleaned up
    EXPECT_EQ(host->surfaceIdToNodeId_.count(surfaceId), 0u);
    EXPECT_EQ(host->rsUIContextMap_.count(nodeId), 0u);

    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHostImpl_DestroyRenderSurface_NotInMap_016.
 * @tc.desc: Test DestroyRenderSurface when surfaceId is not in surfaceIdToNodeId_,
 *           should not crash and maps remain unchanged.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHostImpl_DestroyRenderSurface_NotInMap_016, TestSize.Level1)
{
    auto mockHostAdapter = std::make_shared<AafwkBrowserHostAdapterImpl>();
    auto host = new AafwkBrowserHostImpl(mockHostAdapter);
    ASSERT_NE(host, nullptr);

    int32_t surfaceId = 99;
    // surfaceIdToNodeId_ does not contain surfaceId
    host->DestroyRenderSurface(surfaceId);
    // No crash, maps remain empty
    EXPECT_EQ(host->surfaceIdToNodeId_.count(surfaceId), 0u);

    delete host;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserClient_RegisterGpuService_001.
 * @tc.desc: Test BrowserClient::RegisterGpuService with a null impl (Remote() is
 *           nullptr) and a null gpuService: early returns without SendRequest.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserClient_RegisterGpuService_001, TestSize.Level1)
{
    sptr<IRemoteObject> nullImpl;
    auto client = new BrowserClient(nullImpl);
    ASSERT_NE(client, nullptr);

    // Remote() is null and gpuService is null: both early-return paths
    sptr<IRemoteObject> gpuService = new OHOS::IPCObjectStub(u"test_gpu_service");
    ASSERT_NE(gpuService, nullptr);
    client->RegisterGpuService(gpuService);
    client->RegisterGpuService(nullptr);
    EXPECT_NE(client, nullptr);
    delete client;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserClient_RegisterGpuService_002.
 * @tc.desc: Test BrowserClient::RegisterGpuService with a valid remote: the
 *           REGISTER_GPU_SERVICE code is sent; a failed SendRequest only logs.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserClient_RegisterGpuService_002, TestSize.Level1)
{
    sptr<IRemoteObject> gpuService = new OHOS::IPCObjectStub(u"test_gpu_service_2");
    ASSERT_NE(gpuService, nullptr);

    // SendRequest fails
    sptr<MockIRemoteObject> mockImpl = new MockIRemoteObject();
    auto failClient = new BrowserClient(mockImpl);
    ASSERT_NE(failClient, nullptr);
    EXPECT_CALL(*mockImpl, SendRequest(
        static_cast<uint32_t>(IBrowser::Message::REGISTER_GPU_SERVICE), _, _, _))
        .WillOnce(Return(NWEB_ERROR));
    failClient->RegisterGpuService(gpuService);
    delete failClient;

    // SendRequest succeeds
    sptr<MockIRemoteObject> mockImpl2 = new MockIRemoteObject();
    auto okClient = new BrowserClient(mockImpl2);
    ASSERT_NE(okClient, nullptr);
    EXPECT_CALL(*mockImpl2, SendRequest(
        static_cast<uint32_t>(IBrowser::Message::REGISTER_GPU_SERVICE), _, _, _))
        .WillOnce(Return(RESULT_OK));
    okClient->RegisterGpuService(gpuService);
    delete okClient;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserClient_RegisterGpuService_003.
 * @tc.desc: Test BrowserClient::RegisterGpuService with a valid remote but a null
 *           gpuService: it returns early and no request is sent.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserClient_RegisterGpuService_003, TestSize.Level1)
{
    sptr<MockIRemoteObject> mockImpl = new MockIRemoteObject();
    ASSERT_NE(mockImpl, nullptr);
    EXPECT_CALL(*mockImpl, SendRequest(_, _, _, _)).Times(0);
    auto client = new BrowserClient(mockImpl);
    ASSERT_NE(client, nullptr);
    client->RegisterGpuService(nullptr);
    delete client;
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHost_HandleRegisterGpuService_001.
 * @tc.desc: Test BrowserHost::HandleRegisterGpuService: without a remote object the
 *           handler returns 0 early; with a remote object the gpu service is stored
 *           in WebGpuChannelRegistry.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHost_HandleRegisterGpuService_001, TestSize.Level1)
{
    WebGpuChannelRegistry::Instance().SetGpuService(nullptr);
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);

    MessageParcel data;
    MessageParcel reply;
    // No remote object written: ReadRemoteObject returns nullptr → early return 0
    int result = host->HandleRegisterGpuService(data, reply);
    EXPECT_EQ(result, RESULT_OK);
    EXPECT_EQ(WebGpuChannelRegistry::Instance().GetGpuService(), nullptr);

    // Valid remote object: the gpu service is registered
    sptr<IRemoteObject> gpuService = new OHOS::IPCObjectStub(u"test_gpu_service_host");
    ASSERT_NE(gpuService, nullptr);
    MessageParcel data2;
    ASSERT_TRUE(data2.WriteRemoteObject(gpuService));
    result = host->HandleRegisterGpuService(data2, reply);
    EXPECT_EQ(result, RESULT_OK);
    EXPECT_EQ(WebGpuChannelRegistry::Instance().GetGpuService().GetRefPtr(), gpuService.GetRefPtr());

    delete host;
    WebGpuChannelRegistry::Instance().SetGpuService(nullptr);
}

/**
 * @tc.name: NWebAafwkAdapter_BrowserHost_OnRemoteRequest_RegisterGpuService_001.
 * @tc.desc: Test BrowserHost::OnRemoteRequest with the REGISTER_GPU_SERVICE code:
 *           the gpu service remote is unmarshalled and registered.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_BrowserHost_OnRemoteRequest_RegisterGpuService_001, TestSize.Level1)
{
    WebGpuChannelRegistry::Instance().SetGpuService(nullptr);
    std::shared_ptr<AafwkBrowserHostAdapter> hostAdapter = nullptr;
    auto host = new AafwkBrowserHostImpl(hostAdapter);
    ASSERT_NE(host, nullptr);

    uint32_t code = static_cast<uint32_t>(IBrowser::Message::REGISTER_GPU_SERVICE);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(BrowserHost::GetDescriptor()));
    sptr<IRemoteObject> gpuService = new OHOS::IPCObjectStub(u"test_gpu_service_remote");
    ASSERT_NE(gpuService, nullptr);
    ASSERT_TRUE(data.WriteRemoteObject(gpuService));

    int result = host->OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(result, RESULT_OK);
    EXPECT_EQ(WebGpuChannelRegistry::Instance().GetGpuService().GetRefPtr(), gpuService.GetRefPtr());

    delete host;
    WebGpuChannelRegistry::Instance().SetGpuService(nullptr);
}

/**
 * @tc.name: NWebAafwkAdapter_GpuServiceHost_OnRemoteRequest_001.
 * @tc.desc: Test GpuServiceHost::OnRemoteRequest: a mismatched interface token is
 *           rejected with ERR_INVALID_STATE; an unknown code falls through to the
 *           IPCObjectStub default handling.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_GpuServiceHost_OnRemoteRequest_001, TestSize.Level1)
{
    GpuServiceHost gpuServiceHost;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;

    // Empty parcel: token mismatch
    uint32_t transferCode = static_cast<uint32_t>(IGpuService::Message::TRANSFER_RS_TRANSACTION);
    int result = gpuServiceHost.OnRemoteRequest(transferCode, data, reply, option);
    EXPECT_EQ(result, ERR_INVALID_STATE);

    // Wrong descriptor token
    MessageParcel wrongData;
    ASSERT_TRUE(wrongData.WriteInterfaceToken(BrowserHost::GetDescriptor()));
    result = gpuServiceHost.OnRemoteRequest(transferCode, wrongData, reply, option);
    EXPECT_EQ(result, ERR_INVALID_STATE);

    // Unknown code with the correct token falls through to IPCObjectStub
    MessageParcel unknownData;
    ASSERT_TRUE(unknownData.WriteInterfaceToken(GpuServiceHost::GetDescriptor()));
    uint32_t unknownCode = 999;
    result = gpuServiceHost.OnRemoteRequest(unknownCode, unknownData, reply, option);
    EXPECT_NE(result, ERR_NONE);
}

/**
 * @tc.name: NWebAafwkAdapter_GpuServiceHost_OnRemoteRequest_002.
 * @tc.desc: Test GpuServiceHost::OnRemoteRequest with TRANSFER_RS_TRANSACTION:
 *           an empty rsTransaction is acknowledged with ERR_NONE, and a parcel
 *           missing the payload is rejected.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_GpuServiceHost_OnRemoteRequest_002, TestSize.Level1)
{
    GpuServiceHost gpuServiceHost;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(IGpuService::Message::TRANSFER_RS_TRANSACTION);

    // Valid token + rosenWebId + empty transaction
    ASSERT_TRUE(data.WriteInterfaceToken(GpuServiceHost::GetDescriptor()));
    ASSERT_TRUE(data.WriteUint64(TEST_DELEGATE_NODE_ID));
    ASSERT_TRUE(data.WriteBool(false));
    int result = gpuServiceHost.OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(result, ERR_NONE);

    // Valid token but missing payload: rosenWebId read fails
    MessageParcel shortData;
    ASSERT_TRUE(shortData.WriteInterfaceToken(GpuServiceHost::GetDescriptor()));
    result = gpuServiceHost.OnRemoteRequest(code, shortData, reply, option);
    EXPECT_EQ(result, ERR_INVALID_STATE);

    // rosenWebId ok but transaction flag read fails
    MessageParcel flagData;
    ASSERT_TRUE(flagData.WriteInterfaceToken(GpuServiceHost::GetDescriptor()));
    ASSERT_TRUE(flagData.WriteUint64(TEST_DELEGATE_NODE_ID));
    result = gpuServiceHost.OnRemoteRequest(code, flagData, reply, option);
    EXPECT_EQ(result, ERR_INVALID_STATE);
}

/**
 * @tc.name: NWebAafwkAdapter_GpuServiceHost_OnRemoteRequest_003.
 * @tc.desc: Test GpuServiceHost::OnRemoteRequest with TRANSFER_RS_TRANSACTION and a
 *           marshalled RSTransaction: with no alive SurfaceTransaction bound to the
 *           rosenWebId the transaction is dropped with an error log and ERR_NONE.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_GpuServiceHost_OnRemoteRequest_003, TestSize.Level1)
{
    GpuServiceHost gpuServiceHost;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(IGpuService::Message::TRANSFER_RS_TRANSACTION);

    auto rsTransaction = std::make_shared<Rosen::RSTransaction>();
    ASSERT_NE(rsTransaction, nullptr);
    ASSERT_TRUE(data.WriteInterfaceToken(GpuServiceHost::GetDescriptor()));
    ASSERT_TRUE(data.WriteUint64(TEST_DELEGATE_NODE_ID));
    ASSERT_TRUE(data.WriteBool(true));
    ASSERT_TRUE(data.WriteParcelable(rsTransaction.get()));

    // No SurfaceTransaction registered under TEST_DELEGATE_NODE_ID
    int result = gpuServiceHost.OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(result, ERR_NONE);
}

/**
 * @tc.name: NWebAafwkAdapter_GpuServiceHost_OnRemoteRequest_004.
 * @tc.desc: Test GpuServiceHost::OnRemoteRequest with TRANSFER_RS_TRANSACTION and a
 *           marshalled RSTransaction bound to an alive SurfaceTransaction: the
 *           rotation transaction is stored in the SurfaceTransaction.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_GpuServiceHost_OnRemoteRequest_004, TestSize.Level1)
{
    // Build a producer surface carrying the delegate user data
    auto cSurface = IConsumerSurface::Create("gpu_service_host_test");
    ASSERT_NE(cSurface, nullptr);
    auto producer = cSurface->GetProducer();
    ASSERT_NE(producer, nullptr);
    auto pSurface = Surface::CreateSurfaceAsProducer(producer);
    ASSERT_NE(pSurface, nullptr);
    NativeWindow* window = new NativeWindow();
    ASSERT_NE(window, nullptr);
    window->surface = pSurface;
    sptr<IRemoteObject> rsHandle = new OHOS::IPCObjectStub(u"gpu_service_rs_handle");
    window->surface->SetUserData("delegate_connect_to_render",
        std::to_string(reinterpret_cast<uint64_t>(rsHandle.GetRefPtr())));
    window->surface->SetUserData("delegate_node_id", std::to_string(TEST_DELEGATE_NODE_ID));

    // Create and register the SurfaceTransaction under TEST_DELEGATE_NODE_ID
    auto* txn = SurfaceControlUtils::Transaction::CreateSurfaceTransaction(
        reinterpret_cast<OHNativeWindow*>(window));
    ASSERT_NE(txn, nullptr);
    auto* txnImpl = reinterpret_cast<SurfaceTransaction*>(txn);
    EXPECT_EQ(txnImpl->GetRosenWebId(), TEST_DELEGATE_NODE_ID);
    EXPECT_EQ(txnImpl->GetRotationTransaction(), nullptr);

    GpuServiceHost gpuServiceHost;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(IGpuService::Message::TRANSFER_RS_TRANSACTION);
    auto rsTransaction = std::make_shared<Rosen::RSTransaction>();
    ASSERT_NE(rsTransaction, nullptr);
    ASSERT_TRUE(data.WriteInterfaceToken(GpuServiceHost::GetDescriptor()));
    ASSERT_TRUE(data.WriteUint64(TEST_DELEGATE_NODE_ID));
    ASSERT_TRUE(data.WriteBool(true));
    ASSERT_TRUE(data.WriteParcelable(rsTransaction.get()));

    int result = gpuServiceHost.OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(result, ERR_NONE);
    // The rotation transaction was stored in the bound SurfaceTransaction
    EXPECT_NE(txnImpl->GetRotationTransaction(), nullptr);

    SurfaceControlUtils::Transaction::Delete(txn);
    delete window;
    SurfaceControl::SetConnectToRenderObject(nullptr);
}

/**
 * @tc.name: NWebAafwkAdapter_GpuServiceHost_OnRemoteRequest_005.
 * @tc.desc: Test GpuServiceHost::OnRemoteRequest with TRANSFER_RS_TRANSACTION where
 *           the parcel claims a transaction (flag=true) but the payload is missing:
 *           unmarshalling fails and the request is rejected with ERR_INVALID_STATE.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_GpuServiceHost_OnRemoteRequest_005, TestSize.Level1)
{
    GpuServiceHost gpuServiceHost;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    uint32_t code = static_cast<uint32_t>(IGpuService::Message::TRANSFER_RS_TRANSACTION);

    // Valid token + rosenWebId + flag, but no marshalled RSTransaction follows
    ASSERT_TRUE(data.WriteInterfaceToken(GpuServiceHost::GetDescriptor()));
    ASSERT_TRUE(data.WriteUint64(TEST_DELEGATE_NODE_ID));
    ASSERT_TRUE(data.WriteBool(true));
    int result = gpuServiceHost.OnRemoteRequest(code, data, reply, option);
    EXPECT_EQ(result, ERR_INVALID_STATE);
}

/**
 * @tc.name: NWebAafwkAdapter_SurfaceControl_Destructor_GpuProcess_001.
 * @tc.desc: Test destroying a root SurfaceControl created for the gpu process
 *           (inProcess=false): both creation and removal of the container node are
 *           forwarded to the browser host through AafwkBrowserClientAdapterImpl
 *           (isAddNode=true on creation, isAddNode=false on destruction).
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(NWebAafwkAdapterTest, NWebAafwkAdapter_SurfaceControl_Destructor_GpuProcess_001, TestSize.Level1)
{
    sptr<MockIBrowser> mockBrowser = new MockIBrowser();
    ASSERT_NE(mockBrowser, nullptr);
    AafwkBrowserClientAdapterImpl::GetInstance().browserHost_ = mockBrowser;

    auto& manager = OHOS::Rosen::RSUIContextManager::MutableInstance();
    manager.isMultiInstanceOpen_ = true;
    sptr<IRemoteObject> mockRemote = new OHOS::IPCObjectStub();
    auto uiContext = manager.CreateRSUIContext(mockRemote);
    ASSERT_NE(uiContext, nullptr);

    constexpr uint64_t rosenWebId = 4321;
    // Creation: the surface node is reported to the app side (isAddNode=true)
    EXPECT_CALL(*mockBrowser, UpdateDelegateContainerNode(rosenWebId, _, true));
    sptr<SurfaceControl> sc = SurfaceControl::CreateFromWindow(rosenWebId, "delegate_container", uiContext, false);
    ASSERT_NE(sc, nullptr);
    EXPECT_TRUE(sc->IsRootSurface());
    EXPECT_FALSE(sc->IsInProcess());

    // Destruction: the removal is forwarded with isAddNode=false
    EXPECT_CALL(*mockBrowser, UpdateDelegateContainerNode(rosenWebId, _, false));
    sc = nullptr;

    AafwkBrowserClientAdapterImpl::GetInstance().browserHost_ = nullptr;
    manager.isMultiInstanceOpen_ = false;
}

}
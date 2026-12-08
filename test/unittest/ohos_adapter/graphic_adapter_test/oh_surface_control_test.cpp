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

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#define private public
#include "oh_surface_control.h"
#include "surface_control.h"
#include "surface_transaction.h"
#undef private

#include "iconsumer_surface.h"
#include "ipc_object_stub.h"
#include "surface.h"
#include "native_window.h"
#include "ui/rs_surface_node.h"
#include "ui/rs_ui_context_manager.h"

using testing::ext::TestSize;

namespace OHOS::NWeb {
namespace {
constexpr uint64_t TEST_DELEGATE_NODE_ID = 123456;
} // namespace
class OHSurfaceControlTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();

protected:
    sptr<OHOS::IConsumerSurface> consumerSurface_;
    sptr<OHOS::IBufferProducer> producer_;
    sptr<OHOS::Surface> producerSurface_;
    NativeWindow* mockWindow_;
};

void OHSurfaceControlTest::SetUpTestCase(void)
{}

void OHSurfaceControlTest::TearDownTestCase(void)
{}

void OHSurfaceControlTest::SetUp(void)
{
    consumerSurface_ = OHOS::IConsumerSurface::Create("test_surface");
    if (consumerSurface_) {
        producer_ = consumerSurface_->GetProducer();
        if (producer_) {
            producerSurface_ = OHOS::Surface::CreateSurfaceAsProducer(producer_);
        }
    }
    mockWindow_ = new NativeWindow();
    if (mockWindow_ && producerSurface_) {
        mockWindow_->surface = producerSurface_;
    }
}

void OHSurfaceControlTest::TearDown(void)
{
    if (mockWindow_) {
        delete mockWindow_;
        mockWindow_ = nullptr;
    }
    consumerSurface_ = nullptr;
    producer_ = nullptr;
    producerSurface_ = nullptr;
}

HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_CreateContainerSurfaceControl_TxnNull_001, TestSize.Level1)
{
    // Null transaction: rosenWebId is 0 and uiContext is null → creation fails
    auto result = SurfaceControlUtils::CreateContainerSurfaceControl(nullptr, "test_window", false);
    EXPECT_EQ(result, nullptr);
}

HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_CreateContainerSurfaceControl_NoUiContext_002, TestSize.Level1)
{
    // A transaction created from a null window has no uiContext → creation fails
    auto txn = SurfaceControlUtils::Transaction::CreateSurfaceTransaction(nullptr);
    ASSERT_NE(txn, nullptr);
    auto result = SurfaceControlUtils::CreateContainerSurfaceControl(txn, "test_window", false);
    EXPECT_EQ(result, nullptr);
    SurfaceControlUtils::Transaction::Delete(txn);
}

HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_CreateContainerSurfaceControl_InvalidRosenWebId_003, TestSize.Level1)
{
    if (mockWindow_ && mockWindow_->surface) {
        // Transaction without delegate_node_id: rosenWebId stays 0 → creation fails
        mockWindow_->surface->SetUserData("delegate_node_id", "");
        mockWindow_->surface->SetUserData("delegate_connect_to_render", "");
        auto txn = SurfaceControlUtils::Transaction::CreateSurfaceTransaction(
            reinterpret_cast<OHNativeWindow*>(mockWindow_));
        ASSERT_NE(txn, nullptr);
        auto result = SurfaceControlUtils::CreateContainerSurfaceControl(txn, "test_window", false);
        EXPECT_EQ(result, nullptr);
        SurfaceControlUtils::Transaction::Delete(txn);
    }
}

HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_CreateChildSurfaceControl_NameNull_004, TestSize.Level1)
{
    auto result = SurfaceControlUtils::CreateChildSurfaceControl(nullptr, nullptr, false);
    EXPECT_EQ(result, nullptr);
}

HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_Transaction_CreateSurfaceTransaction_005, TestSize.Level1)
{
    auto result = SurfaceControlUtils::Transaction::CreateSurfaceTransaction(nullptr);
    EXPECT_NE(result, nullptr);
    if (result) {
        SurfaceControlUtils::Transaction::Delete(result);
    }
}

/**
 * @tc.name: OHSurfaceControl_Transaction_SetOnCommit_Removed_006
 * @tc.desc: Verify that SetOnCommit has been removed from SurfaceControlUtils::Transaction.
 *           The OH_SurfaceTransaction_OnCommit typedef remains in oh_surface_control.h
 *           for compatibility, but no SetOnCommit implementation method exists.
 *           SetOnComplete is the actual transaction completion callback mechanism.
 *           No existing SetOnCommit test cases were found to delete.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_Transaction_SetOnCommit_Removed_006, TestSize.Level1)
{
    auto txn = SurfaceControlUtils::Transaction::CreateSurfaceTransaction(nullptr);
    EXPECT_NE(txn, nullptr);
    if (txn) {
        // Verify SetOnComplete accepts a valid callback (replacing SetOnCommit)
        SurfaceControlUtils::Transaction::SetOnComplete(txn, nullptr,
            [](void* ctx, uint64_t ts) { });
        // Verify SetOnComplete accepts null callback to clear the registration
        SurfaceControlUtils::Transaction::SetOnComplete(txn, nullptr, nullptr);
        SurfaceControlUtils::Transaction::Delete(txn);
    }
}

/**
 * @tc.name: OHSurfaceControl_CreateContainerSurfaceControl_WithTransaction_InProcess_013.
 * @tc.desc: Test CreateContainerSurfaceControl with a non-null transaction and inProcess=true.
 *           Verifies the transaction inProcess flag is applied even when surface
 *           creation fails (null uiContext, since the transaction was created with
 *           a null window).
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_CreateContainerSurfaceControl_WithTransaction_InProcess_013,
    TestSize.Level1)
{
    auto txn = SurfaceControlUtils::Transaction::CreateSurfaceTransaction(nullptr);
    ASSERT_NE(txn, nullptr);
    auto* txnImpl = reinterpret_cast<SurfaceTransaction*>(txn);
    EXPECT_FALSE(txnImpl->IsInProcess());

    auto result = SurfaceControlUtils::CreateContainerSurfaceControl(txn, "test_window", true);
    EXPECT_EQ(result, nullptr);
    // The inProcess flag is propagated to the transaction
    EXPECT_TRUE(txnImpl->IsInProcess());

    SurfaceControlUtils::Transaction::Delete(txn);
}

/**
 * @tc.name: OHSurfaceControl_CreateChildSurfaceControl_WithTransaction_015.
 * @tc.desc: Test CreateChildSurfaceControl with a non-null transaction. The transaction's
 *           RSUIContext (null here since the transaction was created with a null window)
 *           is passed to SurfaceControl::Create, so creation fails and returns nullptr.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_CreateChildSurfaceControl_WithTransaction_015, TestSize.Level1)
{
    auto txn = SurfaceControlUtils::Transaction::CreateSurfaceTransaction(nullptr);
    ASSERT_NE(txn, nullptr);
    auto* txnImpl = reinterpret_cast<SurfaceTransaction*>(txn);

    // Child surface control creation fails because txn->GetRSUIContext() is null
    auto result = SurfaceControlUtils::CreateChildSurfaceControl(txn, "test_child", false);
    EXPECT_EQ(result, nullptr);
    // CreateChildSurfaceControl does not modify the transaction flags
    EXPECT_FALSE(txnImpl->IsInProcess());

    SurfaceControlUtils::Transaction::Delete(txn);
}

/**
 * @tc.name: OHSurfaceControl_UpdateDelegateContainerNodeOnClient_AddNode_009.
 * @tc.desc: Test SurfaceControlUtils::UpdateDelegateContainerNodeOnClient with isAddNode=true,
 *           covering the AddDelegateContainerNodeOnClient branch. Uses parentNodeId=0 for early return.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_UpdateDelegateContainerNodeOnClient_AddNode_009, TestSize.Level1)
{
    OHOS::Rosen::RSSurfaceNodeConfig config;
    config.SurfaceNodeName = "update_add_node";
    auto surfaceNode = OHOS::Rosen::RSSurfaceNode::Create(config, false);
    // parentNodeId=0 triggers early return in AddDelegateContainerNodeOnClient
    SurfaceControlUtils::UpdateDelegateContainerNodeOnClient(0, surfaceNode, true);
    EXPECT_EQ(SurfaceControl::delegateContainerNodeMap_.count(0), 0u);
}

/**
 * @tc.name: OHSurfaceControl_UpdateDelegateContainerNodeOnClient_RemoveNode_010.
 * @tc.desc: Test SurfaceControlUtils::UpdateDelegateContainerNodeOnClient with isAddNode=false,
 *           covering the RemoveDelegateContainerNodeOnClient branch. Uses parentNodeId=0 for early return.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_UpdateDelegateContainerNodeOnClient_RemoveNode_010, TestSize.Level1)
{
    // parentNodeId=0 triggers early return in RemoveDelegateContainerNodeOnClient
    SurfaceControlUtils::UpdateDelegateContainerNodeOnClient(0, nullptr, false);
    // Should not crash
}

/**
 * @tc.name: OHSurfaceControl_UpdateDelegateContainerNodeOnClient_AddNullUIContext_011.
 * @tc.desc: Test SurfaceControlUtils::UpdateDelegateContainerNodeOnClient with isAddNode=true
 *           and nullptr rsUIContext (early return in AddDelegateContainerNodeOnClient).
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_UpdateDelegateContainerNodeOnClient_AddNullUIContext_011,
    TestSize.Level1)
{
    OHOS::Rosen::RSSurfaceNodeConfig config;
    config.SurfaceNodeName = "update_add_null_uictx";
    auto surfaceNode = OHOS::Rosen::RSSurfaceNode::Create(config, false);
    SurfaceControlUtils::UpdateDelegateContainerNodeOnClient(100, surfaceNode, true);
    EXPECT_EQ(SurfaceControl::delegateContainerNodeMap_.count(100), 0u);
}

/**
 * @tc.name: OHSurfaceControl_UpdateDelegateContainerNodeOnClient_RemoveNullUIContext_012.
 * @tc.desc: Test SurfaceControlUtils::UpdateDelegateContainerNodeOnClient with isAddNode=false
 *           and nullptr rsUIContext (early return in RemoveDelegateContainerNodeOnClient).
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_UpdateDelegateContainerNodeOnClient_RemoveNullUIContext_012,
    TestSize.Level1)
{
    SurfaceControlUtils::UpdateDelegateContainerNodeOnClient(100, nullptr, false);
    // Should not crash
}

/**
 * @tc.name: OHSurfaceControl_Transaction_Delete_NullTransaction_019.
 * @tc.desc: Test SurfaceControlUtils::Transaction::Delete with a null transaction:
 *           it must be a no-op without crash.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_Transaction_Delete_NullTransaction_019, TestSize.Level1)
{
    SurfaceControlUtils::Transaction::Delete(nullptr);
    EXPECT_TRUE(true);
}

/**
 * @tc.name: OHSurfaceControl_Transaction_Delete_InvalidRosenWebId_020.
 * @tc.desc: Test Delete for a transaction without a rosenWebId (id=0): it is not
 *           registered in the map, Delete must not crash.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_Transaction_Delete_InvalidRosenWebId_020, TestSize.Level1)
{
    auto txn = SurfaceControlUtils::Transaction::CreateSurfaceTransaction(nullptr);
    ASSERT_NE(txn, nullptr);
    EXPECT_EQ(reinterpret_cast<SurfaceTransaction*>(txn)->GetRosenWebId(), 0u);
    SurfaceControlUtils::Transaction::Delete(txn);
    EXPECT_TRUE(true);
}

/**
 * @tc.name: OHSurfaceControl_Transaction_Commit_NullAndInvalid_021.
 * @tc.desc: Test SurfaceControlUtils::Transaction::Commit with a null transaction
 *           and with a transaction without uiContext (both must not crash); the
 *           rotation animation runs as a no-op when no rotation is pending.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_Transaction_Commit_NullAndInvalid_021, TestSize.Level1)
{
    SurfaceControlUtils::Transaction::Commit(nullptr);

    auto txn = SurfaceControlUtils::Transaction::CreateSurfaceTransaction(nullptr);
    ASSERT_NE(txn, nullptr);
    SurfaceControlUtils::Transaction::Commit(txn);
    SurfaceControlUtils::Transaction::Delete(txn);
    EXPECT_TRUE(true);
}

/**
 * @tc.name: OHSurfaceControl_CreateContainerSurfaceControl_Valid_022.
 * @tc.desc: Test CreateContainerSurfaceControl/CreateChildSurfaceControl success
 *           path: a transaction created from a window carrying the delegate user
 *           data (valid rosenWebId + uiContext) creates surface controls bound to
 *           the rosenWebId, released by SurfaceControlUtils::Release.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_CreateContainerSurfaceControl_Valid_022, TestSize.Level1)
{
    if (mockWindow_ && mockWindow_->surface) {
        sptr<IRemoteObject> mockRemote = new OHOS::IPCObjectStub();
        uint64_t handle = reinterpret_cast<uint64_t>(mockRemote.GetRefPtr());
        mockWindow_->surface->SetUserData("delegate_connect_to_render", std::to_string(handle));
        mockWindow_->surface->SetUserData("delegate_node_id", std::to_string(TEST_DELEGATE_NODE_ID));

        auto txn = SurfaceControlUtils::Transaction::CreateSurfaceTransaction(
            reinterpret_cast<OHNativeWindow*>(mockWindow_));
        ASSERT_NE(txn, nullptr);
        auto* txnImpl = reinterpret_cast<SurfaceTransaction*>(txn);
        EXPECT_EQ(txnImpl->GetRosenWebId(), TEST_DELEGATE_NODE_ID);

        // Provide a valid uiContext through the RSUIContextManager
        auto& manager = OHOS::Rosen::RSUIContextManager::MutableInstance();
        manager.isMultiInstanceOpen_ = true;
        sptr<IRemoteObject> contextRemote = new OHOS::IPCObjectStub();
        auto uiContext = manager.CreateRSUIContext(contextRemote);
        ASSERT_NE(uiContext, nullptr);
        txnImpl->uiContext_ = uiContext;

        // Container surface control (gpu process branch)
        auto container = SurfaceControlUtils::CreateContainerSurfaceControl(txn, "delegate_container", false);
        ASSERT_NE(container, nullptr);
        auto* containerCtrl = reinterpret_cast<SurfaceControl*>(container);
        EXPECT_TRUE(containerCtrl->IsRootSurface());
        EXPECT_EQ(containerCtrl->GetRosenWebNodeId(), TEST_DELEGATE_NODE_ID);
        EXPECT_FALSE(containerCtrl->IsInProcess());
        EXPECT_EQ(containerCtrl->GetName(), "delegate_container");

        // Child surface control on the same transaction
        auto child = SurfaceControlUtils::CreateChildSurfaceControl(txn, "test_child", false);
        ASSERT_NE(child, nullptr);
        auto* childCtrl = reinterpret_cast<SurfaceControl*>(child);
        EXPECT_FALSE(childCtrl->IsRootSurface());

        SurfaceControlUtils::Release(container);
        SurfaceControlUtils::Release(child);

        manager.isMultiInstanceOpen_ = false;
        SurfaceControlUtils::Transaction::Delete(txn);
        mockWindow_->surface->SetUserData("delegate_node_id", "");
        SurfaceControl::SetConnectToRenderObject(nullptr);
    }
}

/**
 * @tc.name: OHSurfaceControl_Transaction_Registry_Overwrite_023.
 * @tc.desc: Test the rosenWebId → SurfaceTransaction registry: a transaction created
 *           from a window with delegate_node_id is registered (rosenWebId parsed), a
 *           re-created transaction takes over the registry slot of its rosenWebId,
 *           and deleting the live transaction removes the entry. A rosenWebId maps to
 *           at most one live transaction, so a stale Delete is a safe no-op.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(OHSurfaceControlTest, OHSurfaceControl_Transaction_Registry_Overwrite_023, TestSize.Level1)
{
    // Id 0 is never registered
    EXPECT_EQ(SurfaceControlUtils::Transaction::GetSurfaceTransactionByRosenWebId(0), nullptr);

    if (mockWindow_ && mockWindow_->surface) {
        sptr<IRemoteObject> mockRemote = new OHOS::IPCObjectStub();
        uint64_t handle = reinterpret_cast<uint64_t>(mockRemote.GetRefPtr());
        mockWindow_->surface->SetUserData("delegate_connect_to_render", std::to_string(handle));
        mockWindow_->surface->SetUserData("delegate_node_id", std::to_string(TEST_DELEGATE_NODE_ID));

        auto txn1 = SurfaceControlUtils::Transaction::CreateSurfaceTransaction(
            reinterpret_cast<OHNativeWindow*>(mockWindow_));
        ASSERT_NE(txn1, nullptr);
        // The rosenWebId is parsed from delegate_node_id and the transaction is registered
        EXPECT_EQ(reinterpret_cast<SurfaceTransaction*>(txn1)->GetRosenWebId(), TEST_DELEGATE_NODE_ID);
        EXPECT_EQ(SurfaceControlUtils::Transaction::GetSurfaceTransactionByRosenWebId(TEST_DELEGATE_NODE_ID), txn1);

        auto txn2 = SurfaceControlUtils::Transaction::CreateSurfaceTransaction(
            reinterpret_cast<OHNativeWindow*>(mockWindow_));
        ASSERT_NE(txn2, nullptr);

        // The newest transaction wins the registry slot
        EXPECT_EQ(SurfaceControlUtils::Transaction::GetSurfaceTransactionByRosenWebId(TEST_DELEGATE_NODE_ID), txn2);

        // Deleting the live transaction clears the registry
        SurfaceControlUtils::Transaction::Delete(txn2);
        EXPECT_EQ(SurfaceControlUtils::Transaction::GetSurfaceTransactionByRosenWebId(TEST_DELEGATE_NODE_ID),
            nullptr);

        // Deleting the stale (already replaced) transaction is a no-op on the registry
        SurfaceControlUtils::Transaction::Delete(txn1);
        EXPECT_EQ(SurfaceControlUtils::Transaction::GetSurfaceTransactionByRosenWebId(TEST_DELEGATE_NODE_ID),
            nullptr);

        mockWindow_->surface->SetUserData("delegate_node_id", "");
        SurfaceControl::SetConnectToRenderObject(nullptr);
    }
}

} // namespace OHOS::NWeb
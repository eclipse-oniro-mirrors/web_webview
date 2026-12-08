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

// Pre-include headers that must NOT be corrupted by #define private public.
#include "ui/rs_surface_node.h"
#include "ui/rs_ui_director.h"
#include "ui/rs_ui_context.h"
#include "transaction/rs_transaction.h"

#define private public
#include "surface_transaction.h"
#include "surface_control.h"
#include "oh_surface_control.h"
#undef private

// Access RSUIContextManager::isMultiInstanceOpen_ for test_019
#define private public
#include "ui/rs_ui_context_manager.h"
#undef private

#include "iconsumer_surface.h"
#include "ipc_object_stub.h"
#include "surface.h"
#include "native_window.h"
#include "surface_transaction_helper.h"
#include "surface_buffer.h"

using testing::ext::TestSize;

namespace OHOS::NWeb {

class SurfaceTransactionTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();

protected:
    SurfaceTransaction* transaction_;
    sptr<OHOS::IConsumerSurface> consumerSurface_;
    sptr<OHOS::IBufferProducer> producer_;
    sptr<OHOS::Surface> producerSurface_;
    NativeWindow* mockWindow_;
};

void SurfaceTransactionTest::SetUpTestCase(void)
{}

void SurfaceTransactionTest::TearDownTestCase(void)
{}

void SurfaceTransactionTest::SetUp(void)
{
    transaction_ = new SurfaceTransaction(nullptr);
    consumerSurface_ = OHOS::IConsumerSurface::Create("test_surface_txn");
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

void SurfaceTransactionTest::TearDown(void)
{
    if (transaction_) {
        delete transaction_;
        transaction_ = nullptr;
    }
    if (mockWindow_) {
        delete mockWindow_;
        mockWindow_ = nullptr;
    }
    consumerSurface_ = nullptr;
    producer_ = nullptr;
    producerSurface_ = nullptr;
}

/**
 * @tc.name: SurfaceTransaction_Constructor_001
 * @tc.desc: Test SurfaceTransaction constructor with null nativeWindow
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Constructor_001, TestSize.Level1)
{
    auto txn = new SurfaceTransaction(nullptr);
    EXPECT_NE(txn, nullptr);
    delete txn;
}

/**
 * @tc.name: SurfaceTransaction_Constructor_SurfaceNull_002
 * @tc.desc: Test SurfaceTransaction constructor with nativeWindow having null surface
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Constructor_SurfaceNull_002, TestSize.Level1)
{
    NativeWindow* window = new NativeWindow();
    window->surface = nullptr;
    auto txn = new SurfaceTransaction(reinterpret_cast<OHNativeWindow*>(window));
    EXPECT_EQ(txn->listener_, nullptr);
    delete txn;
    delete window;
}

/**
 * @tc.name: SurfaceTransaction_Constructor_EmptyRSHandle_003
 * @tc.desc: Test SurfaceTransaction constructor with surface having empty delegate_connect_to_render
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Constructor_EmptyRSHandle_003, TestSize.Level1)
{
    if (mockWindow_ && producerSurface_) {
        producerSurface_->SetUserData("delegate_connect_to_render", "");
        auto txn = new SurfaceTransaction(reinterpret_cast<OHNativeWindow*>(mockWindow_));
        EXPECT_EQ(txn->listener_, nullptr);
        delete txn;
    }
}

/**
 * @tc.name: SurfaceTransaction_Constructor_ZeroHandle_004
 * @tc.desc: Test SurfaceTransaction constructor with surface having delegate_connect_to_render = "0"
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Constructor_ZeroHandle_004, TestSize.Level1)
{
    if (mockWindow_ && producerSurface_) {
        producerSurface_->SetUserData("delegate_connect_to_render", "0");
        auto txn = new SurfaceTransaction(reinterpret_cast<OHNativeWindow*>(mockWindow_));
        EXPECT_EQ(txn->listener_, nullptr);
        delete txn;
    }
}

/**
 * @tc.name: SurfaceTransaction_Destructor_ListenerNull_005
 * @tc.desc: Test SurfaceTransaction destructor when listener_ is null (constructor failed case)
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Destructor_ListenerNull_005, TestSize.Level1)
{
    auto txn = new SurfaceTransaction(nullptr);
    EXPECT_EQ(txn->listener_, nullptr);
    delete txn; // Should not crash when listener_ is null
}

/**
 * @tc.name: SurfaceTransaction_OnCompleteCallBack_CallbackNotFound_006
 * @tc.desc: Test OnCompleteCallBack when callback is not registered for given srcId/seqNum
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_OnCompleteCallBack_CallbackNotFound_006, TestSize.Level1)
{
    uint64_t timestamp = 100;
    uint64_t srcId = 999;
    std::queue<uint64_t> seqNums;
    seqNums.push(1);
    // No callback registered for srcId=999, seqNum=1
    SurfaceTransaction::OnCompleteCallBack(timestamp, srcId, seqNums);
    // Should not crash, logs error and continues
}

/**
 * @tc.name: SurfaceTransaction_OnCompleteCallBack_CallbackFound_007
 * @tc.desc: Test OnCompleteCallBack when callback is found and invoked
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_OnCompleteCallBack_CallbackFound_007, TestSize.Level1)
{
    uint64_t timestamp = 100;
    uint64_t srcId = 888;
    uint64_t seqNum = 1;
    bool callbackInvoked = false;
    uint64_t receivedTimestamp = 0;
    SurfaceTransactionCallBackHelper::GetInstance().RegisterCallBack(srcId, seqNum,
        [&callbackInvoked, &receivedTimestamp](uint64_t ts) {
            callbackInvoked = true;
            receivedTimestamp = ts;
        });
    std::queue<uint64_t> seqNums;
    seqNums.push(seqNum);
    SurfaceTransaction::OnCompleteCallBack(timestamp, srcId, seqNums);
    EXPECT_TRUE(callbackInvoked);
    EXPECT_EQ(receivedTimestamp, timestamp);
    SurfaceTransactionCallBackHelper::GetInstance().UnRegisterCallBack(srcId);
}

/**
 * @tc.name: SurfaceTransaction_Commit_UiContextNull_008
 * @tc.desc: Test Commit when uiContext is null (early return, commands not cleared)
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Commit_UiContextNull_008, TestSize.Level1)
{
    // transaction_ was created with nullptr, listener_ is null and uiContext_ stays null
    transaction_->transactionCommands_.push_back([]() {});
    EXPECT_EQ(transaction_->transactionCommands_.size(), 1u);
    transaction_->Commit();
    // uiContext is null → early return, commands should NOT be cleared
    EXPECT_EQ(transaction_->transactionCommands_.size(), 1u);
}

/**
 * @tc.name: SurfaceTransaction_Reparent_NullSurfaceControl_009
 * @tc.desc: Test Reparent with null surfaceControl (early return, no command pushed)
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Reparent_NullSurfaceControl_009, TestSize.Level1)
{
    size_t cmdSizeBefore = transaction_->transactionCommands_.size();
    transaction_->Reparent(nullptr, nullptr);
    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore);
}

/**
 * @tc.name: SurfaceTransaction_Reparent_IsRootSurfaceFalse_010
 * @tc.desc: Test Reparent with non-root SurfaceControl (IsRootSurface=false, command pushed)
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Reparent_IsRootSurfaceFalse_010, TestSize.Level1)
{
    sptr<SurfaceControl> ctrl = new SurfaceControl(nullptr, nullptr, false, 0, false);
    EXPECT_FALSE(ctrl->IsRootSurface()); // isRootSurface_=false
    size_t cmdSizeBefore = transaction_->transactionCommands_.size();
    transaction_->Reparent(ctrl.GetRefPtr(), nullptr);
    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore + 1);
}

/**
 * @tc.name: SurfaceTransaction_Setters_NullSurfaceControl_011
 * @tc.desc: Test all setter functions with null surfaceControl (unified null-check test
 *           covering SetVisibility, SetZOrder, SetBuffer, SetBounds,
 *           SetPivot, SetBufferTransform, SetTranslate, SetDamageRegion, SetBufferAlpha,
 *           SetName, SetHardwareEnableHint, SetSrcRect, SetDisplayRect, ClearBufferQueueCache)
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Setters_NullSurfaceControl_011, TestSize.Level1)
{
    size_t cmdSizeBefore = transaction_->transactionCommands_.size();
    size_t bufCmdSizeBefore = transaction_->bufferCommands_.size();

    transaction_->SetVisibility(nullptr, true);
    transaction_->SetZOrder(nullptr, 0);
    transaction_->SetBuffer(nullptr, nullptr, 0, {});
    transaction_->SetBounds(nullptr, 0, 0, 0, 0);
    transaction_->SetPivot(nullptr, 0, 0);
    transaction_->SetBufferTransform(nullptr, GraphicTransformType::GRAPHIC_ROTATE_NONE);
    transaction_->SetDamageRegion(nullptr, nullptr, 0);
    transaction_->SetBufferAlpha(nullptr, 0);
    transaction_->SetBackgroundColor(nullptr, 0, 0, 0, 0);
    transaction_->SetHardwareEnableHint(nullptr, true);
    transaction_->SetSrcRect(nullptr, 0, 0, 0, 0);
    transaction_->SetDisplayRect(nullptr, 0, 0, 0, 0);
    transaction_->ClearBufferQueueCache(nullptr, true);

    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore);
    EXPECT_EQ(transaction_->bufferCommands_.size(), bufCmdSizeBefore);
}

/**
 * @tc.name: SurfaceTransaction_Setters_ValidSurfaceControl_012
 * @tc.desc: Test simple setter functions with valid SurfaceControl (unified valid test
 *           verifying each setter pushes a command to transactionCommands_)
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Setters_ValidSurfaceControl_012, TestSize.Level1)
{
    sptr<SurfaceControl> ctrl = new SurfaceControl(nullptr, nullptr, false, 0, false);
    size_t cmdSizeBefore = transaction_->transactionCommands_.size();
    size_t boundsCmdSizeBefore = transaction_->boundsChangeCommands_.size();

    transaction_->SetVisibility(ctrl.GetRefPtr(), true);
    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore + 1);

    transaction_->SetZOrder(ctrl.GetRefPtr(), 5);
    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore + 2);

    // SetBounds/SetDisplayRect are deferred to boundsChangeCommands_ (rotation animation)
    transaction_->SetBounds(ctrl.GetRefPtr(), 1.0f, 2.0f, 3.0f, 4.0f);
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), boundsCmdSizeBefore + 1);

    transaction_->SetPivot(ctrl.GetRefPtr(), 0.5f, 0.5f);
    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore + 3);

    transaction_->SetBufferAlpha(ctrl.GetRefPtr(), 0.5f);
    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore + 4);

    transaction_->SetBackgroundColor(ctrl.GetRefPtr(), 0.0f, 1.0f, 0.0f, 1.0f);
    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore + 5);

    transaction_->SetHardwareEnableHint(ctrl.GetRefPtr(), true);
    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore + 6);

    transaction_->SetSrcRect(ctrl.GetRefPtr(), 1.0f, 2.0f, 3.0f, 4.0f);
    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore + 7);

    transaction_->SetDisplayRect(ctrl.GetRefPtr(), 1.0f, 2.0f, 3.0f, 4.0f);
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), boundsCmdSizeBefore + 2);

    transaction_->ClearBufferQueueCache(ctrl.GetRefPtr(), true);
}

/**
 * @tc.name: SurfaceTransaction_Setters_RectRecords_012b
 * @tc.desc: Test that SetBounds/SetDisplayRect record the target rect in the
 *           SurfaceRectRecord selected by the surface name (container/video/child).
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Setters_RectRecords_012b, TestSize.Level1)
{
    OHOS::Rosen::RSSurfaceNodeConfig containerConfig;
    containerConfig.SurfaceNodeName = "delegate_container";
    auto containerNode = OHOS::Rosen::RSSurfaceNode::Create(containerConfig, false);
    ASSERT_NE(containerNode, nullptr);
    sptr<SurfaceControl> containerCtrl =
        new SurfaceControl(std::move(containerNode), nullptr, false, 0, false);

    OHOS::Rosen::RSSurfaceNodeConfig videoConfig;
    videoConfig.SurfaceNodeName = "web_video";
    auto videoNode = OHOS::Rosen::RSSurfaceNode::Create(videoConfig, false);
    ASSERT_NE(videoNode, nullptr);
    sptr<SurfaceControl> videoCtrl = new SurfaceControl(std::move(videoNode), nullptr, false, 0, false);

    OHOS::Rosen::RSSurfaceNodeConfig childConfig;
    childConfig.SurfaceNodeName = "web_child";
    auto childNode = OHOS::Rosen::RSSurfaceNode::Create(childConfig, false);
    ASSERT_NE(childNode, nullptr);
    sptr<SurfaceControl> childCtrl = new SurfaceControl(std::move(childNode), nullptr, false, 0, false);

    transaction_->SetBounds(containerCtrl.GetRefPtr(), 1.0f, 2.0f, 3.0f, 4.0f);
    EXPECT_TRUE(transaction_->containerBounds_.valid);
    EXPECT_NE(transaction_->containerBounds_.surface.promote(), nullptr);
    EXPECT_FLOAT_EQ(transaction_->containerBounds_.rect.x, 1.0f);
    EXPECT_FLOAT_EQ(transaction_->containerBounds_.rect.w, 3.0f);

    transaction_->SetDisplayRect(videoCtrl.GetRefPtr(), 5.0f, 6.0f, 7.0f, 8.0f);
    EXPECT_TRUE(transaction_->childVideoBounds_.valid);
    EXPECT_FLOAT_EQ(transaction_->childVideoBounds_.rect.x, 5.0f);
    EXPECT_FLOAT_EQ(transaction_->childVideoBounds_.rect.h, 8.0f);

    transaction_->SetBounds(childCtrl.GetRefPtr(), 9.0f, 10.0f, 11.0f, 12.0f);
    EXPECT_TRUE(transaction_->childBounds_.valid);
    EXPECT_FLOAT_EQ(transaction_->childBounds_.rect.y, 10.0f);
    EXPECT_FLOAT_EQ(transaction_->childBounds_.rect.w, 11.0f);

    transaction_->boundsChangeCommands_.clear();
    transaction_->containerBounds_ = {};
    transaction_->childBounds_ = {};
    transaction_->childVideoBounds_ = {};
}

/**
 * @tc.name: SurfaceTransaction_SetBuffer_Valid_013
 * @tc.desc: Test SetBuffer with valid SurfaceControl (command pushed to bufferCommands_)
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_SetBuffer_Valid_013, TestSize.Level1)
{
    sptr<SurfaceControl> ctrl = new SurfaceControl(nullptr, nullptr, false, 0, false);
    size_t bufCmdSizeBefore = transaction_->bufferCommands_.size();

    transaction_->SetBuffer(ctrl.GetRefPtr(), nullptr, -1, [](int) {});

    EXPECT_EQ(transaction_->bufferCommands_.size(), bufCmdSizeBefore + 1);
}

/**
 * @tc.name: SurfaceTransaction_SetBufferTransform_Valid_014
 * @tc.desc: Test SetBufferTransform with valid SurfaceControl (command pushed to
 *           transactionCommands_)
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_SetBufferTransform_Valid_014, TestSize.Level1)
{
    sptr<SurfaceControl> ctrl = new SurfaceControl(nullptr, nullptr, false, 0, false);
    size_t cmdSizeBefore = transaction_->transactionCommands_.size();

    transaction_->SetBufferTransform(ctrl.GetRefPtr(), GraphicTransformType::GRAPHIC_ROTATE_NONE);

    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore + 1);
}

/**
 * @tc.name: SurfaceTransaction_SetDamageRegion_CountZero_015
 * @tc.desc: Test SetDamageRegion with null rects (rejected early, no command
 *           pushed to transactionCommands_, see surface_transaction.cpp)
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_SetDamageRegion_CountZero_015, TestSize.Level1)
{
    sptr<SurfaceControl> ctrl = new SurfaceControl(nullptr, nullptr, false, 0, false);
    size_t cmdSizeBefore = transaction_->transactionCommands_.size();

    transaction_->SetDamageRegion(ctrl.GetRefPtr(), nullptr, 0);

    // A null rects pointer is rejected by the early return in
    // SurfaceTransaction::SetDamageRegion, so no command is recorded.
    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore);
}

/**
 * @tc.name: SurfaceTransaction_SetDamageRegion_ValidRectsCountZero_015b
 * @tc.desc: Test SetDamageRegion with non-null rects but count=0,
 *           covering if (count > 0) false branch (damageRects stays empty).
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_SetDamageRegion_ValidRectsCountZero_015b, TestSize.Level1)
{
    sptr<SurfaceControl> ctrl = new SurfaceControl(nullptr, nullptr, false, 0, false);
    OH_Rect dummyRect = {0, 0, 0, 0};
    size_t cmdSizeBefore = transaction_->transactionCommands_.size();
 
    transaction_->SetDamageRegion(ctrl.GetRefPtr(), &dummyRect, 0);
 
    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore + 1);
}

/**
 * @tc.name: SurfaceTransaction_SetDamageRegion_ValidCount_016
 * @tc.desc: Test SetDamageRegion with valid count and rects (damageRects populated,
 *           command pushed to transactionCommands_)
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_SetDamageRegion_ValidCount_016, TestSize.Level1)
{
    sptr<SurfaceControl> ctrl = new SurfaceControl(nullptr, nullptr, false, 0, false);
    OH_Rect rects[] = {{1, 2, 3, 4}, {5, 6, 7, 8}};
    size_t cmdSizeBefore = transaction_->transactionCommands_.size();

    transaction_->SetDamageRegion(ctrl.GetRefPtr(), rects, 2);

    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore + 1);
}

/**
 * @tc.name: SurfaceTransaction_SetOnComplete_017
 * @tc.desc: Test SetOnComplete callback setting and invocation
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_SetOnComplete_017, TestSize.Level1)
{
    bool callbackInvoked = false;
    transaction_->SetOnComplete([&callbackInvoked](uint64_t timestamp) {
        callbackInvoked = true;
    });
    EXPECT_TRUE(transaction_->onCompleteCallback_);
    transaction_->onCompleteCallback_(100);
    EXPECT_TRUE(callbackInvoked);
}

/**
 * @tc.name: SurfaceTransaction_Constructor_ValidRSHandle_018
 * @tc.desc: Test SurfaceTransaction constructor with a valid non-zero RS handle string,
 *           covering the false branches of:
 *           if (ec != std::errc{} || (ptr != fetchedRSHandle.data() + fetchedRSHandle.size()) || handle == 0)
 *           Uses a real IRemoteObject address as the handle value.
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Constructor_ValidRSHandle_018, TestSize.Level1)
{
    if (mockWindow_ && producerSurface_) {
        // Create a real IRemoteObject and use its address as the handle
        sptr<IRemoteObject> realRemote = new OHOS::IPCObjectStub();
        uint64_t handle = reinterpret_cast<uint64_t>(realRemote.GetRefPtr());
        std::string handleStr = std::to_string(handle);
 
        producerSurface_->SetUserData("delegate_connect_to_render", handleStr);
 
        auto txn = new SurfaceTransaction(reinterpret_cast<OHNativeWindow*>(mockWindow_));
        // Should reach SetConnectToRenderObject and listener creation
        if (txn) {
            // Verify the connectToRender was set
            EXPECT_NE(SurfaceControl::GetConnectToRenderObject(), nullptr);
            EXPECT_EQ(txn->listener_ != nullptr, true);
        }
        delete txn;
 
        // Clean up
        SurfaceControl::SetConnectToRenderObject(nullptr);
    }
}
 
/**
 * @tc.name: SurfaceTransaction_SetDamageRegion_Commit_019
 * @tc.desc: Test SetDamageRegion with valid surfaceControl and RSUIContext,
 *           then Commit to execute the lambda, covering
 *           surface->SetDamageRegion(std::move(damageRects)).
 * @tc.type: FUNC
 * @tc.require: issue#5183
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_SetDamageRegion_Commit_019, TestSize.Level1)
{
    OHOS::Rosen::RSSurfaceNodeConfig config;
    config.SurfaceNodeName = "test_damage_region";
    auto surfaceNode = OHOS::Rosen::RSSurfaceNode::Create(config, false);
    ASSERT_NE(surfaceNode, nullptr);
 
    sptr<SurfaceControl> ctrl = new SurfaceControl(std::move(surfaceNode), nullptr, false, 0, false);
    ASSERT_NE(ctrl, nullptr);
 
    // Set up RSUIContext so Commit() can proceed (Commit now uses uiContext_ directly)
    auto& manager = OHOS::Rosen::RSUIContextManager::MutableInstance();
    manager.isMultiInstanceOpen_ = true;
    sptr<IRemoteObject> mockRemote = new OHOS::IPCObjectStub();
    auto uiContext = manager.CreateRSUIContext(mockRemote);
    ASSERT_NE(uiContext, nullptr);

    // Create a new SurfaceTransaction with valid RSHandle
    ASSERT_NE(mockWindow_, nullptr);
    ASSERT_NE(producerSurface_, nullptr);
    uint64_t handle = reinterpret_cast<uint64_t>(mockRemote.GetRefPtr());
    producerSurface_->SetUserData("delegate_connect_to_render", std::to_string(handle));
    auto txn = new SurfaceTransaction(reinterpret_cast<OHNativeWindow*>(mockWindow_));
    ASSERT_NE(txn, nullptr);
    txn->uiContext_ = uiContext;

    // SetDamageRegion pushes a command, then Commit executes it
    size_t cmdSizeBefore = txn->transactionCommands_.size();
    OH_Rect rects[] = {{1, 2, 3, 4}};
    txn->SetDamageRegion(ctrl.GetRefPtr(), rects, 1);
    EXPECT_EQ(txn->transactionCommands_.size(), cmdSizeBefore + 1);

    // Commit executes the lambda, calling surface->SetDamageRegion
    txn->Commit();
    EXPECT_EQ(txn->transactionCommands_.size(), 0u);

    delete txn;

    // Clean up
    SurfaceControl::SetConnectToRenderObject(nullptr);
    manager.isMultiInstanceOpen_ = false;
}

/**
 * @tc.name: SurfaceTransaction_Reparent_IsRootSurfaceTrue_020
 * @tc.desc: Test Reparent with root SurfaceControl (IsRootSurface=true),
 *           which now calls UpdateDelegateContainerNode with isAddNode=false and returns early.
 *           No command should be pushed to transactionCommands_.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Reparent_IsRootSurfaceTrue_020, TestSize.Level1)
{
    OHOS::Rosen::RSSurfaceNodeConfig config;
    config.SurfaceNodeName = "root_surface_reparent";
    auto surfaceNode = OHOS::Rosen::RSSurfaceNode::Create(config, false);
    ASSERT_NE(surfaceNode, nullptr);
    uint64_t testNodeId = 555;
    sptr<SurfaceControl> ctrl = new SurfaceControl(std::move(surfaceNode), nullptr, true, testNodeId, false);
    ASSERT_NE(ctrl, nullptr);
    EXPECT_TRUE(ctrl->IsRootSurface());
    EXPECT_EQ(ctrl->GetRosenWebNodeId(), testNodeId);

    size_t cmdSizeBefore = transaction_->transactionCommands_.size();
    // IsRootSurface=true → calls UpdateDelegateContainerNode(nodeId, nullptr, false) and returns
    // No command is pushed
    transaction_->Reparent(ctrl.GetRefPtr(), nullptr);
    EXPECT_EQ(transaction_->transactionCommands_.size(), cmdSizeBefore);
}

/**
 * @tc.name: SurfaceTransaction_ScopedTransaction_NullUIContext_021
 * @tc.desc: Test ScopedTransaction constructor with nullptr uiContext,
 *           transactionHandler_ should not be set.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_ScopedTransaction_NullUIContext_021, TestSize.Level1)
{
    std::shared_ptr<OHOS::Rosen::RSUIContext> nullContext = nullptr;
    {
        ScopedTransaction scopedTransaction(nullContext, false);
        EXPECT_EQ(scopedTransaction.transactionHandler_, nullptr);
        // With null uiContext, transactionHandler_ is not set (stays null)
        // The ScopedTransaction should not crash
    }
    // If we reach here, the test passed
    EXPECT_TRUE(true);
}

/**
 * @tc.name: SurfaceTransaction_ScopedTransaction_ValidUIContext_022
 * @tc.desc: Test ScopedTransaction constructor with a valid uiContext.
 *           The RSUIContext is created via the delegate-mode CreateRSUIContext
 *           variant, whose RSTransactionHandler pipeline requires a real
 *           render-service connection on the remote object; with a local
 *           IPCObjectStub the handler may stay null in the UT environment
 *           (ScopedTransaction is null-tolerant by design). isClient_ comes
 *           from the constructor argument and is asserted unconditionally;
 *           reaching the destructor without crash covers the implicit-flush path.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_ScopedTransaction_ValidUIContext_022, TestSize.Level1)
{
    auto& manager = OHOS::Rosen::RSUIContextManager::MutableInstance();
    manager.isMultiInstanceOpen_ = true;
    sptr<IRemoteObject> mockRemote = new OHOS::IPCObjectStub();
    auto uiContext = manager.CreateRSUIContext(mockRemote);
    ASSERT_NE(uiContext, nullptr);
    {
        // isClient=false: destructor flushes the implicit transaction
        ScopedTransaction scopedTransaction(uiContext, false);
        EXPECT_FALSE(scopedTransaction.isClient_);
    }
    // If we reach here without crash, the test passed
    EXPECT_TRUE(true);
    manager.isMultiInstanceOpen_ = false;
}

/**
 * @tc.name: SurfaceTransaction_GetRSUIContext_DefaultNull_023
 * @tc.desc: Test GetRSUIContext on a transaction created with a null window:
 *           rsUIDirector_ and uiContext_ stay null, so GetRSUIContext returns nullptr.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_GetRSUIContext_DefaultNull_023, TestSize.Level1)
{
    EXPECT_EQ(transaction_->rsUIDirector_, nullptr);
    EXPECT_EQ(transaction_->uiContext_, nullptr);
    EXPECT_EQ(transaction_->GetRSUIContext(), nullptr);
}

/**
 * @tc.name: SurfaceTransaction_GetRosenWebId_Default_024
 * @tc.desc: Test GetRosenWebId default value (0) for a transaction created
 *           with a null window, and rosenWebId parsed from the surface's
 *           delegate_node_id user data in the constructor.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_GetRosenWebId_Default_024, TestSize.Level1)
{
    EXPECT_EQ(transaction_->GetRosenWebId(), 0u);

    if (mockWindow_ && producerSurface_) {
        sptr<IRemoteObject> realRemote = new OHOS::IPCObjectStub();
        uint64_t handle = reinterpret_cast<uint64_t>(realRemote.GetRefPtr());
        producerSurface_->SetUserData("delegate_connect_to_render", std::to_string(handle));

        producerSurface_->SetUserData("delegate_node_id", "123456789");
        auto txn = new SurfaceTransaction(reinterpret_cast<OHNativeWindow*>(mockWindow_));
        ASSERT_NE(txn, nullptr);
        EXPECT_EQ(txn->GetRosenWebId(), 123456789u);
        delete txn;

        // Invalid node id string keeps rosenWebId_ at 0
        producerSurface_->SetUserData("delegate_node_id", "not_a_number");
        auto txn2 = new SurfaceTransaction(reinterpret_cast<OHNativeWindow*>(mockWindow_));
        ASSERT_NE(txn2, nullptr);
        EXPECT_EQ(txn2->GetRosenWebId(), 0u);
        delete txn2;

        // Invalid rs handle: constructor returns before parsing node id
        producerSurface_->SetUserData("delegate_connect_to_render", "0");
        producerSurface_->SetUserData("delegate_node_id", "123456789");
        auto txn3 = new SurfaceTransaction(reinterpret_cast<OHNativeWindow*>(mockWindow_));
        ASSERT_NE(txn3, nullptr);
        EXPECT_EQ(txn3->GetRosenWebId(), 0u);
        delete txn3;

        producerSurface_->SetUserData("delegate_node_id", "");
        SurfaceControl::SetConnectToRenderObject(nullptr);
    }
}

/**
 * @tc.name: SurfaceTransaction_SetInProcess_025
 * @tc.desc: Test SetInProcess/IsInProcess default value and toggling.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_SetInProcess_025, TestSize.Level1)
{
    EXPECT_FALSE(transaction_->IsInProcess());
    transaction_->SetInProcess(true);
    EXPECT_TRUE(transaction_->IsInProcess());
    transaction_->SetInProcess(false);
    EXPECT_FALSE(transaction_->IsInProcess());
}

/**
 * @tc.name: SurfaceTransaction_Commit_UiContextNull_DeferredCommands_026
 * @tc.desc: Test Commit with a null uiContext_: Commit fails early and pending
 *           transaction/bounds/buffer commands are NOT cleared.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Commit_UiContextNull_DeferredCommands_026, TestSize.Level1)
{
    SurfaceControl::connectToRender_ = nullptr;

    transaction_->transactionCommands_.push_back([]() {});
    transaction_->boundsChangeCommands_.push_back([](bool isRotate) {});
    transaction_->bufferCommands_.push_back([]() {});
    EXPECT_EQ(transaction_->transactionCommands_.size(), 1u);
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), 1u);
    EXPECT_EQ(transaction_->bufferCommands_.size(), 1u);
    transaction_->Commit();
    // uiContext_ is null → early return, commands should NOT be cleared
    EXPECT_EQ(transaction_->transactionCommands_.size(), 1u);
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), 1u);
    EXPECT_EQ(transaction_->bufferCommands_.size(), 1u);
    transaction_->transactionCommands_.clear();
    transaction_->boundsChangeCommands_.clear();
    transaction_->bufferCommands_.clear();
}

/**
 * @tc.name: SurfaceTransaction_Commit_UiContextValid_027
 * @tc.desc: Test Commit with a non-null uiContext_: Commit proceeds and clears
 *           pending commands. Covers both inProcess=true (client Begin/Commit)
 *           and inProcess=false (implicit flush) paths, plus the deferred
 *           boundsChangeCommands_ executed with isRotate=false.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Commit_UiContextValid_027, TestSize.Level1)
{
    SurfaceControl::connectToRender_ = nullptr;

    auto& manager = OHOS::Rosen::RSUIContextManager::MutableInstance();
    manager.isMultiInstanceOpen_ = true;
    sptr<IRemoteObject> mockRemote = new OHOS::IPCObjectStub();
    auto uiContext = manager.CreateRSUIContext(mockRemote);
    ASSERT_NE(uiContext, nullptr);

    transaction_->uiContext_ = uiContext;

    // inProcess=true: ScopedTransaction uses Begin/Commit on the client side
    transaction_->SetInProcess(true);
    transaction_->transactionCommands_.push_back([]() {});
    transaction_->boundsChangeCommands_.push_back([](bool isRotate) {});
    ASSERT_EQ(transaction_->transactionCommands_.size(), 1u);
    transaction_->Commit();
    EXPECT_EQ(transaction_->transactionCommands_.size(), 0u);
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), 0u);

    // inProcess=false: ScopedTransaction flushes the implicit transaction
    transaction_->SetInProcess(false);
    transaction_->transactionCommands_.push_back([]() {});
    transaction_->boundsChangeCommands_.push_back([](bool isRotate) {});
    ASSERT_EQ(transaction_->transactionCommands_.size(), 1u);
    transaction_->Commit();
    EXPECT_EQ(transaction_->transactionCommands_.size(), 0u);
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), 0u);

    transaction_->uiContext_ = nullptr;
    transaction_->SetInProcess(false);
    manager.isMultiInstanceOpen_ = false;
}

/**
 * @tc.name: SurfaceTransaction_Constructor_InitializesUiContext_028
 * @tc.desc: Test that the constructor with a valid RS handle initializes
 *           rsUIDirector_ and uiContext_, and GetRSUIContext stays consistent
 *           with uiContext_.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Constructor_InitializesUiContext_028, TestSize.Level1)
{
    if (mockWindow_ && producerSurface_) {
        sptr<IRemoteObject> realRemote = new OHOS::IPCObjectStub();
        uint64_t handle = reinterpret_cast<uint64_t>(realRemote.GetRefPtr());
        producerSurface_->SetUserData("delegate_connect_to_render", std::to_string(handle));

        auto txn = new SurfaceTransaction(reinterpret_cast<OHNativeWindow*>(mockWindow_));
        ASSERT_NE(txn, nullptr);
        if (txn->rsUIDirector_) {
            EXPECT_EQ(txn->uiContext_, txn->rsUIDirector_->GetRSUIContext());
        }
        EXPECT_EQ(txn->GetRSUIContext(), txn->uiContext_);
        EXPECT_FALSE(txn->IsInProcess());
        delete txn;

        SurfaceControl::SetConnectToRenderObject(nullptr);
    }
}

/**
 * @tc.name: SurfaceTransaction_ScopedTransaction_ClientMode_029
 * @tc.desc: Test ScopedTransaction with isClient=true on a valid uiContext.
 *           The RSTransactionHandler pipeline requires a real render-service
 *           connection on the remote object; with a local IPCObjectStub the
 *           handler may stay null in the UT environment (the null path is
 *           covered by ScopedTransaction_AddCommandNullHandler_030). isClient_
 *           comes from the constructor argument and is asserted unconditionally;
 *           reaching the destructor without crash covers the Begin/Commit path.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_ScopedTransaction_ClientMode_029, TestSize.Level1)
{
    auto& manager = OHOS::Rosen::RSUIContextManager::MutableInstance();
    manager.isMultiInstanceOpen_ = true;
    sptr<IRemoteObject> mockRemote = new OHOS::IPCObjectStub();
    auto uiContext = manager.CreateRSUIContext(mockRemote);
    ASSERT_NE(uiContext, nullptr);
    {
        ScopedTransaction scopedTransaction(uiContext, true);
        EXPECT_TRUE(scopedTransaction.isClient_);
    }
    // If we reach here without crash, the test passed
    EXPECT_TRUE(true);
    manager.isMultiInstanceOpen_ = false;
}

/**
 * @tc.name: SurfaceTransaction_ScopedTransaction_AddCommandNullHandler_030
 * @tc.desc: Test ScopedTransaction::AddCommand when transactionHandler_ is null:
 *           the command is dropped with an error log and no crash occurs.
 * @tc.type: FUNC
 * @tc.require: issue#I16d68
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_ScopedTransaction_AddCommandNullHandler_030, TestSize.Level1)
{
    std::shared_ptr<OHOS::Rosen::RSUIContext> nullContext = nullptr;
    ScopedTransaction scopedTransaction(nullContext, false);
    EXPECT_EQ(scopedTransaction.transactionHandler_, nullptr);
    // Null handler: AddCommand hits the error branch and must not crash
    scopedTransaction.AddCommand(nullptr);
    EXPECT_TRUE(true);
}

/**
 * @tc.name: SurfaceTransaction_SetVisibility_Commit_031
 * @tc.desc: Test SetVisibility command execution via Commit with a valid bound
 *           uiContext: the lambda calls SurfaceControl::SetVisibility, which must
 *           also add the RSVisibilityModifier (delegate composite white-screen fix).
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_SetVisibility_Commit_031, TestSize.Level1)
{
    SurfaceControl::connectToRender_ = nullptr;

    OHOS::Rosen::RSSurfaceNodeConfig config;
    config.SurfaceNodeName = "txn_visibility_commit_node";
    auto surfaceNode = OHOS::Rosen::RSSurfaceNode::Create(config, false);
    ASSERT_NE(surfaceNode, nullptr);
    sptr<SurfaceControl> ctrl = new SurfaceControl(std::move(surfaceNode), nullptr, false, 0, false);
    ASSERT_NE(ctrl, nullptr);
    EXPECT_EQ(ctrl->visibilityModifier_.get(), nullptr);

    auto& manager = OHOS::Rosen::RSUIContextManager::MutableInstance();
    manager.isMultiInstanceOpen_ = true;
    sptr<IRemoteObject> mockRemote = new OHOS::IPCObjectStub();
    auto uiContext = manager.CreateRSUIContext(mockRemote);
    ASSERT_NE(uiContext, nullptr);

    transaction_->uiContext_ = uiContext;

    transaction_->SetVisibility(ctrl.GetRefPtr(), true);
    EXPECT_EQ(transaction_->transactionCommands_.size(), 1u);
    transaction_->Commit();
    EXPECT_EQ(transaction_->transactionCommands_.size(), 0u);

    // Commit executed the lambda: SurfaceControl::SetVisibility ran and added the modifier
    EXPECT_NE(ctrl->visibilityModifier_.get(), nullptr);
    EXPECT_TRUE(ctrl->surfaceNode_->GetStagingProperties().GetVisible());

    transaction_->uiContext_ = nullptr;
    manager.isMultiInstanceOpen_ = false;
}

/**
 * @tc.name: SurfaceTransaction_Setters_Commit_032
 * @tc.desc: Test SetBufferAlpha and SetBounds command execution via Commit with a valid
 *           uiContext: the lambdas call SurfaceControl::SetBufferAlpha/SetBounds,
 *           which must also add the corresponding modifiers (delegate composite
 *           white-screen fix). SetBounds is deferred to boundsChangeCommands_ and
 *           executed with isRotate=false when no rotation transaction is pending.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Setters_Commit_032, TestSize.Level1)
{
    SurfaceControl::connectToRender_ = nullptr;

    OHOS::Rosen::RSSurfaceNodeConfig config;
    config.SurfaceNodeName = "delegate_container";
    auto surfaceNode = OHOS::Rosen::RSSurfaceNode::Create(config, false);
    ASSERT_NE(surfaceNode, nullptr);
    sptr<SurfaceControl> ctrl = new SurfaceControl(std::move(surfaceNode), nullptr, false, 0, false);
    ASSERT_NE(ctrl, nullptr);
    // Pivot modifier is created by the constructor; alpha/bounds are not
    EXPECT_NE(ctrl->pivotModifier_.get(), nullptr);
    EXPECT_EQ(ctrl->bufferAlphaModifier_.get(), nullptr);
    EXPECT_EQ(ctrl->boundsModifier_.get(), nullptr);

    auto& manager = OHOS::Rosen::RSUIContextManager::MutableInstance();
    manager.isMultiInstanceOpen_ = true;
    sptr<IRemoteObject> mockRemote = new OHOS::IPCObjectStub();
    auto uiContext = manager.CreateRSUIContext(mockRemote);
    ASSERT_NE(uiContext, nullptr);

    transaction_->uiContext_ = uiContext;

    transaction_->SetBufferAlpha(ctrl.GetRefPtr(), 0.5f);
    transaction_->SetBounds(ctrl.GetRefPtr(), 0.0f, 0.0f, 100.0f, 200.0f);
    EXPECT_EQ(transaction_->transactionCommands_.size(), 1u);
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), 1u);
    transaction_->Commit();
    EXPECT_EQ(transaction_->transactionCommands_.size(), 0u);
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), 0u);

    // Commit executed the lambdas: both modifiers were added by the setters.
    // Staging alpha composes the node alpha with the NG modifier alpha (0.5 * 0.5).
    EXPECT_NE(ctrl->bufferAlphaModifier_.get(), nullptr);
    EXPECT_FLOAT_EQ(ctrl->surfaceNode_->GetStagingProperties().GetAlpha(), 0.5f * 0.5f);
    EXPECT_NE(ctrl->boundsModifier_.get(), nullptr);
    auto bounds = ctrl->surfaceNode_->GetStagingProperties().GetBounds();
    EXPECT_FLOAT_EQ(bounds[2], 100.0f);
    EXPECT_FLOAT_EQ(bounds[3], 200.0f);

    transaction_->uiContext_ = nullptr;
    manager.isMultiInstanceOpen_ = false;
}

/**
 * @tc.name: SurfaceTransaction_RotationTransaction_SetGetTake_033
 * @tc.desc: Test SetRotationTransaction/GetRotationTransaction/TakeRotationTransaction:
 *           Take only returns the transaction when isRotate_ is set (rotation in
 *           progress), otherwise the transaction is kept for a later animation.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_RotationTransaction_SetGetTake_033, TestSize.Level1)
{
    EXPECT_EQ(transaction_->GetRotationTransaction(), nullptr);

    auto rsTransaction = std::make_shared<Rosen::RSTransaction>();
    ASSERT_NE(rsTransaction, nullptr);
    transaction_->SetRotationTransaction(rsTransaction);
    EXPECT_EQ(transaction_->GetRotationTransaction(), rsTransaction);

    // isRotate_ is false: Take does not consume the transaction
    EXPECT_EQ(transaction_->TakeRotationTransaction(), nullptr);
    EXPECT_EQ(transaction_->GetRotationTransaction(), rsTransaction);

    // isRotate_ is true: Take consumes the transaction and resets the flag
    transaction_->isRotate_ = true;
    auto taken = transaction_->TakeRotationTransaction();
    EXPECT_EQ(taken, rsTransaction);
    EXPECT_EQ(transaction_->GetRotationTransaction(), nullptr);
    EXPECT_FALSE(transaction_->isRotate_);

    // Take twice: nothing left
    EXPECT_EQ(transaction_->TakeRotationTransaction(), nullptr);
}

/**
 * @tc.name: SurfaceTransaction_GetRectRecord_034
 * @tc.desc: Test GetRectRecord routing by surface name:
 *           "container" → containerBounds_, "video" → childVideoBounds_, else → childBounds_.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_GetRectRecord_034, TestSize.Level1)
{
    EXPECT_EQ(transaction_->GetRectRecord("delegate_container"), &transaction_->containerBounds_);
    EXPECT_EQ(transaction_->GetRectRecord("container_node"), &transaction_->containerBounds_);
    EXPECT_EQ(transaction_->GetRectRecord("web_video"), &transaction_->childVideoBounds_);
    EXPECT_EQ(transaction_->GetRectRecord("video"), &transaction_->childVideoBounds_);
    EXPECT_EQ(transaction_->GetRectRecord("web_child"), &transaction_->childBounds_);
    EXPECT_EQ(transaction_->GetRectRecord(""), &transaction_->childBounds_);
}

/**
 * @tc.name: SurfaceTransaction_IsRotationChanging_035
 * @tc.desc: Test IsRotationChanging: requires a valid container record with a live
 *           surface, staged bounds of the opposite orientation of the target rect.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_IsRotationChanging_035, TestSize.Level1)
{
    // Invalid record → false
    EXPECT_FALSE(transaction_->IsRotationChanging());

    // Valid record but dead surface (wptr cannot promote) → false
    transaction_->containerBounds_.valid = true;
    transaction_->containerBounds_.rect = { 0.0f, 0.0f, 720.0f, 1280.0f };
    EXPECT_FALSE(transaction_->IsRotationChanging());
    transaction_->containerBounds_ = {};

    OHOS::Rosen::RSSurfaceNodeConfig config;
    config.SurfaceNodeName = "delegate_container";
    auto surfaceNode = OHOS::Rosen::RSSurfaceNode::Create(config, false);
    ASSERT_NE(surfaceNode, nullptr);
    sptr<SurfaceControl> ctrl = new SurfaceControl(std::move(surfaceNode), nullptr, false, 0, false);
    ASSERT_NE(ctrl, nullptr);

    // Staged bounds not set (w/h = 0) → GetStagedBounds fails → false
    transaction_->containerBounds_.surface = wptr<SurfaceControl>(ctrl.GetRefPtr());
    transaction_->containerBounds_.rect = { 0.0f, 0.0f, 720.0f, 1280.0f };
    transaction_->containerBounds_.valid = true;
    EXPECT_FALSE(transaction_->IsRotationChanging());

    // Staged landscape → target portrait: rotation changing
    ctrl->surfaceNode_->SetBounds(0.0f, 0.0f, 1280.0f, 720.0f);
    transaction_->containerBounds_.rect = { 0.0f, 0.0f, 720.0f, 1280.0f };
    EXPECT_TRUE(transaction_->IsRotationChanging());

    // Staged portrait → target landscape: rotation changing
    ctrl->surfaceNode_->SetBounds(0.0f, 0.0f, 720.0f, 1280.0f);
    transaction_->containerBounds_.rect = { 0.0f, 0.0f, 1280.0f, 720.0f };
    EXPECT_TRUE(transaction_->IsRotationChanging());

    // Same orientation (landscape → landscape): no rotation
    ctrl->surfaceNode_->SetBounds(0.0f, 0.0f, 1280.0f, 720.0f);
    transaction_->containerBounds_.rect = { 0.0f, 0.0f, 1920.0f, 1080.0f };
    EXPECT_FALSE(transaction_->IsRotationChanging());

    transaction_->containerBounds_ = {};
}

/**
 * @tc.name: SurfaceTransaction_StretchVideoSurfacesBeforeAnimation_036
 * @tc.desc: Test StretchVideoSurfacesBeforeAnimation: invalid records or dead
 *           surfaces return early; valid records stretch the video surface by
 *           the ratio of target video rect to target ui rect over staged ui rect.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_StretchVideoSurfacesBeforeAnimation_036, TestSize.Level1)
{
    // No valid records → no crash
    transaction_->StretchVideoSurfacesBeforeAnimation();

    // Only childBounds_ valid → early return
    transaction_->childBounds_.valid = true;
    transaction_->childBounds_.rect = { 0.0f, 0.0f, 720.0f, 1280.0f };
    transaction_->StretchVideoSurfacesBeforeAnimation();
    transaction_->childBounds_ = {};

    OHOS::Rosen::RSSurfaceNodeConfig uiConfig;
    uiConfig.SurfaceNodeName = "web_child";
    auto uiNode = OHOS::Rosen::RSSurfaceNode::Create(uiConfig, false);
    ASSERT_NE(uiNode, nullptr);
    sptr<SurfaceControl> uiCtrl = new SurfaceControl(std::move(uiNode), nullptr, false, 0, false);
    ASSERT_NE(uiCtrl, nullptr);

    OHOS::Rosen::RSSurfaceNodeConfig videoConfig;
    videoConfig.SurfaceNodeName = "web_video";
    auto videoNode = OHOS::Rosen::RSSurfaceNode::Create(videoConfig, false);
    ASSERT_NE(videoNode, nullptr);
    sptr<SurfaceControl> videoCtrl = new SurfaceControl(std::move(videoNode), nullptr, false, 0, false);
    ASSERT_NE(videoCtrl, nullptr);

    // Staged ui bounds: 720x1280, target ui rect 360x640 (half scale)
    uiCtrl->surfaceNode_->SetBounds(0.0f, 0.0f, 720.0f, 1280.0f);
    transaction_->childBounds_.surface = wptr<SurfaceControl>(uiCtrl.GetRefPtr());
    transaction_->childBounds_.rect = { 0.0f, 0.0f, 360.0f, 640.0f };
    transaction_->childBounds_.valid = true;

    // Invalid target video rect (w=0) → early return, video bounds untouched
    transaction_->childVideoBounds_.surface = wptr<SurfaceControl>(videoCtrl.GetRefPtr());
    transaction_->childVideoBounds_.rect = { 0.0f, 0.0f, 0.0f, 100.0f };
    transaction_->childVideoBounds_.valid = true;
    transaction_->StretchVideoSurfacesBeforeAnimation();
    auto videoBounds0 = videoCtrl->surfaceNode_->GetStagingProperties().GetBounds();
    EXPECT_FLOAT_EQ(videoBounds0[2], 0.0f);

    // Valid video target: video 90x160 at (36, 64) → stretched to 180x320 at (72, 128)
    transaction_->childVideoBounds_.rect = { 36.0f, 64.0f, 90.0f, 160.0f };
    transaction_->StretchVideoSurfacesBeforeAnimation();
    auto videoBounds = videoCtrl->surfaceNode_->GetStagingProperties().GetBounds();
    EXPECT_FLOAT_EQ(videoBounds[0], 72.0f);
    EXPECT_FLOAT_EQ(videoBounds[1], 128.0f);
    EXPECT_FLOAT_EQ(videoBounds[2], 180.0f);
    EXPECT_FLOAT_EQ(videoBounds[3], 320.0f);

    transaction_->childBounds_ = {};
    transaction_->childVideoBounds_ = {};
}

/**
 * @tc.name: SurfaceTransaction_RunRotationAnimation_NoTransaction_037
 * @tc.desc: Test RunRotationAnimation without a pending rotation transaction:
 *           early return, deferred bounds commands stay pending.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_RunRotationAnimation_NoTransaction_037, TestSize.Level1)
{
    transaction_->boundsChangeCommands_.push_back([](bool isRotate) {});
    transaction_->RunRotationAnimation();
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), 1u);
    transaction_->boundsChangeCommands_.clear();
}

/**
 * @tc.name: SurfaceTransaction_RunRotationAnimation_NullUiContext_038
 * @tc.desc: Test RunRotationAnimation with a pending rotation transaction but a
 *           null uiContext_: the rotation transaction is consumed, the error is
 *           logged and deferred bounds commands stay pending.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_RunRotationAnimation_NullUiContext_038, TestSize.Level1)
{
    auto rsTransaction = std::make_shared<Rosen::RSTransaction>();
    ASSERT_NE(rsTransaction, nullptr);
    transaction_->SetRotationTransaction(rsTransaction);
    transaction_->isRotate_ = true;
    transaction_->boundsChangeCommands_.push_back([](bool isRotate) {});

    transaction_->RunRotationAnimation();
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), 1u);
    // The pending rotation transaction was consumed by TakeRotationTransaction
    EXPECT_EQ(transaction_->GetRotationTransaction(), nullptr);
    EXPECT_FALSE(transaction_->isRotate_);

    transaction_->boundsChangeCommands_.clear();
}

namespace {
// Creates a SurfaceControl whose RSSurfaceNode has the given staged bounds.
sptr<SurfaceControl> CreateStagedSurfaceControl(const std::string& name, float width, float height)
{
    OHOS::Rosen::RSSurfaceNodeConfig config;
    config.SurfaceNodeName = name;
    auto surfaceNode = OHOS::Rosen::RSSurfaceNode::Create(config, false);
    if (surfaceNode == nullptr) {
        return nullptr;
    }
    surfaceNode->SetBounds(0.0f, 0.0f, width, height);
    return new SurfaceControl(std::move(surfaceNode), nullptr, false, 0, false);
}
} // namespace

/**
 * @tc.name: SurfaceTransaction_Commit_RotationDeferred_039
 * @tc.desc: Test Commit with a pending rotation transaction and a rotation-changing
 *           container: the bounds commands are deferred (not executed with
 *           isRotate=false), isRotate_ is set for the follow-up animation, and the
 *           video surface is stretched to its relative position before the animation.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Commit_RotationDeferred_039, TestSize.Level1)
{
    SurfaceControl::connectToRender_ = nullptr;

    auto& manager = OHOS::Rosen::RSUIContextManager::MutableInstance();
    manager.isMultiInstanceOpen_ = true;
    sptr<IRemoteObject> mockRemote = new OHOS::IPCObjectStub();
    auto uiContext = manager.CreateRSUIContext(mockRemote);
    ASSERT_NE(uiContext, nullptr);
    transaction_->uiContext_ = uiContext;

    // Staged landscape, target portrait → rotation changing
    auto ctrl = CreateStagedSurfaceControl("delegate_container", 1280.0f, 720.0f);
    ASSERT_NE(ctrl, nullptr);
    transaction_->containerBounds_.surface = wptr<SurfaceControl>(ctrl.GetRefPtr());
    transaction_->containerBounds_.rect = { 0.0f, 0.0f, 720.0f, 1280.0f };
    transaction_->containerBounds_.valid = true;

    // Valid child/video records so Commit stretches the video before the animation
    auto uiCtrl = CreateStagedSurfaceControl("web_child", 720.0f, 1280.0f);
    ASSERT_NE(uiCtrl, nullptr);
    transaction_->childBounds_.surface = wptr<SurfaceControl>(uiCtrl.GetRefPtr());
    transaction_->childBounds_.rect = { 0.0f, 0.0f, 360.0f, 640.0f };
    transaction_->childBounds_.valid = true;

    auto videoCtrl = CreateStagedSurfaceControl("web_video", 0.0f, 0.0f);
    ASSERT_NE(videoCtrl, nullptr);
    transaction_->childVideoBounds_.surface = wptr<SurfaceControl>(videoCtrl.GetRefPtr());
    transaction_->childVideoBounds_.rect = { 36.0f, 64.0f, 90.0f, 160.0f };
    transaction_->childVideoBounds_.valid = true;

    transaction_->SetRotationTransaction(std::make_shared<Rosen::RSTransaction>());

    transaction_->SetBounds(ctrl.GetRefPtr(), 0.0f, 0.0f, 720.0f, 1280.0f);
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), 1u);

    transaction_->Commit();
    // Rotation pending: bounds commands deferred to RunRotationAnimation
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), 1u);
    EXPECT_TRUE(transaction_->isRotate_);

    // The video surface was stretched to 180x320 at (72, 128) before the animation
    auto videoBounds = videoCtrl->surfaceNode_->GetStagingProperties().GetBounds();
    EXPECT_FLOAT_EQ(videoBounds[0], 72.0f);
    EXPECT_FLOAT_EQ(videoBounds[1], 128.0f);
    EXPECT_FLOAT_EQ(videoBounds[2], 180.0f);
    EXPECT_FLOAT_EQ(videoBounds[3], 320.0f);

    // The container bounds were not applied yet (still landscape staged bounds)
    auto bounds = ctrl->surfaceNode_->GetStagingProperties().GetBounds();
    EXPECT_FLOAT_EQ(bounds[2], 1280.0f);
    EXPECT_FLOAT_EQ(bounds[3], 720.0f);

    // Consume the pending rotation state
    EXPECT_NE(transaction_->TakeRotationTransaction(), nullptr);
    EXPECT_FALSE(transaction_->isRotate_);

    transaction_->boundsChangeCommands_.clear();
    transaction_->containerBounds_ = {};
    transaction_->childBounds_ = {};
    transaction_->childVideoBounds_ = {};
    transaction_->uiContext_ = nullptr;
    manager.isMultiInstanceOpen_ = false;
}

/**
 * @tc.name: SurfaceTransaction_RunRotationAnimation_Valid_040
 * @tc.desc: Test RunRotationAnimation with a pending rotation transaction and a
 *           valid uiContext: the deferred bounds commands are executed with
 *           isRotate=true and the rect records are reset.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_RunRotationAnimation_Valid_040, TestSize.Level1)
{
    SurfaceControl::connectToRender_ = nullptr;

    auto& manager = OHOS::Rosen::RSUIContextManager::MutableInstance();
    manager.isMultiInstanceOpen_ = true;
    sptr<IRemoteObject> mockRemote = new OHOS::IPCObjectStub();
    auto uiContext = manager.CreateRSUIContext(mockRemote);
    ASSERT_NE(uiContext, nullptr);
    transaction_->uiContext_ = uiContext;

    auto rsTransaction = std::make_shared<Rosen::RSTransaction>();
    ASSERT_NE(rsTransaction, nullptr);
    transaction_->SetRotationTransaction(rsTransaction);
    transaction_->isRotate_ = true;

    transaction_->containerBounds_.valid = true;
    transaction_->childBounds_.valid = true;
    transaction_->childVideoBounds_.valid = true;

    bool receivedIsRotate = false;
    transaction_->boundsChangeCommands_.push_back([&receivedIsRotate](bool isRotate) {
        receivedIsRotate = isRotate;
    });

    transaction_->RunRotationAnimation();
    // Bounds commands executed with isRotate=true and cleared
    EXPECT_TRUE(receivedIsRotate);
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), 0u);
    // Rect records were reset
    EXPECT_FALSE(transaction_->containerBounds_.valid);
    EXPECT_FALSE(transaction_->childBounds_.valid);
    EXPECT_FALSE(transaction_->childVideoBounds_.valid);
    // Rotation transaction consumed
    EXPECT_EQ(transaction_->GetRotationTransaction(), nullptr);
    EXPECT_FALSE(transaction_->isRotate_);

    transaction_->uiContext_ = nullptr;
    manager.isMultiInstanceOpen_ = false;
}

/**
 * @tc.name: SurfaceTransaction_Commit_RotationNotChanging_041
 * @tc.desc: Test Commit with a pending rotation transaction whose target keeps the
 *           same orientation (no rotation changing): the deferred bounds commands are
 *           executed immediately with isRotate=false and isRotate_ stays false.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_Commit_RotationNotChanging_041, TestSize.Level1)
{
    SurfaceControl::connectToRender_ = nullptr;

    auto& manager = OHOS::Rosen::RSUIContextManager::MutableInstance();
    manager.isMultiInstanceOpen_ = true;
    sptr<IRemoteObject> mockRemote = new OHOS::IPCObjectStub();
    auto uiContext = manager.CreateRSUIContext(mockRemote);
    ASSERT_NE(uiContext, nullptr);
    transaction_->uiContext_ = uiContext;

    OHOS::Rosen::RSSurfaceNodeConfig config;
    config.SurfaceNodeName = "delegate_container";
    auto surfaceNode = OHOS::Rosen::RSSurfaceNode::Create(config, false);
    ASSERT_NE(surfaceNode, nullptr);
    sptr<SurfaceControl> ctrl = new SurfaceControl(std::move(surfaceNode), nullptr, false, 0, false);
    ASSERT_NE(ctrl, nullptr);

    // Staged landscape, target also landscape: rotation NOT changing
    ctrl->surfaceNode_->SetBounds(0.0f, 0.0f, 1280.0f, 720.0f);
    transaction_->containerBounds_.surface = wptr<SurfaceControl>(ctrl.GetRefPtr());
    transaction_->containerBounds_.rect = { 0.0f, 0.0f, 1920.0f, 1080.0f };
    transaction_->containerBounds_.valid = true;

    transaction_->SetRotationTransaction(std::make_shared<Rosen::RSTransaction>());

    bool receivedIsRotate = true;
    transaction_->boundsChangeCommands_.push_back([&receivedIsRotate](bool isRotate) {
        receivedIsRotate = isRotate;
    });

    transaction_->Commit();
    // No rotation changing: bounds commands executed immediately with isRotate=false
    EXPECT_FALSE(receivedIsRotate);
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), 0u);
    EXPECT_FALSE(transaction_->isRotate_);
    // The rotation transaction is still pending (not consumed by an animation)
    EXPECT_NE(transaction_->GetRotationTransaction(), nullptr);

    transaction_->containerBounds_ = {};
    transaction_->uiContext_ = nullptr;
    manager.isMultiInstanceOpen_ = false;
}

/**
 * @tc.name: SurfaceTransaction_CommitRotationEndToEnd_042
 * @tc.desc: Test the full rotation flow through the SurfaceControlUtils::Transaction
 *           wrapper: Commit defers the bounds commands when a rotation is pending,
 *           then the wrapper's RunRotationAnimation consumes the rotation and runs
 *           the deferred commands with isRotate=true, resetting the rect records.
 * @tc.type: FUNC
 * @tc.require: issueNumber
 */
HWTEST_F(SurfaceTransactionTest, SurfaceTransaction_CommitRotationEndToEnd_042, TestSize.Level1)
{
    SurfaceControl::connectToRender_ = nullptr;

    auto& manager = OHOS::Rosen::RSUIContextManager::MutableInstance();
    manager.isMultiInstanceOpen_ = true;
    sptr<IRemoteObject> mockRemote = new OHOS::IPCObjectStub();
    auto uiContext = manager.CreateRSUIContext(mockRemote);
    ASSERT_NE(uiContext, nullptr);
    transaction_->uiContext_ = uiContext;

    OHOS::Rosen::RSSurfaceNodeConfig config;
    config.SurfaceNodeName = "delegate_container";
    auto surfaceNode = OHOS::Rosen::RSSurfaceNode::Create(config, false);
    ASSERT_NE(surfaceNode, nullptr);
    sptr<SurfaceControl> ctrl = new SurfaceControl(std::move(surfaceNode), nullptr, false, 0, false);
    ASSERT_NE(ctrl, nullptr);

    // Staged landscape, target portrait: rotation changing
    ctrl->surfaceNode_->SetBounds(0.0f, 0.0f, 1280.0f, 720.0f);
    transaction_->containerBounds_.surface = wptr<SurfaceControl>(ctrl.GetRefPtr());
    transaction_->containerBounds_.rect = { 0.0f, 0.0f, 720.0f, 1280.0f };
    transaction_->containerBounds_.valid = true;

    transaction_->SetRotationTransaction(std::make_shared<Rosen::RSTransaction>());

    bool receivedIsRotate = false;
    transaction_->boundsChangeCommands_.push_back([&receivedIsRotate](bool isRotate) {
        receivedIsRotate = isRotate;
    });

    // The wrapper runs Commit and then RunRotationAnimation
    SurfaceControlUtils::Transaction::Commit(reinterpret_cast<OH_SurfaceTransaction*>(transaction_));

    // The animation consumed the rotation and executed the deferred command
    EXPECT_TRUE(receivedIsRotate);
    EXPECT_EQ(transaction_->boundsChangeCommands_.size(), 0u);
    EXPECT_FALSE(transaction_->isRotate_);
    EXPECT_EQ(transaction_->GetRotationTransaction(), nullptr);
    EXPECT_FALSE(transaction_->containerBounds_.valid);

    transaction_->uiContext_ = nullptr;
    manager.isMultiInstanceOpen_ = false;
}

} // namespace OHOS::NWeb

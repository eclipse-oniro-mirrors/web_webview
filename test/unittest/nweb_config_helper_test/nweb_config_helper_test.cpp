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

#include <cstring>
#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include <memory>
#include <unordered_map>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include "parameters.h"

#define private public
#include "nweb.h"
#include "nweb_adapter_helper.h"
#include "nweb_c_api.h"
#include "nweb_config_helper.h"
#include "nweb_helper.h"
#include "nweb_init_params.h"
#include "application_context.h"
#include "scene_board_judgement.h"


using namespace testing;
using namespace testing::ext;
using namespace OHOS::NWeb;
using namespace OHOS::AbilityRuntime;

namespace OHOS {

namespace AbilityRuntime {
std::shared_ptr<ApplicationContext> g_applicationContext = nullptr;
std::shared_ptr<ApplicationContext> Context::GetApplicationContext()
{
    return g_applicationContext;
}
} // namespace AbilityRuntime

namespace NWebConfig {

const auto XML_ATTR_NAME = "name";
const auto XML_BUNDLE_NAME = "bundle_name";
const auto XML_ENABLE_WINDOW_ORIENTATION = "enable_window_orientation";
const std::string WEB_LTPO_STRATEGY = "ltpo_strategy";
const std::string WEB_LOAD_URL_STRATEGY = "load_url_strategy";
const std::string WEB_LOAD_URL_CONFIG = "load_url_config";
const std::string WEB_PARTIAL_DRAW = "partial_draw";
const std::string WEB_PARTIAL_DRAW_CONFIG = "partial_draw_config";
const std::string WEB_DVSYNC_SWITCH = "dvsync_switch";

class MockNWebConfigHelper : public NWebConfigHelper {
public:
    MOCK_METHOD1(ParseConfig, void(std::shared_ptr<NWebEngineInitArgsImpl> initArgs));
    MOCK_METHOD1(ParseNWebLTPOConfig, void(xmlNodePtr nodePtr));
    MOCK_METHOD2(ParseDeleteConfig, void(const xmlNodePtr &rootPtr,
        std::shared_ptr<NWebEngineInitArgsImpl> initArgs));
    MOCK_METHOD3(ParseWebConfigXml, void(const std::string& configFilePath,
        std::shared_ptr<NWebEngineInitArgsImpl> initArgs,
        WebConfigParseContext &parseContext));
};

class ApplicationContextMock : public AbilityRuntime::ApplicationContext {
public:
    MOCK_CONST_METHOD0(GetBundleName, std::string());
};

class NWebConfigHelperTest : public ::testing::Test {
protected:
    std::shared_ptr<NWebEngineInitArgsImpl> initArgs = std::make_shared<NWebEngineInitArgsImpl>();
    NWebConfigHelper::WebConfigParseContext parseContext;
    xmlNodePtr rootElement;
    xmlNodePtr childNodePtr;
    std::unique_ptr<xmlChar[]> content;
    NWebConfigHelper &helper = NWebConfigHelper::Instance();
    void SetUp() override
    {
        parseContext = NWebConfigHelper::WebConfigParseContext();
        rootElement = xmlNewNode(NULL, BAD_CAST "root");
        childNodePtr = xmlNewNode(NULL, BAD_CAST "child");
        int contentSize = 10;
        content = std::make_unique<xmlChar[]>(contentSize);
    }
    void TearDown() override {
        if (rootElement != nullptr) {
            xmlFreeNode(rootElement);
        }
        if (childNodePtr != nullptr) {
            xmlFreeNode(childNodePtr);
        }
    }
};

/**
 * @tc.name: ParseWebConfigXml_FileNotFound
 * @tc.desc: ParseWebConfigXml.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, ParseWebConfigXml_FileNotFound, TestSize.Level0)
{
    std::string configFilePath = "nonexistent.xml";
    EXPECT_NE(initArgs, nullptr);
    NWebConfigHelper::Instance().ParseWebConfigXml(configFilePath, initArgs, parseContext);
}

/**
 * @tc.name: ParseWebConfigXml_ValidOrientationConfig
 * @tc.desc: ParseWebConfigXml.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, ParseWebConfigXml_ValidOrientationConfig, TestSize.Level0)
{
    std::string configFilePath = "valid_orientation.xml";
    EXPECT_NE(initArgs, nullptr);
    NWebConfigHelper::Instance().ParseWebConfigXml(configFilePath, initArgs, parseContext);
}

/**
 * @tc.name: GetPerfConfig_ShouldReturnEmptyVector_WhenSettingNameNotExist
 * @tc.desc: GetPerfConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, GetPerfConfig_ShouldReturnEmptyVector_WhenSettingNameNotExist, TestSize.Level0)
{
    std::string settingName = "NonExistentSetting";
    std::vector<FrameRateSetting> result = NWebConfigHelper::Instance().GetPerfConfig(settingName);
    EXPECT_TRUE(result.empty());
}

/**
 * @tc.name: ParsePerfConfig_ShouldReturnEmptyString_WhenConfigNotFound
 * @tc.desc: ParsePerfConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, ParsePerfConfig_ShouldReturnEmptyString_WhenConfigNotFound, TestSize.Level0)
{
    std::string configNodeName = "non_existent_config";
    std::string argsNodeName = "non_existent_args";
    std::string result = NWebConfigHelper::Instance().ParsePerfConfig(configNodeName, argsNodeName);
    EXPECT_EQ(result, "");
}

/**
 * @tc.name: ParsePerfConfig_ShouldReturnValue_WhenConfigFound
 * @tc.desc: ParsePerfConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, ParsePerfConfig_ShouldReturnValue_WhenConfigFound, TestSize.Level0)
{
    std::string configNodeName = "existent_config";
    std::string argsNodeName = "existent_args";
    std::string expectedValue = "expected_value";
    NWebConfigHelper::Instance().perfConfig_[configNodeName + "/" + argsNodeName] = expectedValue;
    std::string result = NWebConfigHelper::Instance().ParsePerfConfig(configNodeName, argsNodeName);
    EXPECT_EQ(result, expectedValue);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLTPOStrategy_001
 * @tc.desc: ParseNWebLTPOStrategy when nodePtr is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLTPOStrategy_001, TestSize.Level1)
{
    xmlNodePtr nodePtr = nullptr;
    NWebConfigHelper::Instance().ltpoStrategy_ = 100;
    xmlChar *content = xmlNodeGetContent(nodePtr);
    EXPECT_EQ(content, nullptr);
    NWebConfigHelper::Instance().ParseNWebLTPOStrategy(nodePtr);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoStrategy_, 100);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLTPOStrategy_002
 * @tc.desc: ParseNWebLTPOStrategy when nodePtr'value is 3.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLTPOStrategy_002, TestSize.Level1)
{
    const char * xmlContent = "<property_animation_dynamic_settings>\n"
                               "<DynamicSettings name=\"ltpo_strategy\">3</DynamicSettings>\n"
                              "</property_animation_dynamic_settings>";
    
    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().ltpoStrategy_ = 100;

    for (xmlNodePtr curNodePtr = nodePtr->xmlChildrenNode; curNodePtr; curNodePtr = curNodePtr->next) {
        if (curNodePtr->name == nullptr || curNodePtr->type == XML_COMMENT_NODE) {
            continue;
        }
        char* namePtr = (char *)xmlGetProp(curNodePtr, BAD_CAST("name"));
        if (namePtr == nullptr) {
            continue;
        }
        std::string settingName(namePtr);
        xmlFree(namePtr);
        if (settingName == WEB_LTPO_STRATEGY) {
            NWebConfigHelper::Instance().ParseNWebLTPOStrategy(curNodePtr);
            break;
        }
    }
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoStrategy_, 3);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLTPOStrategy_003
 * @tc.desc: ParseNWebLTPOStrategy when nodePtr'value is 0.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLTPOStrategy_003, TestSize.Level1)
{
    const char * xmlContent = "<property_animation_dynamic_settings>\n"
                               "<DynamicSettings name=\"ltpo_strategy\">0</DynamicSettings>\n"
                              "</property_animation_dynamic_settings>";
    
    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().ltpoStrategy_ = 100;

    for (xmlNodePtr curNodePtr = nodePtr->xmlChildrenNode; curNodePtr; curNodePtr = curNodePtr->next) {
        if (curNodePtr->name == nullptr || curNodePtr->type == XML_COMMENT_NODE) {
            continue;
        }
        char* namePtr = (char *)xmlGetProp(curNodePtr, BAD_CAST("name"));
        if (namePtr == nullptr) {
            continue;
        }
        std::string settingName(namePtr);
        xmlFree(namePtr);
        if (settingName == WEB_LTPO_STRATEGY) {
            NWebConfigHelper::Instance().ParseNWebLTPOStrategy(curNodePtr);
            break;
        }
    }
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoStrategy_, 0);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebDvsyncSwitch_001
 * @tc.desc: ParseNWebDvsyncSwitch when nodePtr is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebDvsyncSwitch_001, TestSize.Level1)
{
    xmlNodePtr nodePtr = nullptr;
    NWebConfigHelper::Instance().dvsyncSwitch_ = true;
    xmlChar *content = xmlNodeGetContent(nodePtr);
    EXPECT_EQ(content, nullptr);
    NWebConfigHelper::Instance().ParseNWebDvsyncSwitch(nodePtr);
    EXPECT_EQ(NWebConfigHelper::Instance().dvsyncSwitch_, true);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebDvsyncSwitch_002
 * @tc.desc: ParseNWebDvsyncSwitch when nodePtr is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebDvsyncSwitch_002, TestSize.Level1)
{
    xmlNodePtr nodePtr = nullptr;
    NWebConfigHelper::Instance().dvsyncSwitch_ = false;
    xmlChar *content = xmlNodeGetContent(nodePtr);
    EXPECT_EQ(content, nullptr);
    NWebConfigHelper::Instance().ParseNWebDvsyncSwitch(nodePtr);
    EXPECT_EQ(NWebConfigHelper::Instance().dvsyncSwitch_, false);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebDvsyncSwitch_003
 * @tc.desc: ParseNWebDvsyncSwitch when nodePtr'value is 1.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebDvsyncSwitch_003, TestSize.Level1)
{
    const char * xmlContent = "<dvsync_config>\n"
                               "<DvsyncSettings name=\"dvsync_switch\">1</DvsyncSettings>\n"
                              "</dvsync_config>";
    
    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().dvsyncSwitch_ = 0;

    for (xmlNodePtr curNodePtr = nodePtr->xmlChildrenNode; curNodePtr; curNodePtr = curNodePtr->next) {
        if (curNodePtr->name == nullptr || curNodePtr->type == XML_COMMENT_NODE) {
            continue;
        }
        char* namePtr = (char *)xmlGetProp(curNodePtr, BAD_CAST("name"));
        if (namePtr == nullptr) {
            continue;
        }
        std::string settingName(namePtr);
        xmlFree(namePtr);
        if (settingName == WEB_DVSYNC_SWITCH) {
            NWebConfigHelper::Instance().ParseNWebDvsyncSwitch(curNodePtr);
            break;
        }
    }
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().dvsyncSwitch_, 1);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebDvsyncSwitch_004
 * @tc.desc: ParseNWebDvsyncSwitch when nodePtr'value is 0.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebDvsyncSwitch_004, TestSize.Level1)
{
    const char* xmlContent = "<dvsync_config>\n"
                              "<DvsyncSettings name=\"dvsync_switch\">0</DvsyncSettings>\n"
                             "</dvsync_config>";
    
    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().dvsyncSwitch_ = 1;

    for (xmlNodePtr curNodePtr = nodePtr->xmlChildrenNode; curNodePtr; curNodePtr = curNodePtr->next) {
        if (curNodePtr->name == nullptr || curNodePtr->type == XML_COMMENT_NODE) {
            continue;
        }
        char* namePtr = (char *)xmlGetProp(curNodePtr, BAD_CAST("name"));
        if (namePtr == nullptr) {
            continue;
        }
        std::string settingName(namePtr);
        xmlFree(namePtr);
        if (settingName == WEB_DVSYNC_SWITCH) {
            NWebConfigHelper::Instance().ParseNWebDvsyncSwitch(curNodePtr);
            break;
        }
    }
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().dvsyncSwitch_, 0);
}

/**
 * @tc.name: ParsePerfConfig_NullNode
 * @tc.desc: ParsePerfConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, ParsePerfConfig_NullNode, TestSize.Level0)
{
    xmlNodePtr node = xmlNewNode(nullptr, BAD_CAST "node");
    NWebConfigHelper::Instance().ParsePerfConfig(node);
    EXPECT_FALSE(NWebConfigHelper::Instance().perfConfig_.empty());
}

/**
 * @tc.name: ParsePerfConfig_CommentNode
 * @tc.desc: ParsePerfConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, ParsePerfConfig_CommentNode, TestSize.Level0)
{
    xmlNodePtr node = xmlNewNode(nullptr, BAD_CAST "comment");
    NWebConfigHelper::Instance().ParsePerfConfig(node);
    EXPECT_FALSE(NWebConfigHelper::Instance().perfConfig_.empty());
    xmlFreeNode(node);
}

/**
 * @tc.name: ParseDeleteConfig_NullRootPtr
 * @tc.desc: ParseDeleteConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, ParseDeleteConfig_NullRootPtr, TestSize.Level0)
{
    xmlNodePtr rootPtr = xmlNewNode(nullptr, BAD_CAST "valid");
    xmlNodePtr childNodePtr = xmlNewNode(nullptr, BAD_CAST "child");
    EXPECT_NE(rootPtr, nullptr);
    EXPECT_NE(childNodePtr, nullptr);
    xmlAddChild(rootPtr, childNodePtr);
    NWebConfigHelper::Instance().ParseDeleteConfig(rootPtr, initArgs);
}

/**
 * @tc.name: ParseDeleteConfig_ValidNode
 * @tc.desc: ParseDeleteConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, ParseDeleteConfig_ValidNode, TestSize.Level0)
{
    xmlNodePtr rootPtr = xmlNewNode(nullptr, BAD_CAST "valid");
    xmlNodePtr childNodePtr = xmlNewNode(nullptr, BAD_CAST "child");
    EXPECT_NE(rootPtr, nullptr);
    EXPECT_NE(childNodePtr, nullptr);
    xmlAddChild(rootPtr, childNodePtr);
    xmlChar *content = xmlNodeGetContent(childNodePtr);
    xmlNodeSetContent(childNodePtr, content);
    xmlFree(content);
    NWebConfigHelper::Instance().ParseDeleteConfig(rootPtr, initArgs);
}

/**
 * @tc.name: ParseDeleteConfig_InvalidChildNode
 * @tc.desc: ParseDeleteConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, ParseDeleteConfig_InvalidChildNode, TestSize.Level0)
{
    xmlNodePtr rootPtr = xmlNewNode(nullptr, BAD_CAST "valid");
    xmlNodePtr childNodePtr = xmlNewNode(nullptr, BAD_CAST "invalid");
    EXPECT_NE(rootPtr, nullptr);
    EXPECT_NE(childNodePtr, nullptr);
    xmlAddChild(rootPtr, childNodePtr);
    NWebConfigHelper::Instance().ParseDeleteConfig(rootPtr, initArgs);
}

/**
 * @tc.name: ParseDeleteConfig_NullContent
 * @tc.desc: ParseDeleteConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, ParseDeleteConfig_NullContent, TestSize.Level0)
{
    xmlNodePtr rootPtr = xmlNewNode(nullptr, BAD_CAST "valid");
    xmlNodePtr childNodePtr = xmlNewNode(nullptr, BAD_CAST "child");
    EXPECT_NE(rootPtr, nullptr);
    EXPECT_NE(childNodePtr, nullptr);
    xmlAddChild(rootPtr, childNodePtr);
    NWebConfigHelper::Instance().ParseDeleteConfig(rootPtr, initArgs);
}

/**
 * @tc.name: ParseDeleteConfig_NotFoundConfig
 * @tc.desc: ParseDeleteConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, ParseDeleteConfig_NotFoundConfig, TestSize.Level0)
{
    xmlNodePtr rootPtr = xmlNewNode(nullptr, BAD_CAST "valid");
    xmlNodePtr childNodePtr = xmlNewNode(nullptr, BAD_CAST "child");
    EXPECT_NE(rootPtr, nullptr);
    EXPECT_NE(childNodePtr, nullptr);
    xmlAddChild(rootPtr, childNodePtr);
    xmlChar *content = xmlNodeGetContent(childNodePtr);
    xmlNodeSetContent(childNodePtr, content);
    xmlFree(content);
    NWebConfigHelper::Instance().ParseDeleteConfig(rootPtr, initArgs);
}

/**
 * @tc.name: ParseDeleteConfig_EmptyParam
 * @tc.desc: ParseDeleteConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, ParseDeleteConfig_EmptyParam, TestSize.Level0)
{
    xmlNodePtr rootPtr = xmlNewNode(nullptr, BAD_CAST "valid");
    xmlNodePtr childNodePtr = xmlNewNode(nullptr, BAD_CAST "child");
    EXPECT_NE(rootPtr, nullptr);
    EXPECT_NE(childNodePtr, nullptr);
    xmlAddChild(rootPtr, childNodePtr);
    xmlChar *content = xmlNodeGetContent(childNodePtr);
    xmlNodeSetContent(childNodePtr, content);
    xmlFree(content);
    NWebConfigHelper::Instance().ParseDeleteConfig(rootPtr, initArgs);
}

/**
 * @tc.name: ParseWindowOrientationConfig_WhenNodeIsComment
 * @tc.desc: ParseDeleteConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest,
    ParseWindowOrientationConfig_WhenNodeIsComment, TestSize.Level0) {
    xmlNodePtr nodePtr = xmlNewNode(nullptr, BAD_CAST "testNode");
    EXPECT_NE(nodePtr, nullptr);
    nodePtr->type = xmlElementType::XML_COMMENT_NODE;
    NWebConfigHelper::Instance().ParseWindowOrientationConfig(nodePtr, parseContext);
    EXPECT_TRUE(parseContext.windowOrientationValue.empty());
}

/**
 * @tc.name: ParseWindowOrientationConfig_WhenBundleNameOrOrientationIsMissing
 * @tc.desc: ParseWindowOrientationConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest,
    ParseWindowOrientationConfig_WhenBundleNameOrOrientationIsMissing, TestSize.Level0) {
    xmlNodePtr nodePtr = xmlNewNode(nullptr, BAD_CAST "testNode");
    EXPECT_NE(nodePtr, nullptr);
    nodePtr->properties = nullptr;
    NWebConfigHelper::Instance().ParseWindowOrientationConfig(nodePtr, parseContext);
    EXPECT_TRUE(parseContext.windowOrientationValue.empty());
}

/**
 * @tc.name: ParseWindowOrientationConfig_WhenBundleNameMatchesAndOrientationIsTure
 * @tc.desc: ParseWindowOrientationConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest,
    ParseWindowOrientationConfig_WhenBundleNameMatchesAndOrientationIsTure, TestSize.Level0) {
    xmlNodePtr rootNode = xmlNewNode(nullptr, BAD_CAST "root");
    xmlNodePtr configNode = xmlNewNode(nullptr, BAD_CAST "window_orientation");
    EXPECT_NE(rootNode, nullptr);
    EXPECT_NE(configNode, nullptr);
    xmlAddChild(rootNode, configNode);
    xmlNewProp(configNode, BAD_CAST(XML_BUNDLE_NAME), BAD_CAST("testBundleName"));
    xmlNewProp(configNode, BAD_CAST(XML_ENABLE_WINDOW_ORIENTATION), BAD_CAST("true"));

    g_applicationContext.reset();
    ApplicationContextMock* contextMock = new ApplicationContextMock();
    EXPECT_NE(contextMock, nullptr);
    EXPECT_CALL(*contextMock, GetBundleName()).Times(1).WillRepeatedly(::testing::Return("testBundleName"));
    EXPECT_EQ(g_applicationContext, nullptr);
    g_applicationContext.reset(contextMock);
    EXPECT_NE(g_applicationContext, nullptr);

    NWebConfigHelper::Instance().ParseWindowOrientationConfig(rootNode, parseContext);
    EXPECT_EQ(parseContext.windowOrientationValue, "true");
    g_applicationContext.reset();
    EXPECT_EQ(g_applicationContext, nullptr);
    xmlFreeNode(rootNode);
}

/**
 * @tc.name: ParseWindowOrientationConfig_WhenBundleNameMatchesAndOrientationIsFalse
 * @tc.desc: ParseWindowOrientationConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest,
    ParseWindowOrientationConfig_WhenBundleNameMatchesAndOrientationIsFalse, TestSize.Level0) {
    xmlNodePtr rootNode = xmlNewNode(nullptr, BAD_CAST "root");
    xmlNodePtr configNode = xmlNewNode(nullptr, BAD_CAST "window_orientation");
    EXPECT_NE(rootNode, nullptr);
    EXPECT_NE(configNode, nullptr);
    xmlAddChild(rootNode, configNode);
    xmlNewProp(configNode, BAD_CAST(XML_BUNDLE_NAME), BAD_CAST("testBundleName"));
    xmlNewProp(configNode, BAD_CAST(XML_ENABLE_WINDOW_ORIENTATION), BAD_CAST("false"));

    g_applicationContext.reset();
    ApplicationContextMock* contextMock = new ApplicationContextMock();
    EXPECT_NE(contextMock, nullptr);
    EXPECT_CALL(*contextMock, GetBundleName()).Times(1).WillRepeatedly(::testing::Return("testBundleName"));
    EXPECT_EQ(g_applicationContext, nullptr);
    g_applicationContext.reset(contextMock);
    EXPECT_NE(g_applicationContext, nullptr);

    NWebConfigHelper::Instance().ParseWindowOrientationConfig(rootNode, parseContext);
    EXPECT_EQ(parseContext.windowOrientationValue, "false");
    g_applicationContext.reset();
    EXPECT_EQ(g_applicationContext, nullptr);
    xmlFreeNode(rootNode);
}

/**
 * @tc.name: ParseWindowOrientationConfig_WhenBundleNameMatchesAndOrientationIsInvalid
 * @tc.desc: ParseWindowOrientationConfig.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest,
    ParseWindowOrientationConfig_WhenBundleNameMatchesAndOrientationIsInvalid, TestSize.Level0) {
    xmlNodePtr rootNode = xmlNewNode(nullptr, BAD_CAST "root");
    xmlNodePtr configNode = xmlNewNode(nullptr, BAD_CAST "window_orientation");
    EXPECT_NE(rootNode, nullptr);
    EXPECT_NE(configNode, nullptr);
    xmlAddChild(rootNode, configNode);
    xmlNewProp(configNode, BAD_CAST(XML_BUNDLE_NAME), BAD_CAST("testBundleName"));
    xmlNewProp(configNode, BAD_CAST(XML_ENABLE_WINDOW_ORIENTATION), BAD_CAST("invalidValue"));

    g_applicationContext.reset();
    ApplicationContextMock* contextMock = new ApplicationContextMock();
    EXPECT_NE(contextMock, nullptr);
    EXPECT_CALL(*contextMock, GetBundleName()).Times(1).WillRepeatedly(::testing::Return("testBundleName"));
    EXPECT_EQ(g_applicationContext, nullptr);
    g_applicationContext.reset(contextMock);
    EXPECT_NE(g_applicationContext, nullptr);

    NWebConfigHelper::Instance().ParseWindowOrientationConfig(rootNode, parseContext);
    EXPECT_TRUE(parseContext.windowOrientationValue.empty());

    g_applicationContext.reset();
    EXPECT_EQ(g_applicationContext, nullptr);
    xmlFreeNode(rootNode);
}

/**
 * @tc.name  : safeGetPropAsInt_ShouldReturnDefaultValue_WhenPropNotExist
 * @tc.number: OHOS_NWEB_001
 * @tc.desc  : Test safeGetPropAsInt function when the property does not exist.
 */
HWTEST_F(NWebConfigHelperTest, safeGetPropAsInt_ShouldReturnDefaultValue_WhenPropNotExist,
    testing::ext::TestSize.Level0)
{
    int defaultValue = 10;
    int result = NWebConfigHelper::Instance().safeGetPropAsInt(rootElement,
      BAD_CAST "non_existent_prop", defaultValue);
    EXPECT_EQ(result, defaultValue);
}

/**
 * @tc.name  : safeGetPropAsInt_ShouldReturnPropValue_WhenPropExist
 * @tc.number: OHOS_NWEB_002
 * @tc.desc  : Test safeGetPropAsInt function when the property exists.
 */
HWTEST_F(NWebConfigHelperTest, safeGetPropAsInt_ShouldReturnPropValue_WhenPropExist, testing::ext::TestSize.Level0)
{
    xmlNewProp(rootElement, BAD_CAST "test_prop", BAD_CAST "20");
    int result = NWebConfigHelper::Instance().safeGetPropAsInt(rootElement, BAD_CAST "test_prop", 10);
    EXPECT_EQ(result, 20);
}

/**
 * @tc.name  : safeGetPropAsInt_ShouldReturnDefaultValue_WhenPropValueNotInt
 * @tc.number: OHOS_NWEB_003
 * @tc.desc  : Test safeGetPropAsInt function when the property value is not an integer.
 */
HWTEST_F(NWebConfigHelperTest, safeGetPropAsInt_ShouldReturnDefaultValue_WhenPropValueNotInt,
    testing::ext::TestSize.Level0)
{
    xmlNewProp(rootElement, BAD_CAST "test_prop", BAD_CAST "not_an_integer");
    int defaultValue = 0;
    int result = NWebConfigHelper::Instance().safeGetPropAsInt(rootElement, BAD_CAST "test_prop", defaultValue);
    EXPECT_EQ(result, defaultValue);
}

/**
 * @tc.name  : WriteConfigValueToSysPara_ShouldSetParameter_WhenConfigNameIsFlowBufferConfigMaxFdNumber
 * @tc.number: NWebConfigHelperTest_001
 * @tc.desc  : Test WriteConfigValueToSysPara method when configName is "flowBufferConfig/maxFdNumber"
 */
HWTEST_F(NWebConfigHelperTest,
    WriteConfigValueToSysPara_ShouldSetParameter_WhenConfigNameIsFlowBufferConfigMaxFdNumber, TestSize.Level0)
{
    std::string configName = "flowBufferConfig/maxFdNumber";
    std::string value = "1024";
    NWebConfigHelper::Instance().WriteConfigValueToSysPara(configName, value);
    std::string actualValue = OHOS::system::GetParameter("web.flowbuffer.maxfd", "");
    EXPECT_EQ(value, actualValue);
}

/**
 * @tc.name  : WriteConfigValueToSysPara_ShouldNotSetParameter_WhenConfigNameIsNotFlowBufferConfigMaxFdNumber
 * @tc.number: NWebConfigHelperTest_002
 * @tc.desc  : Test WriteConfigValueToSysPara method when configName is not "flowBufferConfig/maxFdNumber"
 */
HWTEST_F(NWebConfigHelperTest,
    WriteConfigValueToSysPara_ShouldNotSetParameter_WhenConfigNameIsNotFlowBufferConfigMaxFdNumber, TestSize.Level0)
{
    std::string configName = "someOtherConfig";
    std::string value = "1024";
    NWebConfigHelper::Instance().WriteConfigValueToSysPara(configName, value);
    std::string actualValue = OHOS::system::GetParameter("web.flowbuffer.maxfd", "");
    EXPECT_EQ(value, actualValue);
}

/**
 * @tc.name  : ParseNWebLTPOConfig_ShouldHandleInvalidNode_WhenNodeIsNull
 * @tc.number: NWebConfigHelperTest_001
 * @tc.desc  : Test when node is null then ParseNWebLTPOConfig should handle it correctly
 */
HWTEST_F(NWebConfigHelperTest, ParseNWebLTPOConfig_ShouldHandleInvalidNode_WhenNodeIsNull, TestSize.Level0)
{
    xmlNodePtr rootPtr = xmlNewNode(nullptr, BAD_CAST "valid");
    xmlNodePtr childNodePtr = xmlNewNode(nullptr, BAD_CAST "child");
    EXPECT_NE(rootPtr, nullptr);
    EXPECT_NE(childNodePtr, nullptr);
    xmlAddChild(rootPtr, childNodePtr);
    NWebConfigHelper::Instance().ParseNWebLTPOConfig(rootPtr);
}

/**
 * @tc.name  : ParseNWebLTPOConfig_ShouldHandleInvalidNode_WhenNodeIsComment
 * @tc.number: NWebConfigHelperTest_002
 * @tc.desc  : Test when node is a comment then ParseNWebLTPOConfig should handle it correctly
 */
HWTEST_F(NWebConfigHelperTest, ParseNWebLTPOConfig_ShouldHandleInvalidNode_WhenNodeIsComment, TestSize.Level0)
{
    xmlNodePtr nodePtr = xmlNewComment((xmlChar *)"This is a comment");
    xmlNodePtr childNodePtr = xmlNewNode(nullptr, BAD_CAST "child");
    EXPECT_NE(nodePtr, nullptr);
    EXPECT_NE(childNodePtr, nullptr);
    xmlAddChild(nodePtr, childNodePtr);
    NWebConfigHelper::Instance().ParseNWebLTPOConfig(nodePtr);
    xmlFreeNode(nodePtr);
}

/**
 * @tc.name  : ParseNWebLTPOConfig_ShouldHandleValidNode_WhenNameIsValid
 * @tc.number: NWebConfigHelperTest_004
 * @tc.desc  : Test when node and name are valid then ParseNWebLTPOConfig should handle it correctly
 */
HWTEST_F(NWebConfigHelperTest, ParseNWebLTPOConfig_ShouldHandleValidNode_WhenNameIsValid, TestSize.Level0)
{
    xmlNodePtr nodePtr = xmlNewNode(nullptr, BAD_CAST "testNode");
    EXPECT_NE(nodePtr, nullptr);
    xmlNewProp(nodePtr, BAD_CAST(XML_ATTR_NAME), BAD_CAST("validName"));
    NWebConfigHelper::Instance().ParseNWebLTPOConfig(nodePtr);
    xmlFreeNode(nodePtr);
}

/**
 * @tc.name  : ParseNWebLTPOConfig_ShouldHandleInvalidDynamicNode_WhenDynamicNodeIsComment
 * @tc.number: NWebConfigHelperTest_006
 * @tc.desc  : Test when dynamic node is a comment then ParseNWebLTPOConfig should handle it correctly
 */
HWTEST_F(NWebConfigHelperTest, ParseNWebLTPOConfig_ShouldHandleInvalidDynamicNode_WhenDynamicNodeIsComment,
    TestSize.Level0)
{
    xmlNodePtr nodePtr = xmlNewNode(nullptr, BAD_CAST "testNode");
    EXPECT_NE(nodePtr, nullptr);
    xmlNewProp(nodePtr, BAD_CAST(XML_ATTR_NAME), BAD_CAST("validName"));
    xmlNodePtr dynamicNodePtr = xmlNewComment((xmlChar *)"This is a comment");
    EXPECT_NE(dynamicNodePtr, nullptr);
    xmlAddChild(nodePtr, dynamicNodePtr);
    NWebConfigHelper::Instance().ParseNWebLTPOConfig(nodePtr);
    xmlFreeNode(nodePtr);
}

/**
 * @tc.name  : GetChildrenNode_ShouldReturnNode_WhenNodeExists
 * @tc.number: NWebConfigHelperTest_001
 * @tc.desc  : Test GetChildrenNode function when the node exists
 */
HWTEST_F(NWebConfigHelperTest, GetChildrenNode_ShouldReturnNode_WhenNodeExists, TestSize.Level0)
{
    xmlNodePtr rootNode = xmlNewNode(nullptr, BAD_CAST "root");
    xmlNodePtr childNode = nullptr;
    xmlAddChild(rootNode, childNode);
    xmlNodePtr resultNode = NWebConfigHelper::Instance().GetChildrenNode(rootNode, "child");
    EXPECT_EQ(resultNode, childNode);
    xmlFreeNode(rootNode);
    xmlFreeNode(childNode);
}

/**
 * @tc.name  : GetChildrenNode_ShouldReturnNull_WhenNodeNotExists
 * @tc.number: NWebConfigHelperTest_002
 * @tc.desc  : Test GetChildrenNode function when the node does not exist
 */
HWTEST_F(NWebConfigHelperTest, GetChildrenNode_ShouldReturnNull_WhenNodeNotExists, TestSize.Level0)
{
    xmlNodePtr rootNode = xmlNewNode(nullptr, BAD_CAST "root");
    xmlNodePtr childNode = nullptr;
    xmlAddChild(rootNode, childNode);
    xmlNodePtr resultNode = NWebConfigHelper::Instance().GetChildrenNode(rootNode, "non_existent_child");
    EXPECT_EQ(resultNode, nullptr);
    xmlFreeNode(rootNode);
    xmlFreeNode(childNode);
}

/**
 * @tc.name  : GetChildrenNode_ShouldReturnNull_WhenNodeNameIsEmpty
 * @tc.number: NWebConfigHelperTest_004
 * @tc.desc  : Test GetChildrenNode function when the node name is empty
 */
HWTEST_F(NWebConfigHelperTest, GetChildrenNode_ShouldReturnNull_WhenNodeNameIsEmpty, TestSize.Level0)
{
    xmlNodePtr rootNode = xmlNewNode(nullptr, BAD_CAST "root");
    xmlNodePtr resultNode = NWebConfigHelper::Instance().GetChildrenNode(rootNode, "");
    EXPECT_EQ(resultNode, nullptr);
    xmlFreeNode(rootNode);
}

/**
 * @tc.name  : ReadConfig_ShouldHandleInvalidNode_WhenNodeIsNull
 * @tc.number: NWebConfigHelperTest_001
 * @tc.desc  : Test when node is null then ReadConfig should skip the node
 */
HWTEST_F(NWebConfigHelperTest, ReadConfig_ShouldHandleInvalidNode_WhenNodeIsNull, TestSize.Level0)
{
    rootElement->xmlChildrenNode = nullptr;
    NWebConfigHelper::Instance().ReadConfig(rootElement, parseContext);
    EXPECT_EQ(initArgs->GetArgsToAdd().size(), 0);
}

/**
 * @tc.name  : ReadConfig_ShouldHandleInvalidNode_WhenNodeIsComment
 * @tc.number: NWebConfigHelperTest_002
 * @tc.desc  : Test when node is a comment then ReadConfig should skip the node
 */
HWTEST_F(NWebConfigHelperTest, ReadConfig_ShouldHandleInvalidNode_WhenNodeIsComment, TestSize.Level0)
{
    rootElement->type = xmlElementType::XML_COMMENT_NODE;
    NWebConfigHelper::Instance().ReadConfig(rootElement, parseContext);
    EXPECT_EQ(initArgs->GetArgsToAdd().size(), 0);
}

/**
 * @tc.name  : ReadConfig_ShouldHandleInvalidNode_WhenChildNodeIsNull
 * @tc.number: NWebConfigHelperTest_003
 * @tc.desc  : Test when child node is null then ReadConfig should skip the child node
 */
HWTEST_F(NWebConfigHelperTest, ReadConfig_ShouldHandleInvalidNode_WhenChildNodeIsNull, TestSize.Level0)
{
    xmlNodePtr rootElement = xmlNewNode(nullptr, BAD_CAST "root");
    xmlNodePtr childNodePtr = xmlNewNode(nullptr, BAD_CAST "child");
    rootElement->xmlChildrenNode = childNodePtr;
    childNodePtr->xmlChildrenNode = nullptr;
    NWebConfigHelper::Instance().ReadConfig(rootElement, parseContext);
    EXPECT_EQ(initArgs->GetArgsToAdd().size(), 0);
}

/**
 * @tc.name  : ReadConfig_ShouldHandleInvalidNode_WhenChildNodeIsComment
 * @tc.number: NWebConfigHelperTest_004
 * @tc.desc  : Test when child node is a comment then ReadConfig should skip the child node
 */
HWTEST_F(NWebConfigHelperTest, ReadConfig_ShouldHandleInvalidNode_WhenChildNodeIsComment, TestSize.Level0)
{
    xmlNodePtr rootElement = xmlNewNode(nullptr, BAD_CAST "root");
    xmlNodePtr childNodePtr = xmlNewNode(nullptr, BAD_CAST "child");
    rootElement->xmlChildrenNode = childNodePtr;
    childNodePtr->type = xmlElementType::XML_COMMENT_NODE;
    NWebConfigHelper::Instance().ReadConfig(rootElement, parseContext);
    EXPECT_EQ(initArgs->GetArgsToAdd().size(), 0);
}

/**
 * @tc.name  : ReadConfig_ShouldHandleInvalidNode_WhenContentIsNull
 * @tc.number: NWebConfigHelperTest_005
 * @tc.desc  : Test when content is null then ReadConfig should skip the node
 */
HWTEST_F(NWebConfigHelperTest, ReadConfig_ShouldHandleInvalidNode_WhenContentIsNull, TestSize.Level0)
{
    xmlNodePtr rootElement = xmlNewNode(nullptr, BAD_CAST "root");
    xmlNodePtr childNodePtr = xmlNewNode(nullptr, BAD_CAST "child");
    rootElement->xmlChildrenNode = childNodePtr;
    childNodePtr->xmlChildrenNode = nullptr;
    NWebConfigHelper::Instance().ReadConfig(rootElement, parseContext);
    EXPECT_EQ(initArgs->GetArgsToAdd().size(), 0);
}

/**
 * @tc.name  : ReadConfig_ShouldHandleValidNode_WhenContentIsValid
 * @tc.number: NWebConfigHelperTest_006
 * @tc.desc  : Test when content is valid then ReadConfig should add the param to initArgs
 */
HWTEST_F(NWebConfigHelperTest, ReadConfig_ShouldHandleValidNode_WhenContentIsValid, TestSize.Level0)
{
    xmlNodePtr rootElement = xmlNewNode(nullptr, BAD_CAST "root");
    xmlNodePtr childNodePtr = xmlNewNode(nullptr, BAD_CAST "child");rootElement->xmlChildrenNode = childNodePtr;
    rootElement->content = (xmlChar *)"valid_content";
    rootElement->type = XML_TEXT_NODE;
    childNodePtr->xmlChildrenNode = nullptr;
    NWebConfigHelper::Instance().ReadConfig(rootElement, parseContext);
    EXPECT_EQ(initArgs->GetArgsToAdd().size(), 0);
}

/**
 * @tc.name  : GetConfigPath_ShouldReturnSystemPath_WhenConfigPathIsInvalid
 * @tc.number: NWebConfigHelperTest_001
 * @tc.desc  : Test scenario for GetConfigPath when config path is invalid
 */
HWTEST_F(NWebConfigHelperTest, GetConfigPath_ShouldReturnSystemPath_WhenConfigPathIsInvalid, TestSize.Level0)
{
    std::string configFileName = "invalid_config_file";
    std::string expectedPath = "/system/" + configFileName;
    EXPECT_EQ(NWebConfigHelper::Instance().GetConfigPath(configFileName), expectedPath);
}

/**
 * @tc.name  : NWebConfigHelper_ReadConfigIfNeeded_ShouldParseConfig_WhenPerfConfigEmpty
 * @tc.number: NWebConfigHelper_Test_001
 * @tc.desc  : Test that ReadConfigIfNeeded parses config when perfConfig is empty
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ReadConfigIfNeeded_ShouldParseConfig_WhenPerfConfigEmpty,
    TestSize.Level0)
{
    NWebConfigHelper::Instance().perfConfig_.clear();
    EXPECT_TRUE(NWebConfigHelper::Instance().perfConfig_.empty());
    NWebConfigHelper::Instance().ReadConfigIfNeeded();
}

/**
 * @tc.name  : NWebConfigHelper_ReadConfigIfNeeded_ShouldNotParseConfig_WhenPerfConfigNotEmpty
 * @tc.number: NWebConfigHelper_Test_002
 * @tc.desc  : Test that ReadConfigIfNeeded does not parse config when perfConfig is not empty
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ReadConfigIfNeeded_ShouldNotParseConfig_WhenPerfConfigNotEmpty,
    TestSize.Level0)
{
    NWebConfigHelper::Instance().perfConfig_.insert(std::make_pair("some_config", ""));
    NWebConfigHelper::Instance().ReadConfigIfNeeded();
    MockNWebConfigHelper *mock = new MockNWebConfigHelper();
    EXPECT_CALL(*mock, ParseConfig(initArgs)).Times(0);
    delete mock;
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLoadUrlStrategy_001
 * @tc.desc: ParseNWebLoadUrlStrategy when nodePtr has comment child node.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLoadUrlStrategy_001, TestSize.Level1)
{
    const char *xmlContent = "<load_url_config>\n"
                              "<!-- this is a comment -->\n"
                             "</load_url_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().loadUrlStrategy_ = 100;

    NWebConfigHelper::Instance().ParseNWebLoadUrlStrategy(nodePtr);
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().loadUrlStrategy_, 100);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLoadUrlStrategy_002
 * @tc.desc: ParseNWebLoadUrlStrategy when child node has no name attribute.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLoadUrlStrategy_002, TestSize.Level1)
{
    const char *xmlContent = "<load_url_config>\n"
                              "<DynamicSettings>3</DynamicSettings>\n"
                             "</load_url_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().loadUrlStrategy_ = 100;

    NWebConfigHelper::Instance().ParseNWebLoadUrlStrategy(nodePtr);
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().loadUrlStrategy_, 100);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLoadUrlStrategy_003
 * @tc.desc: ParseNWebLoadUrlStrategy when name attribute is not load_url_strategy.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLoadUrlStrategy_003, TestSize.Level1)
{
    const char *xmlContent = "<load_url_config>\n"
                              "<DynamicSettings name=\"other_strategy\">3</DynamicSettings>\n"
                             "</load_url_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().loadUrlStrategy_ = 100;

    NWebConfigHelper::Instance().ParseNWebLoadUrlStrategy(nodePtr);
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().loadUrlStrategy_, 100);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLoadUrlStrategy_004
 * @tc.desc: ParseNWebLoadUrlStrategy when node content is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLoadUrlStrategy_004, TestSize.Level1)
{
    const char *xmlContent = "<load_url_config>\n"
                              "<DynamicSettings name=\"load_url_strategy\"/>\n"
                             "</load_url_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().loadUrlStrategy_ = 100;

    NWebConfigHelper::Instance().ParseNWebLoadUrlStrategy(nodePtr);
    xmlFreeDoc(doc);
    // When content is empty string, atoi returns 0
    EXPECT_EQ(NWebConfigHelper::Instance().loadUrlStrategy_, 0);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLoadUrlStrategy_005
 * @tc.desc: ParseNWebLoadUrlStrategy when value is 3.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLoadUrlStrategy_005, TestSize.Level1)
{
    const char *xmlContent = "<load_url_config>\n"
                              "<DynamicSettings name=\"load_url_strategy\">3</DynamicSettings>\n"
                             "</load_url_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().loadUrlStrategy_ = 100;

    NWebConfigHelper::Instance().ParseNWebLoadUrlStrategy(nodePtr);
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().loadUrlStrategy_, 3);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLoadUrlStrategy_006
 * @tc.desc: ParseNWebLoadUrlStrategy when value is 0.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLoadUrlStrategy_006, TestSize.Level1)
{
    const char *xmlContent = "<load_url_config>\n"
                              "<DynamicSettings name=\"load_url_strategy\">0</DynamicSettings>\n"
                             "</load_url_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().loadUrlStrategy_ = 100;

    NWebConfigHelper::Instance().ParseNWebLoadUrlStrategy(nodePtr);
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().loadUrlStrategy_, 0);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLoadUrlStrategy_007
 * @tc.desc: ParseNWebLoadUrlStrategy with multiple child nodes and load_url_strategy is the last one.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLoadUrlStrategy_007, TestSize.Level1)
{
    const char *xmlContent = "<load_url_config>\n"
                              "<DynamicSettings name=\"other1\">1</DynamicSettings>\n"
                              "<DynamicSettings name=\"other2\">2</DynamicSettings>\n"
                              "<DynamicSettings name=\"load_url_strategy\">5</DynamicSettings>\n"
                             "</load_url_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().loadUrlStrategy_ = 100;

    NWebConfigHelper::Instance().ParseNWebLoadUrlStrategy(nodePtr);
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().loadUrlStrategy_, 5);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLoadUrlStrategy_008
 * @tc.desc: ParseNWebLoadUrlStrategy with negative value.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLoadUrlStrategy_008, TestSize.Level1)
{
    const char *xmlContent = "<load_url_config>\n"
                              "<DynamicSettings name=\"load_url_strategy\">-1</DynamicSettings>\n"
                             "</load_url_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().loadUrlStrategy_ = 100;

    NWebConfigHelper::Instance().ParseNWebLoadUrlStrategy(nodePtr);
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().loadUrlStrategy_, -1);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLoadUrlStrategy_009
 * @tc.desc: ParseNWebLoadUrlStrategy with invalid non-numeric value.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLoadUrlStrategy_009, TestSize.Level1)
{
    const char *xmlContent = "<load_url_config>\n"
                              "<DynamicSettings name=\"load_url_strategy\">invalid</DynamicSettings>\n"
                             "</load_url_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().loadUrlStrategy_ = 100;

    NWebConfigHelper::Instance().ParseNWebLoadUrlStrategy(nodePtr);
    xmlFreeDoc(doc);
    // atoi returns 0 for non-numeric strings
    EXPECT_EQ(NWebConfigHelper::Instance().loadUrlStrategy_, 0);
}

/**
 * @tc.name: NWebConfigHelper_GetLoadUrlStrategy_001
 * @tc.desc: Test GetLoadUrlStrategy returns correct value.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_GetLoadUrlStrategy_001, TestSize.Level1)
{
    NWebConfigHelper::Instance().loadUrlStrategy_ = 42;
    EXPECT_EQ(NWebConfigHelper::Instance().GetLoadUrlStrategy(), 42);

    NWebConfigHelper::Instance().loadUrlStrategy_ = 0;
    EXPECT_EQ(NWebConfigHelper::Instance().GetLoadUrlStrategy(), 0);

    NWebConfigHelper::Instance().loadUrlStrategy_ = -5;
    EXPECT_EQ(NWebConfigHelper::Instance().GetLoadUrlStrategy(), -5);
}

/**
 * @tc.name: NWebConfigHelper_ParseWebConfigXml_LoadUrlConfig_001
 * @tc.desc: ParseWebConfigXml with valid load_url_config node.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseWebConfigXml_LoadUrlConfig_001, TestSize.Level1)
{
    const char *xmlContent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                             "<WEB>\n"
                              "<load_url_config>\n"
                              "<DynamicSettings name=\"load_url_strategy\">7</DynamicSettings>\n"
                              "</load_url_config>\n"
                             "</WEB>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);

    std::string tempConfigPath = "/data/local/tmp/test_load_url_config_001.xml";
    FILE *file = fopen(tempConfigPath.c_str(), "w");
    EXPECT_NE(file, nullptr);
    fprintf(file, "%s", xmlContent);
    fclose(file);

    NWebConfigHelper::Instance().loadUrlStrategy_ = 100;
    NWebConfigHelper::Instance().ParseWebConfigXml(tempConfigPath, initArgs, parseContext);

    EXPECT_EQ(NWebConfigHelper::Instance().loadUrlStrategy_, 7);

    // Cleanup
    remove(tempConfigPath.c_str());
    xmlFreeDoc(doc);
}

/**
 * @tc.name: NWebConfigHelper_ParseWebConfigXml_LoadUrlConfig_002
 * @tc.desc: ParseWebConfigXml without load_url_config node.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseWebConfigXml_LoadUrlConfig_002, TestSize.Level1)
{
    const char *xmlContent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                             "<WEB>\n"
                              "<initConfig>\n"
                              "<renderConfig>\n"
                              "<renderProcessCount>20</renderProcessCount>\n"
                              "</renderConfig>\n"
                              "</initConfig>\n"
                             "</WEB>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);

    std::string tempConfigPath = "/data/local/tmp/test_load_url_config_002.xml";
    FILE *file = fopen(tempConfigPath.c_str(), "w");
    EXPECT_NE(file, nullptr);
    fprintf(file, "%s", xmlContent);
    fclose(file);

    NWebConfigHelper::Instance().loadUrlStrategy_ = 100;
    NWebConfigHelper::Instance().ParseWebConfigXml(tempConfigPath, initArgs, parseContext);

    // loadUrlStrategy_ should remain unchanged when load_url_config node is absent
    EXPECT_EQ(NWebConfigHelper::Instance().loadUrlStrategy_, 100);

    // Cleanup
    remove(tempConfigPath.c_str());
    xmlFreeDoc(doc);
}

/**
 * @tc.name: NWebConfigHelper_ParseWebConfigXml_LoadUrlConfig_003
 * @tc.desc: ParseWebConfigXml with empty load_url_config node.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseWebConfigXml_LoadUrlConfig_003, TestSize.Level1)
{
    const char *xmlContent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                             "<WEB>\n"
                              "<load_url_config>\n"
                              "</load_url_config>\n"
                             "</WEB>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);

    std::string tempConfigPath = "/data/local/tmp/test_load_url_config_003.xml";
    FILE *file = fopen(tempConfigPath.c_str(), "w");
    EXPECT_NE(file, nullptr);
    fprintf(file, "%s", xmlContent);
    fclose(file);

    NWebConfigHelper::Instance().loadUrlStrategy_ = 100;
    NWebConfigHelper::Instance().ParseWebConfigXml(tempConfigPath, initArgs, parseContext);

    // loadUrlStrategy_ should remain unchanged when load_url_config is empty
    EXPECT_EQ(NWebConfigHelper::Instance().loadUrlStrategy_, 100);

    // Cleanup
    remove(tempConfigPath.c_str());
    xmlFreeDoc(doc);
}

/**
 * @tc.name: NWebConfigHelper_ParseWebConfigXml_LoadUrlConfig_004
 * @tc.desc: ParseWebConfigXml with comment in load_url_config node.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseWebConfigXml_LoadUrlConfig_004, TestSize.Level1)
{
    const char *xmlContent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                             "<WEB>\n"
                              "<load_url_config>\n"
                              "<!-- this is a comment -->\n"
                              "<DynamicSettings name=\"load_url_strategy\">2</DynamicSettings>\n"
                              "</load_url_config>\n"
                             "</WEB>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);

    std::string tempConfigPath = "/data/local/tmp/test_load_url_config_004.xml";
    FILE *file = fopen(tempConfigPath.c_str(), "w");
    EXPECT_NE(file, nullptr);
    fprintf(file, "%s", xmlContent);
    fclose(file);

    NWebConfigHelper::Instance().loadUrlStrategy_ = 100;
    NWebConfigHelper::Instance().ParseWebConfigXml(tempConfigPath, initArgs, parseContext);

    // Should skip comment and parse the valid node
    EXPECT_EQ(NWebConfigHelper::Instance().loadUrlStrategy_, 2);

    // Cleanup
    remove(tempConfigPath.c_str());
    xmlFreeDoc(doc);
}

/**
 * @tc.name: NWebConfigHelper_GetLTPOIntConfig_001
 * @tc.desc: Test GetLTPOIntConfig returns correct value for existing config.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_GetLTPOIntConfig_001, TestSize.Level1)
{
    NWebConfigHelper::Instance().ltpoIntConfig_["throttle_strategy"] = 5;
    NWebConfigHelper::Instance().ltpoIntConfig_["throttle_timeout"] = 3000;
    NWebConfigHelper::Instance().ltpoIntConfig_["throttle_ratio"] = 75;

    EXPECT_EQ(NWebConfigHelper::Instance().GetLTPOIntConfig("throttle_strategy", 0), 5);
    EXPECT_EQ(NWebConfigHelper::Instance().GetLTPOIntConfig("throttle_timeout", 0), 3000);
    EXPECT_EQ(NWebConfigHelper::Instance().GetLTPOIntConfig("throttle_ratio", 0), 75);
}

/**
 * @tc.name: NWebConfigHelper_GetLTPOIntConfig_002
 * @tc.desc: Test GetLTPOIntConfig returns default value for non-existing config.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_GetLTPOIntConfig_002, TestSize.Level1)
{
    NWebConfigHelper::Instance().ltpoIntConfig_.clear();

    EXPECT_EQ(NWebConfigHelper::Instance().GetLTPOIntConfig("unknown_config", 0), 0);
    EXPECT_EQ(NWebConfigHelper::Instance().GetLTPOIntConfig("unknown_config", 10), 10);
    EXPECT_EQ(NWebConfigHelper::Instance().GetLTPOIntConfig("unknown_config", -5), -5);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLTPOIntConfig_001
 * @tc.desc: Test ParseNWebLTPOIntConfig with valid node.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLTPOIntConfig_001, TestSize.Level1)
{
    const char *xmlContent = "<property_animation_dynamic_settings>\n"
                               "<DynamicSettings name=\"throttle_strategy\">2</DynamicSettings>\n"
                              "</property_animation_dynamic_settings>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);

    NWebConfigHelper::Instance().ltpoIntConfig_.clear();
    NWebConfigHelper::Instance().ParseNWebLTPOConfig(nodePtr);

    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoIntConfig_["throttle_strategy"], 2);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLTPOIntConfig_002
 * @tc.desc: Test ParseNWebLTPOIntConfig with multiple throttle configs.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLTPOIntConfig_002, TestSize.Level1)
{
    const char *xmlContent = "<property_animation_dynamic_settings>\n"
                               "<DynamicSettings name=\"throttle_strategy\">1</DynamicSettings>\n"
                               "<DynamicSettings name=\"throttle_timeout\">2000</DynamicSettings>\n"
                               "<DynamicSettings name=\"throttle_ratio\">60</DynamicSettings>\n"
                              "</property_animation_dynamic_settings>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);

    NWebConfigHelper::Instance().ltpoIntConfig_.clear();
    NWebConfigHelper::Instance().ParseNWebLTPOConfig(nodePtr);

    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoIntConfig_["throttle_strategy"], 1);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoIntConfig_["throttle_timeout"], 2000);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoIntConfig_["throttle_ratio"], 60);
}

/**
 * @tc.name: NWebConfigHelper_ParseNWebLTPOIntConfig_003
 * @tc.desc: Test ParseNWebLTPOIntConfig with zero value.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseNWebLTPOIntConfig_003, TestSize.Level1)
{
    const char *xmlContent = "<property_animation_dynamic_settings>\n"
                               "<DynamicSettings name=\"throttle_strategy\">0</DynamicSettings>\n"
                               "<DynamicSettings name=\"throttle_timeout\">0</DynamicSettings>\n"
                               "<DynamicSettings name=\"throttle_ratio\">0</DynamicSettings>\n"
                              "</property_animation_dynamic_settings>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);

    NWebConfigHelper::Instance().ltpoIntConfig_.clear();
    NWebConfigHelper::Instance().ParseNWebLTPOConfig(nodePtr);

    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoIntConfig_["throttle_strategy"], 0);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoIntConfig_["throttle_timeout"], 0);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoIntConfig_["throttle_ratio"], 0);
}

/**
 * @tc.name: NWebConfigHelper_ParseWebConfigXml_LTPOIntConfig_001
 * @tc.desc: Test ParseWebConfigXml with valid throttle configs.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseWebConfigXml_LTPOIntConfig_001, TestSize.Level1)
{
    const char *xmlContent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                             "<WEB>\n"
                              "<property_animation_dynamic_settings>\n"
                              "<DynamicSettings name=\"throttle_strategy\">3</DynamicSettings>\n"
                              "<DynamicSettings name=\"throttle_timeout\">5000</DynamicSettings>\n"
                              "<DynamicSettings name=\"throttle_ratio\">80</DynamicSettings>\n"
                              "</property_animation_dynamic_settings>\n"
                             "</WEB>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);

    std::string tempConfigPath = "/data/local/tmp/test_ltpointconfig_001.xml";
    FILE *file = fopen(tempConfigPath.c_str(), "w");
    EXPECT_NE(file, nullptr);
    fprintf(file, "%s", xmlContent);
    fclose(file);

    NWebConfigHelper::Instance().ltpoIntConfig_.clear();
    NWebConfigHelper::Instance().ParseWebConfigXml(tempConfigPath, initArgs, parseContext);

    EXPECT_EQ(NWebConfigHelper::Instance().ltpoIntConfig_["throttle_strategy"], 3);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoIntConfig_["throttle_timeout"], 5000);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoIntConfig_["throttle_ratio"], 80);

    remove(tempConfigPath.c_str());
    xmlFreeDoc(doc);
}

/**
 * @tc.name: NWebConfigHelper_ParseWebConfigXml_LTPOIntConfig_002
 * @tc.desc: Test ParseWebConfigXml with mixed ltpo and throttle configs.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseWebConfigXml_LTPOIntConfig_002, TestSize.Level1)
{
    const char *xmlContent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                             "<WEB>\n"
                              "<property_animation_dynamic_settings>\n"
                              "<DynamicSettings name=\"ltpo_strategy\">4</DynamicSettings>\n"
                              "<DynamicSettings name=\"throttle_strategy\">2</DynamicSettings>\n"
                              "<DynamicSettings name=\"throttle_timeout\">4000</DynamicSettings>\n"
                              "</property_animation_dynamic_settings>\n"
                             "</WEB>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);

    std::string tempConfigPath = "/data/local/tmp/test_ltpointconfig_002.xml";
    FILE *file = fopen(tempConfigPath.c_str(), "w");
    EXPECT_NE(file, nullptr);
    fprintf(file, "%s", xmlContent);
    fclose(file);

    NWebConfigHelper::Instance().ltpoIntConfig_.clear();
    NWebConfigHelper::Instance().ltpoStrategy_ = 0;
    NWebConfigHelper::Instance().ParseWebConfigXml(tempConfigPath, initArgs, parseContext);

    EXPECT_EQ(NWebConfigHelper::Instance().ltpoStrategy_, 4);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoIntConfig_["throttle_strategy"], 2);
    EXPECT_EQ(NWebConfigHelper::Instance().ltpoIntConfig_["throttle_timeout"], 4000);

    remove(tempConfigPath.c_str());
    xmlFreeDoc(doc);
}

/**
 * @tc.name: NWebConfigHelper_ParsePartialDraw_001
 * @tc.desc: ParsePartialDraw when nodePtr has comment child node.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParsePartialDraw_001, TestSize.Level1)
{
    const char *xmlContent = "<partial_draw_config>\n"
                               "<!-- this is a comment -->\n"
                              "</partial_draw_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().partialDraw_ = "single";

    NWebConfigHelper::Instance().ParsePartialDraw(nodePtr);
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().partialDraw_, "single");
}

/**
 * @tc.name: NWebConfigHelper_ParsePartialDraw_002
 * @tc.desc: ParsePartialDraw when child node has no name attribute.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParsePartialDraw_002, TestSize.Level1)
{
    const char *xmlContent = "<partial_draw_config>\n"
                               "<partialDrawSetting>single</partialDrawSetting>\n"
                              "</partial_draw_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().partialDraw_ = "multi";

    NWebConfigHelper::Instance().ParsePartialDraw(nodePtr);
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().partialDraw_, "multi");
}

/**
 * @tc.name: NWebConfigHelper_ParsePartialDraw_003
 * @tc.desc: ParsePartialDraw when name attribute is not partial_draw.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParsePartialDraw_003, TestSize.Level1)
{
    const char *xmlContent = "<partial_draw_config>\n"
                               "<partialDrawSetting name=\"other_setting\">single</partialDrawSetting>\n"
                              "</partial_draw_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().partialDraw_ = "multi";

    NWebConfigHelper::Instance().ParsePartialDraw(nodePtr);
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().partialDraw_, "multi");
}

/**
 * @tc.name: NWebConfigHelper_ParsePartialDraw_004
 * @tc.desc: ParsePartialDraw when node content is empty.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParsePartialDraw_004, TestSize.Level1)
{
    const char *xmlContent = "<partial_draw_config>\n"
                               "<partialDrawSetting name=\"partial_draw\"/>\n"
                              "</partial_draw_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);

    NWebConfigHelper::Instance().ParsePartialDraw(nodePtr);
    xmlFreeDoc(doc);
    // Empty content is not a valid value, fallback to none
    EXPECT_EQ(NWebConfigHelper::Instance().partialDraw_, "none");
}

/**
 * @tc.name: NWebConfigHelper_ParsePartialDraw_005
 * @tc.desc: ParsePartialDraw when value is single.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParsePartialDraw_005, TestSize.Level1)
{
    const char *xmlContent = "<partial_draw_config>\n"
                               "<partialDrawSetting name=\"partial_draw\">single</partialDrawSetting>\n"
                              "</partial_draw_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);

    NWebConfigHelper::Instance().ParsePartialDraw(nodePtr);
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().partialDraw_, "single");
}

/**
 * @tc.name: NWebConfigHelper_ParsePartialDraw_006
 * @tc.desc: ParsePartialDraw when value is multi.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParsePartialDraw_006, TestSize.Level1)
{
    const char *xmlContent = "<partial_draw_config>\n"
                               "<partialDrawSetting name=\"partial_draw\">multi</partialDrawSetting>\n"
                              "</partial_draw_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);

    NWebConfigHelper::Instance().ParsePartialDraw(nodePtr);
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().partialDraw_, "multi");
}

/**
 * @tc.name: NWebConfigHelper_ParsePartialDraw_007
 * @tc.desc: ParsePartialDraw when value is none.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParsePartialDraw_007, TestSize.Level1)
{
    const char *xmlContent = "<partial_draw_config>\n"
                               "<partialDrawSetting name=\"partial_draw\">none</partialDrawSetting>\n"
                              "</partial_draw_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);
    NWebConfigHelper::Instance().partialDraw_ = "single";

    NWebConfigHelper::Instance().ParsePartialDraw(nodePtr);
    xmlFreeDoc(doc);
    EXPECT_EQ(NWebConfigHelper::Instance().partialDraw_, "none");
}

/**
 * @tc.name: NWebConfigHelper_ParsePartialDraw_008
 * @tc.desc: ParsePartialDraw when value is invalid.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParsePartialDraw_008, TestSize.Level1)
{
    const char *xmlContent = "<partial_draw_config>\n"
                               "<partialDrawSetting name=\"partial_draw\">invalid_value</partialDrawSetting>\n"
                              "</partial_draw_config>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);
    xmlNodePtr nodePtr = xmlDocGetRootElement(doc);
    EXPECT_NE(nodePtr, nullptr);

    NWebConfigHelper::Instance().ParsePartialDraw(nodePtr);
    xmlFreeDoc(doc);
    // Invalid value fallback to none
    EXPECT_EQ(NWebConfigHelper::Instance().partialDraw_, "none");
}

/**
 * @tc.name: NWebConfigHelper_GetPartialDraw_001
 * @tc.desc: Test GetPartialDraw returns parsed partialDraw_ value.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_GetPartialDraw_001, TestSize.Level1)
{
    NWebConfigHelper::Instance().partialDraw_ = "single";
    EXPECT_EQ(NWebConfigHelper::Instance().GetPartialDraw(), "single");

    NWebConfigHelper::Instance().partialDraw_ = "multi";
    EXPECT_EQ(NWebConfigHelper::Instance().GetPartialDraw(), "multi");

    NWebConfigHelper::Instance().partialDraw_ = "none";
    EXPECT_EQ(NWebConfigHelper::Instance().GetPartialDraw(), "none");
}

/**
 * @tc.name: NWebConfigHelper_ParseWebConfigXml_PartialDrawConfig_001
 * @tc.desc: Test ParseWebConfigXml with valid partial_draw config.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseWebConfigXml_PartialDrawConfig_001, TestSize.Level1)
{
    const char *xmlContent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                             "<WEB>\n"
                              "<partial_draw_config>\n"
                              "<partialDrawSetting name=\"partial_draw\">single</partialDrawSetting>\n"
                              "</partial_draw_config>\n"
                             "</WEB>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);

    std::string tempConfigPath = "/data/local/tmp/test_partialdraw_001.xml";
    FILE *file = fopen(tempConfigPath.c_str(), "w");
    EXPECT_NE(file, nullptr);
    fprintf(file, "%s", xmlContent);
    fclose(file);

    NWebConfigHelper::Instance().partialDraw_ = "none";
    NWebConfigHelper::Instance().ParseWebConfigXml(tempConfigPath, initArgs, parseContext);

    EXPECT_EQ(NWebConfigHelper::Instance().partialDraw_, "single");

    remove(tempConfigPath.c_str());
    xmlFreeDoc(doc);
}

/**
 * @tc.name: NWebConfigHelper_ParseWebConfigXml_PartialDrawConfig_002
 * @tc.desc: Test ParseWebConfigXml with invalid partial_draw value fallback to none.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ParseWebConfigXml_PartialDrawConfig_002, TestSize.Level1)
{
    const char *xmlContent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                             "<WEB>\n"
                              "<partial_draw_config>\n"
                              "<partialDrawSetting name=\"partial_draw\">invalid</partialDrawSetting>\n"
                              "</partial_draw_config>\n"
                             "</WEB>";

    xmlDocPtr doc = xmlReadMemory(xmlContent, strlen(xmlContent), NULL, NULL, 0);
    EXPECT_NE(doc, nullptr);

    std::string tempConfigPath = "/data/local/tmp/test_partialdraw_002.xml";
    FILE *file = fopen(tempConfigPath.c_str(), "w");
    EXPECT_NE(file, nullptr);
    fprintf(file, "%s", xmlContent);
    fclose(file);

    NWebConfigHelper::Instance().partialDraw_ = "single";
    NWebConfigHelper::Instance().ParseWebConfigXml(tempConfigPath, initArgs, parseContext);

    // Invalid value fallback to none
    EXPECT_EQ(NWebConfigHelper::Instance().partialDraw_, "none");

    remove(tempConfigPath.c_str());
    xmlFreeDoc(doc);
}

static std::string WriteTempXmlFile(const std::string &fileName, const std::string &content)
{
    std::string path = "/data/local/tmp/" + fileName;
    FILE *fp = fopen(path.c_str(), "w");
    if (fp == nullptr) {
        return "";
    }
    size_t written = fwrite(content.c_str(), 1, content.size(), fp);
    int closeRet = fclose(fp);
    if (written != content.size() || closeRet != 0) {
        return "";
    }
    return path;
}

static void SetMockApplicationContextBundleName(const std::string &bundleName)
{
    ApplicationContextMock *contextMock = new ApplicationContextMock();
    ASSERT_NE(contextMock, nullptr);
    EXPECT_CALL(*contextMock, GetBundleName()).WillRepeatedly(::testing::Return(bundleName));
    g_applicationContext.reset(contextMock);
}

/**
 * @tc.name: NWebConfigHelper_ReadConfig_EmptyValueOverwritesPrevious
 * @tc.desc: A later layer's value replaces the earlier one, including an empty mapped value.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_ReadConfig_EmptyValueOverwritesPrevious, TestSize.Level1)
{
    const char *lowXml = "<initConfig>"
        "<mediaConfig><backgroundMediaShouldSuspend>false</backgroundMediaShouldSuspend></mediaConfig>"
        "</initConfig>";
    xmlDocPtr lowDoc = xmlReadMemory(lowXml, strlen(lowXml), nullptr, nullptr, XML_PARSE_NOBLANKS);
    ASSERT_NE(lowDoc, nullptr);
    xmlNodePtr lowRoot = xmlDocGetRootElement(lowDoc);
    ASSERT_NE(lowRoot, nullptr);
    NWebConfigHelper::Instance().ReadConfig(lowRoot, parseContext);
    ASSERT_EQ(parseContext.initConfigValues.count("mediaConfig/backgroundMediaShouldSuspend"), 1U);
    EXPECT_EQ(parseContext.initConfigValues["mediaConfig/backgroundMediaShouldSuspend"],
        "--disable-background-media-suspend");

    const char *highXml = "<initConfig>"
        "<mediaConfig><backgroundMediaShouldSuspend>true</backgroundMediaShouldSuspend></mediaConfig>"
        "</initConfig>";
    xmlDocPtr highDoc = xmlReadMemory(highXml, strlen(highXml), nullptr, nullptr, XML_PARSE_NOBLANKS);
    ASSERT_NE(highDoc, nullptr);
    xmlNodePtr highRoot = xmlDocGetRootElement(highDoc);
    ASSERT_NE(highRoot, nullptr);
    NWebConfigHelper::Instance().ReadConfig(highRoot, parseContext);
    EXPECT_EQ(parseContext.initConfigValues["mediaConfig/backgroundMediaShouldSuspend"], "");

    xmlFreeDoc(lowDoc);
    xmlFreeDoc(highDoc);
}

/**
 * @tc.name: NWebConfigHelper_AddInitConfigArgs_SkipEmpty
 * @tc.desc: Empty mapped values are not added as launch args.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_AddInitConfigArgs_SkipEmpty, TestSize.Level1)
{
    parseContext.initConfigValues["renderConfig/renderProcessCount"] = "--renderer-process-limit=5";
    parseContext.initConfigValues["mediaConfig/backgroundMediaShouldSuspend"] = "";
    NWebConfigHelper::Instance().AddInitConfigArgs(initArgs, parseContext);
    const auto &args = initArgs->GetArgsToAdd();
    ASSERT_EQ(args.size(), 1U);
    EXPECT_EQ(args.front(), "--renderer-process-limit=5");
}

/**
 * @tc.name: NWebConfigHelper_AddWindowOrientationArg_MutuallyExclusive
 * @tc.desc: The final orientation value produces exactly one exclusive switch.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest, NWebConfigHelper_AddWindowOrientationArg_MutuallyExclusive, TestSize.Level1)
{
    parseContext.windowOrientationValue = "true";
    NWebConfigHelper::Instance().AddWindowOrientationArg(initArgs, parseContext);
    const auto &enableArgs = initArgs->GetArgsToAdd();
    ASSERT_EQ(enableArgs.size(), 1U);
    EXPECT_EQ(enableArgs.front(), "--enable-blink-features=OrientationEvent");

    initArgs = std::make_shared<NWebEngineInitArgsImpl>();
    parseContext.windowOrientationValue = "false";
    NWebConfigHelper::Instance().AddWindowOrientationArg(initArgs, parseContext);
    const auto &disableArgs = initArgs->GetArgsToAdd();
    ASSERT_EQ(disableArgs.size(), 1U);
    EXPECT_EQ(disableArgs.front(), "--disable-blink-features=OrientationEvent");

    initArgs = std::make_shared<NWebEngineInitArgsImpl>();
    parseContext.windowOrientationValue = "";
    NWebConfigHelper::Instance().AddWindowOrientationArg(initArgs, parseContext);
    EXPECT_TRUE(initArgs->GetArgsToAdd().empty());

    parseContext.windowOrientationValue = "invalidValue";
    NWebConfigHelper::Instance().AddWindowOrientationArg(initArgs, parseContext);
    EXPECT_TRUE(initArgs->GetArgsToAdd().empty());
}

/**
 * @tc.name: NWebConfigHelper_ParseWebConfigXml_MultiLayerOverwrite_EndToEnd
 * @tc.desc: High layer overrides low layer for both init args and orientation final value.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(NWebConfigHelperTest,
    NWebConfigHelper_ParseWebConfigXml_MultiLayerOverwrite_EndToEnd, TestSize.Level1)
{
    const std::string lowXml = "<WEB><initConfig>"
        "<renderConfig><renderProcessCount>80</renderProcessCount></renderConfig>"
        "<mediaConfig><backgroundMediaShouldSuspend>false</backgroundMediaShouldSuspend></mediaConfig>"
        "</initConfig>"
        "<window_orientation_config>"
        "<bundle bundle_name=\"testBundleName\" enable_window_orientation=\"false\"/>"
        "</window_orientation_config></WEB>";
    const std::string highXml = "<WEB><initConfig>"
        "<renderConfig><renderProcessCount>5</renderProcessCount></renderConfig>"
        "<mediaConfig><backgroundMediaShouldSuspend>true</backgroundMediaShouldSuspend></mediaConfig>"
        "</initConfig>"
        "<window_orientation_config>"
        "<bundle bundle_name=\"*\" enable_window_orientation=\"true\"/>"
        "</window_orientation_config></WEB>";
    std::string lowPath = WriteTempXmlFile("nweb_config_low.xml", lowXml);
    std::string highPath = WriteTempXmlFile("nweb_config_high.xml", highXml);
    ASSERT_FALSE(lowPath.empty());
    ASSERT_FALSE(highPath.empty());

    SetMockApplicationContextBundleName("testBundleName");

    NWebConfigHelper::Instance().ParseWebConfigXml(lowPath, initArgs, parseContext);
    NWebConfigHelper::Instance().ParseWebConfigXml(highPath, initArgs, parseContext);

    EXPECT_EQ(parseContext.initConfigValues["renderConfig/renderProcessCount"], "--renderer-process-limit=5");
    EXPECT_EQ(parseContext.initConfigValues["mediaConfig/backgroundMediaShouldSuspend"], "");
    EXPECT_EQ(parseContext.windowOrientationValue, "true");

    NWebConfigHelper::Instance().AddInitConfigArgs(initArgs, parseContext);
    NWebConfigHelper::Instance().AddWindowOrientationArg(initArgs, parseContext);
    const auto &args = initArgs->GetArgsToAdd();
    ASSERT_EQ(args.size(), 2U);
    int enableCnt = 0;
    int disableCnt = 0;
    for (const auto &arg : args) {
        if (arg == "--enable-blink-features=OrientationEvent") {
            enableCnt++;
        }
        if (arg == "--disable-blink-features=OrientationEvent") {
            disableCnt++;
        }
        EXPECT_NE(arg, "--renderer-process-limit=80");
        EXPECT_NE(arg, "--disable-background-media-suspend");
    }
    EXPECT_EQ(enableCnt, 1);
    EXPECT_EQ(disableCnt, 0);

    g_applicationContext.reset();
    remove(lowPath.c_str());
    remove(highPath.c_str());
}

} // NWebConfig
} // OHOS```
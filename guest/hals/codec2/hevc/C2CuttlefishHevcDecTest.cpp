/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "C2CuttlefishHevcDec.h"

#include <cstdint>
#include <list>
#include <memory>
#include <optional>
#include <vector>

#include <C2Component.h>
#include <C2ComponentFactory.h>
#include <C2Config.h>
#include <gtest/gtest.h>
#include <util/C2InterfaceHelper.h>

#ifdef CUTTLEFISH_C2_SINK_MODE
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <functional>
#include <initializer_list>
#include <mutex>
#include <ostream>
#include <thread>
#include <utility>

#include "guest/hals/codec2/CuttlefishResourceIds.h"
#endif

namespace android {
namespace {

class TestListener : public C2Component::Listener {
 public:
  void onWorkDone_nb(std::weak_ptr<C2Component> /*component*/,
                     std::list<std::unique_ptr<C2Work>> workItems) override {
#ifdef CUTTLEFISH_C2_SINK_MODE
    {
      std::lock_guard<std::mutex> lock(mMutex);
      for (std::unique_ptr<C2Work>& work : workItems) {
        mCompletedWorks.push_back(std::move(work));
      }
    }
    mCv.notify_all();
#else
    (void)workItems;
#endif
  }

  void onTripped_nb(
      std::weak_ptr<C2Component> /*component*/,
      std::vector<std::shared_ptr<C2SettingResult>> /*settingResult*/)
      override {}

  void onError_nb(std::weak_ptr<C2Component> /*component*/,
                  uint32_t errorCode) override {
#ifdef CUTTLEFISH_C2_SINK_MODE
    {
      std::lock_guard<std::mutex> lock(mMutex);
      ++mErrorCount;
      mLastErrorCode = errorCode;
    }
    mCv.notify_all();
#else
    (void)errorCode;
#endif
  }

#ifdef CUTTLEFISH_C2_SINK_MODE
  bool waitForWorkDone(
      size_t expectedCount, size_t expectedErrorCount = 0u,
      std::chrono::milliseconds timeout = std::chrono::milliseconds(5000)) {
    std::unique_lock<std::mutex> lock(mMutex);
    return mCv.wait_for(lock, timeout,
                        [this, expectedCount, expectedErrorCount] {
                          return mCompletedWorks.size() >= expectedCount ||
                                 mErrorCount > expectedErrorCount;
                        });
  }

  bool waitForError(size_t expectedCount, std::chrono::milliseconds timeout =
                                              std::chrono::milliseconds(5000)) {
    std::unique_lock<std::mutex> lock(mMutex);
    return mCv.wait_for(lock, timeout, [this, expectedCount] {
      return mErrorCount >= expectedCount;
    });
  }

  size_t errorCount() const {
    std::lock_guard<std::mutex> lock(mMutex);
    return mErrorCount;
  }

  uint32_t lastErrorCode() const {
    std::lock_guard<std::mutex> lock(mMutex);
    return mLastErrorCode;
  }

  size_t completedCount() const {
    std::lock_guard<std::mutex> lock(mMutex);
    return mCompletedWorks.size();
  }

  const C2Work* completedWorkAt(size_t index) const {
    std::lock_guard<std::mutex> lock(mMutex);
    return index < mCompletedWorks.size() ? mCompletedWorks[index].get()
                                          : nullptr;
  }

 private:
  mutable std::mutex mMutex;
  std::condition_variable mCv;
  std::vector<std::unique_ptr<C2Work>> mCompletedWorks;
  size_t mErrorCount = 0;
  uint32_t mLastErrorCode = C2_OK;
#endif
};

#ifdef CUTTLEFISH_C2_SINK_MODE
using TunneledMode = C2PortTunneledModeTuning::Struct;

struct RecordedSinkFrame {
  uint64_t frameIndex = 0;
  int64_t timestampUs = 0;
  bool endOfStream = false;

  bool operator==(const RecordedSinkFrame& other) const {
    return frameIndex == other.frameIndex && timestampUs == other.timestampUs &&
           endOfStream == other.endOfStream;
  }
};

void PrintTo(const RecordedSinkFrame& frame, std::ostream* os) {
  *os << "{frameIndex=" << frame.frameIndex
      << ", timestampUs=" << frame.timestampUs
      << ", endOfStream=" << (frame.endOfStream ? "true" : "false") << "}";
}

struct FakeSink {
  mutable std::mutex mutex;
  std::vector<RecordedSinkFrame> frames;
  std::atomic<int> wakeCount{0};

  std::vector<RecordedSinkFrame> snapshotFrames() const {
    std::lock_guard<std::mutex> lock(mutex);
    return frames;
  }
};

struct ConfigResult {
  c2_status_t status = C2_CORRUPTED;
  std::vector<std::unique_ptr<C2SettingResult>> failures;
};

C2CuttlefishHevcDec::SinkOutput makeSinkOutput(
    const std::shared_ptr<FakeSink>& sink) {
  return C2CuttlefishHevcDec::SinkOutput{
      .queue =
          [sink](uint64_t frameIndex, int64_t timestampUs, bool endOfStream,
                 const std::function<bool()>& /*shouldAbort*/) {
            std::lock_guard<std::mutex> lock(sink->mutex);
            sink->frames.push_back(RecordedSinkFrame{
                .frameIndex = frameIndex,
                .timestampUs = timestampUs,
                .endOfStream = endOfStream,
            });
          },
      .wake =
          [sink] { sink->wakeCount.fetch_add(1, std::memory_order_acq_rel); },
  };
}

std::unique_ptr<C2PortTunneledModeTuning::output> makeTunneledModeParam(
    TunneledMode::mode_t mode,
    TunneledMode::sync_type_t syncType = TunneledMode::REALTIME,
    const std::vector<int32_t>& syncId = {}) {
  return C2PortTunneledModeTuning::output::AllocUnique(syncId.size(), mode,
                                                       syncType, syncId);
}

std::unique_ptr<C2Work> makeEmptyEosWork(uint64_t frameIndex,
                                         int64_t timestampUs) {
  auto work = std::make_unique<C2Work>();
  work->input.flags = C2FrameData::FLAG_END_OF_STREAM;
  work->input.ordinal.frameIndex = frameIndex;
  work->input.ordinal.timestamp = timestampUs;
  work->input.ordinal.customOrdinal = 0;
  work->worklets.emplace_back(std::make_unique<C2Worklet>());
  work->workletsProcessed = 0u;
  work->result = C2_OK;
  return work;
}

class StartBarrier {
 public:
  explicit StartBarrier(int count) : mRemaining(count) {}

  void arriveAndWait() {
    std::unique_lock<std::mutex> lock(mMutex);
    if (--mRemaining == 0) {
      mCv.notify_all();
    } else {
      mCv.wait(lock, [this] { return mRemaining == 0; });
    }
  }

 private:
  std::mutex mMutex;
  std::condition_variable mCv;
  int mRemaining;
};

C2ParamField tunneledModeField() {
  std::unique_ptr<C2PortTunneledModeTuning::output> sample =
      C2PortTunneledModeTuning::output::AllocUnique(0u);
  return C2ParamField::Make(*sample, sample->m.mode);
}

bool isStatusOneOf(c2_status_t status,
                   std::initializer_list<c2_status_t> allowed) {
  return std::find(allowed.begin(), allowed.end(), status) != allowed.end();
}

::testing::AssertionResult hasSingleFailure(
    const std::vector<std::unique_ptr<C2SettingResult>>& failures,
    C2SettingResult::Failure expectedFailure,
    const C2ParamField& expectedField) {
  if (failures.size() != 1u || !failures[0]) {
    return ::testing::AssertionFailure()
           << "expected 1 non-null failure, got " << failures.size();
  }
  if (failures[0]->failure != expectedFailure) {
    return ::testing::AssertionFailure()
           << "expected failure " << expectedFailure << ", got "
           << failures[0]->failure;
  }
  if (!(failures[0]->field.paramOrField == expectedField)) {
    return ::testing::AssertionFailure()
           << "failure field did not match expected C2ParamField";
  }
  return ::testing::AssertionSuccess();
}

::testing::AssertionResult isTunneledModeBadValue(const ConfigResult& result) {
  if (result.status != C2_BAD_VALUE) {
    return ::testing::AssertionFailure()
           << "expected C2_BAD_VALUE, got " << result.status;
  }
  return hasSingleFailure(result.failures, C2SettingResult::BAD_VALUE,
                          tunneledModeField());
}
#endif

class C2CuttlefishHevcDecTest : public ::testing::Test {
 protected:
  void SetUp() override {
    mReflector = std::make_shared<C2ReflectorHelper>();
    mFactory = CreateCuttlefishHevcFactory(mReflector);
    ASSERT_NE(mFactory, nullptr);
    ASSERT_TRUE(recreateDecoder(/*id=*/0));
  }

  void TearDown() override {
    releaseDecoder();
    mFactory.reset();
    mReflector.reset();
  }

  void releaseDecoder() {
    if (mComponent) {
      (void)mComponent->release();
    }
    mIntf.reset();
    mDecoder.reset();
    mComponent.reset();
    mListener.reset();
  }

  ::testing::AssertionResult recreateDecoder(c2_node_id_t id) {
    releaseDecoder();

    const c2_status_t createStatus = mFactory->createComponent(
        id, &mComponent, [](C2Component* p) { delete p; });
    if (createStatus != C2_OK || !mComponent) {
      return ::testing::AssertionFailure()
             << "createComponent(" << id << ") failed: status=" << createStatus;
    }
    mDecoder = std::static_pointer_cast<C2CuttlefishHevcDec>(mComponent);
    mIntf = mComponent->intf();
    if (!mIntf) {
      return ::testing::AssertionFailure() << "component->intf() is null";
    }
    mListener = std::make_shared<TestListener>();
    const c2_status_t listenerStatus =
        mComponent->setListener_vb(mListener, C2_MAY_BLOCK);
    if (listenerStatus != C2_OK) {
      return ::testing::AssertionFailure()
             << "setListener_vb() failed: status=" << listenerStatus;
    }
    return ::testing::AssertionSuccess();
  }

  ::testing::AssertionResult setSinkOutputFailsWithoutResolving(
      c2_status_t expectedStatus) {
    int resolverCalls = 0;
    const c2_status_t status = mDecoder->setSinkOutput(
        [&resolverCalls]() -> std::optional<C2CuttlefishHevcDec::SinkOutput> {
          ++resolverCalls;
          return std::nullopt;
        });
    if (status != expectedStatus) {
      return ::testing::AssertionFailure()
             << "setSinkOutput() returned " << status << " (expected "
             << expectedStatus << ", resolverCalls=" << resolverCalls << ")";
    }
    if (resolverCalls != 0) {
      return ::testing::AssertionFailure()
             << "setSinkOutput() invoked resolver " << resolverCalls
             << " time(s) before failing with " << status;
    }
    return ::testing::AssertionSuccess();
  }

#ifdef CUTTLEFISH_C2_SINK_MODE
  template <typename ParamT>
  std::unique_ptr<ParamT> queryHeapParam() const {
    std::vector<std::unique_ptr<C2Param>> heapParams;
    const c2_status_t status =
        mIntf->query_vb({}, {ParamT::PARAM_TYPE}, C2_MAY_BLOCK, &heapParams);
    if (status != C2_OK || heapParams.size() != 1u || !heapParams[0] ||
        ParamT::From(heapParams[0].get()) == nullptr) {
      return nullptr;
    }
    return std::unique_ptr<ParamT>(ParamT::From(heapParams[0].release()));
  }

  std::optional<TunneledMode::mode_t> queryActiveTunneledMode() const {
    std::unique_ptr<C2PortTunneledModeTuning::output> active =
        queryHeapParam<C2PortTunneledModeTuning::output>();
    if (!active) {
      return std::nullopt;
    }
    return active->m.mode;
  }

  std::optional<std::vector<TunneledMode::mode_t>> queryModeSupportedValues(
      C2FieldSupportedValuesQuery::type_t type) const {
    std::vector<C2FieldSupportedValuesQuery> queries = {
        C2FieldSupportedValuesQuery(tunneledModeField(), type),
    };
    if (mIntf->querySupportedValues_vb(queries, C2_MAY_BLOCK) != C2_OK ||
        queries[0].status != C2_OK ||
        queries[0].values.type != C2FieldSupportedValues::VALUES) {
      return std::nullopt;
    }
    std::vector<TunneledMode::mode_t> values;
    values.reserve(queries[0].values.values.size());
    for (const C2Value::Primitive& v : queries[0].values.values) {
      values.push_back(static_cast<TunneledMode::mode_t>(v.u32));
    }
    return values;
  }

  ::testing::AssertionResult hasSupportedTunneledModes(
      C2FieldSupportedValuesQuery::type_t type,
      const std::vector<TunneledMode::mode_t>& expected) const {
    std::optional<std::vector<TunneledMode::mode_t>> actual =
        queryModeSupportedValues(type);
    if (!actual) {
      return ::testing::AssertionFailure()
             << "failed to query supported tunneled mode values (type=" << type
             << ")";
    }
    if (*actual != expected) {
      return ::testing::AssertionFailure()
             << "supported tunneled mode values mismatch: got "
             << ::testing::PrintToString(*actual) << ", expected "
             << ::testing::PrintToString(expected);
    }
    return ::testing::AssertionSuccess();
  }

  ConfigResult configTunneledMode(
      TunneledMode::mode_t mode,
      TunneledMode::sync_type_t syncType = TunneledMode::REALTIME,
      const std::vector<int32_t>& syncId = {}) {
    std::unique_ptr<C2PortTunneledModeTuning::output> param =
        makeTunneledModeParam(mode, syncType, syncId);
    ConfigResult result;
    result.status =
        mIntf->config_vb({param.get()}, C2_MAY_BLOCK, &result.failures);
    return result;
  }

  ::testing::AssertionResult enterSinkMode() {
    ConfigResult result = configTunneledMode(TunneledMode::SINK);
    if (result.status != C2_OK || !result.failures.empty()) {
      return ::testing::AssertionFailure()
             << "config(SINK) failed: status=" << result.status
             << ", failures=" << result.failures.size();
    }
    return ::testing::AssertionSuccess();
  }

  ::testing::AssertionResult bindFakeSink(
      std::shared_ptr<FakeSink>* sinkOut = nullptr) {
    auto sink = std::make_shared<FakeSink>();
    const c2_status_t status = mDecoder->setSinkOutput(
        [sink]() -> std::optional<C2CuttlefishHevcDec::SinkOutput> {
          return makeSinkOutput(sink);
        });
    if (status != C2_OK) {
      return ::testing::AssertionFailure()
             << "setSinkOutput() returned " << status << " (expected C2_OK)";
    }
    if (sinkOut != nullptr) {
      *sinkOut = std::move(sink);
    }
    return ::testing::AssertionSuccess();
  }

  ::testing::AssertionResult hasEmptyResourcesNeeded() const {
    std::unique_ptr<C2ResourcesNeededTuning> needed =
        queryHeapParam<C2ResourcesNeededTuning>();
    if (!needed) {
      return ::testing::AssertionFailure()
             << "failed to query C2ResourcesNeededTuning";
    }
    if (needed->flexCount() != 0u) {
      return ::testing::AssertionFailure()
             << "expected 0 needed resources, got " << needed->flexCount();
    }
    return ::testing::AssertionSuccess();
  }

  ::testing::AssertionResult hasSinkResourceNeeded() const {
    std::unique_ptr<C2ResourcesNeededTuning> needed =
        queryHeapParam<C2ResourcesNeededTuning>();
    if (!needed) {
      return ::testing::AssertionFailure()
             << "failed to query C2ResourcesNeededTuning";
    }
    if (needed->flexCount() != 1u) {
      return ::testing::AssertionFailure()
             << "expected 1 needed resource, got " << needed->flexCount();
    }
    const C2SystemResourceStruct& res = needed->m.values[0];
    if (res.id != kCuttlefishSinkResourceId || res.kind != C2Config::CONST ||
        res.amount != kCuttlefishSinkResourcePerDecoder) {
      return ::testing::AssertionFailure()
             << "unexpected sink resource {id=" << res.id
             << ", kind=" << res.kind << ", amount=" << res.amount << "}";
    }
    return ::testing::AssertionSuccess();
  }

  ::testing::AssertionResult configResourcesNeededSucceeds(
      const std::vector<C2SystemResourceStruct>& requested) {
    std::unique_ptr<C2ResourcesNeededTuning> req =
        C2ResourcesNeededTuning::AllocUnique(requested.size(), requested);
    std::vector<std::unique_ptr<C2SettingResult>> failures;
    const c2_status_t status =
        mIntf->config_vb({req.get()}, C2_MAY_BLOCK, &failures);
    if (status != C2_OK || !failures.empty()) {
      return ::testing::AssertionFailure()
             << "config_vb(C2ResourcesNeededTuning) returned status=" << status
             << ", failures=" << failures.size();
    }
    return ::testing::AssertionSuccess();
  }

  ::testing::AssertionResult configResourcesNeededFailsReadOnly(
      const std::vector<C2SystemResourceStruct>& requested) {
    std::unique_ptr<C2ResourcesNeededTuning> req =
        C2ResourcesNeededTuning::AllocUnique(requested.size(), requested);
    const C2ParamField reqField(req.get());
    std::vector<std::unique_ptr<C2SettingResult>> failures;
    const c2_status_t status =
        mIntf->config_vb({req.get()}, C2_MAY_BLOCK, &failures);
    if (status != C2_BAD_VALUE) {
      return ::testing::AssertionFailure()
             << "config_vb(C2ResourcesNeededTuning) returned " << status
             << " (expected C2_BAD_VALUE)";
    }
    return hasSingleFailure(failures, C2SettingResult::READ_ONLY, reqField);
  }

  ::testing::AssertionResult submitEmptyEosAndWait(uint64_t frameIndex,
                                                   int64_t timestampUs) {
    const size_t before = mListener->completedCount();
    const size_t errorsBefore = mListener->errorCount();
    std::list<std::unique_ptr<C2Work>> items;
    items.push_back(makeEmptyEosWork(frameIndex, timestampUs));
    const c2_status_t status = mComponent->queue_nb(&items);
    if (status != C2_OK) {
      return ::testing::AssertionFailure() << "queue_nb() returned " << status;
    }
    if (!mListener->waitForWorkDone(before + 1, errorsBefore)) {
      return ::testing::AssertionFailure()
             << "timed out waiting for work completion (frameIndex="
             << frameIndex << ")";
    }
    if (mListener->errorCount() != errorsBefore) {
      return ::testing::AssertionFailure()
             << "listener received " << (mListener->errorCount() - errorsBefore)
             << " error(s)";
    }
    const C2Work* done = mListener->completedWorkAt(before);
    if (done == nullptr) {
      return ::testing::AssertionFailure() << "completed work is null";
    }
    if (done->result != C2_OK) {
      return ::testing::AssertionFailure()
             << "completed work result=" << done->result;
    }
    if (done->workletsProcessed != 1u || done->worklets.empty()) {
      return ::testing::AssertionFailure()
             << "workletsProcessed=" << done->workletsProcessed
             << ", worklets.size()=" << done->worklets.size();
    }
    const C2FrameData& output = done->worklets.front()->output;
    if (output.ordinal.frameIndex.peeku() != frameIndex ||
        output.ordinal.timestamp.peekll() != timestampUs ||
        (output.flags & C2FrameData::FLAG_END_OF_STREAM) == 0u ||
        !output.buffers.empty()) {
      return ::testing::AssertionFailure()
             << "unexpected EOS output {frameIndex="
             << output.ordinal.frameIndex.peeku()
             << ", timestamp=" << output.ordinal.timestamp.peekll()
             << ", flags=" << output.flags
             << ", buffers=" << output.buffers.size() << "}";
    }
    return ::testing::AssertionSuccess();
  }

  ::testing::AssertionResult submitEmptyEosExpectFailure(uint64_t frameIndex,
                                                         int64_t timestampUs) {
    const size_t before = mListener->completedCount();
    const size_t errorsBefore = mListener->errorCount();
    std::list<std::unique_ptr<C2Work>> items;
    items.push_back(makeEmptyEosWork(frameIndex, timestampUs));
    const c2_status_t status = mComponent->queue_nb(&items);
    if (status != C2_OK) {
      return ::testing::AssertionFailure() << "queue_nb() returned " << status;
    }
    if (!mListener->waitForWorkDone(before + 1, errorsBefore)) {
      return ::testing::AssertionFailure()
             << "timed out waiting for failed work (frameIndex=" << frameIndex
             << ")";
    }
    if (mListener->errorCount() != errorsBefore) {
      return ::testing::AssertionFailure()
             << "listener received " << (mListener->errorCount() - errorsBefore)
             << " error(s)";
    }
    const C2Work* done = mListener->completedWorkAt(before);
    if (done == nullptr) {
      return ::testing::AssertionFailure() << "completed work is null";
    }
    if (done->result != C2_BAD_STATE) {
      return ::testing::AssertionFailure()
             << "completed work result=" << done->result
             << " (expected C2_BAD_STATE)";
    }
    if (done->workletsProcessed != 1u || done->worklets.empty()) {
      return ::testing::AssertionFailure()
             << "workletsProcessed=" << done->workletsProcessed
             << ", worklets.size()=" << done->worklets.size();
    }
    const C2FrameData& output = done->worklets.front()->output;
    if (!output.buffers.empty()) {
      return ::testing::AssertionFailure()
             << "expected no output buffers, got " << output.buffers.size();
    }
    return ::testing::AssertionSuccess();
  }
#endif

  std::shared_ptr<C2ReflectorHelper> mReflector;
  std::shared_ptr<C2ComponentFactory> mFactory;
  std::shared_ptr<C2Component> mComponent;
  std::shared_ptr<C2CuttlefishHevcDec> mDecoder;
  std::shared_ptr<C2ComponentInterface> mIntf;
  std::shared_ptr<TestListener> mListener;
};

#ifdef CUTTLEFISH_C2_SINK_MODE

TEST_F(C2CuttlefishHevcDecTest,
       ConfigSinkWhileStoppedSucceedsAndIgnoresSyncParams) {
  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::NONE);

  std::unique_ptr<C2PortTunneledModeTuning::output> request =
      makeTunneledModeParam(TunneledMode::SINK, TunneledMode::HW_AV_SYNC,
                            {42, 99});
  std::vector<std::unique_ptr<C2SettingResult>> failures;
  ASSERT_EQ(mIntf->config_vb({request.get()}, C2_MAY_BLOCK, &failures), C2_OK);
  EXPECT_TRUE(failures.empty());
  EXPECT_TRUE(bool(*request));
  EXPECT_EQ(request->m.mode, TunneledMode::SINK);

  std::unique_ptr<C2PortTunneledModeTuning::output> active =
      queryHeapParam<C2PortTunneledModeTuning::output>();
  ASSERT_NE(active, nullptr);
  EXPECT_EQ(active->m.mode, TunneledMode::SINK);
  EXPECT_EQ(active->m.syncType, TunneledMode::REALTIME);
  EXPECT_EQ(active->flexCount(), 0u);
}

TEST_F(C2CuttlefishHevcDecTest, ConfigSinkWhileAlreadyInSinkIsNoOp) {
  ASSERT_TRUE(enterSinkMode());
  std::shared_ptr<FakeSink> sink;
  ASSERT_TRUE(bindFakeSink(&sink));

  ConfigResult result =
      configTunneledMode(TunneledMode::SINK, TunneledMode::AUDIO_HW_SYNC, {7});
  EXPECT_EQ(result.status, C2_OK);
  EXPECT_TRUE(result.failures.empty());

  std::unique_ptr<C2PortTunneledModeTuning::output> active =
      queryHeapParam<C2PortTunneledModeTuning::output>();
  ASSERT_NE(active, nullptr);
  EXPECT_EQ(active->m.mode, TunneledMode::SINK);
  EXPECT_EQ(active->flexCount(), 0u);
  EXPECT_TRUE(hasSinkResourceNeeded());

  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_EQ(mComponent->stop(), C2_OK);
  EXPECT_TRUE(sink->snapshotFrames().empty());
}

TEST_F(C2CuttlefishHevcDecTest, ConfigLeavingSinkFailsAndPreservesSinkMode) {
  ASSERT_TRUE(enterSinkMode());

  std::unique_ptr<C2PortTunneledModeTuning::output> request =
      makeTunneledModeParam(TunneledMode::NONE);
  std::vector<std::unique_ptr<C2SettingResult>> failures;
  EXPECT_EQ(mIntf->config_vb({request.get()}, C2_MAY_BLOCK, &failures),
            C2_BAD_VALUE);
  EXPECT_TRUE(hasSingleFailure(failures, C2SettingResult::BAD_VALUE,
                               tunneledModeField()));
  EXPECT_TRUE(bool(*request));
  EXPECT_EQ(request->m.mode, TunneledMode::SINK);

  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::SINK);
  EXPECT_TRUE(hasSinkResourceNeeded());
}

TEST_F(C2CuttlefishHevcDecTest, SidebandModeRejectedInNoneAndSinkModes) {
  std::optional<std::vector<TunneledMode::mode_t>> possible =
      queryModeSupportedValues(C2FieldSupportedValuesQuery::POSSIBLE);
  std::optional<std::vector<TunneledMode::mode_t>> current =
      queryModeSupportedValues(C2FieldSupportedValuesQuery::CURRENT);
  ASSERT_TRUE(possible.has_value());
  ASSERT_TRUE(current.has_value());
  EXPECT_EQ(
      std::find(possible->begin(), possible->end(), TunneledMode::SIDEBAND),
      possible->end());
  EXPECT_EQ(std::find(current->begin(), current->end(), TunneledMode::SIDEBAND),
            current->end());

  EXPECT_TRUE(isTunneledModeBadValue(configTunneledMode(
      TunneledMode::SIDEBAND, TunneledMode::HW_AV_SYNC, {1})));
  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::NONE);
  EXPECT_TRUE(hasEmptyResourcesNeeded());

  ASSERT_TRUE(enterSinkMode());
  current = queryModeSupportedValues(C2FieldSupportedValuesQuery::CURRENT);
  ASSERT_TRUE(current.has_value());
  EXPECT_EQ(std::find(current->begin(), current->end(), TunneledMode::SIDEBAND),
            current->end());

  EXPECT_TRUE(isTunneledModeBadValue(configTunneledMode(
      TunneledMode::SIDEBAND, TunneledMode::HW_AV_SYNC, {2})));
  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::SINK);
  EXPECT_TRUE(hasSinkResourceNeeded());
}

TEST_F(C2CuttlefishHevcDecTest,
       SupportedTunneledModeValuesTrackStateAndReleaseRejectsSink) {
  const std::vector<TunneledMode::mode_t> noneAndSink = {
      TunneledMode::NONE,
      TunneledMode::SINK,
  };
  const std::vector<TunneledMode::mode_t> sinkOnly = {TunneledMode::SINK};
  const std::vector<TunneledMode::mode_t> noneOnly = {TunneledMode::NONE};

  EXPECT_TRUE(hasSupportedTunneledModes(C2FieldSupportedValuesQuery::POSSIBLE,
                                        noneAndSink));
  EXPECT_TRUE(hasSupportedTunneledModes(C2FieldSupportedValuesQuery::CURRENT,
                                        noneAndSink));

  ASSERT_TRUE(enterSinkMode());
  EXPECT_TRUE(hasSupportedTunneledModes(C2FieldSupportedValuesQuery::POSSIBLE,
                                        noneAndSink));
  EXPECT_TRUE(hasSupportedTunneledModes(C2FieldSupportedValuesQuery::CURRENT,
                                        sinkOnly));

  ASSERT_EQ(mComponent->reset(), C2_OK);
  EXPECT_TRUE(hasSupportedTunneledModes(C2FieldSupportedValuesQuery::POSSIBLE,
                                        noneAndSink));
  EXPECT_TRUE(hasSupportedTunneledModes(C2FieldSupportedValuesQuery::CURRENT,
                                        noneAndSink));

  ASSERT_EQ(mComponent->release(), C2_OK);
  EXPECT_TRUE(hasSupportedTunneledModes(C2FieldSupportedValuesQuery::POSSIBLE,
                                        noneAndSink));
  EXPECT_TRUE(hasSupportedTunneledModes(C2FieldSupportedValuesQuery::CURRENT,
                                        noneOnly));

  EXPECT_TRUE(isTunneledModeBadValue(configTunneledMode(TunneledMode::SINK)));
  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::NONE);
  EXPECT_TRUE(hasEmptyResourcesNeeded());
}

TEST_F(C2CuttlefishHevcDecTest,
       ReleaseFromSinkClearsSinkRevertsCurrentValuesAndRejectsSink) {
  ASSERT_TRUE(enterSinkMode());
  std::weak_ptr<FakeSink> weakSink;
  {
    std::shared_ptr<FakeSink> sink;
    ASSERT_TRUE(bindFakeSink(&sink));
    weakSink = sink;
  }
  ASSERT_FALSE(weakSink.expired());

  ASSERT_EQ(mComponent->release(), C2_OK);
  EXPECT_TRUE(weakSink.expired());

  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::NONE);
  EXPECT_TRUE(hasEmptyResourcesNeeded());
  EXPECT_TRUE(hasSupportedTunneledModes(C2FieldSupportedValuesQuery::CURRENT,
                                        {TunneledMode::NONE}));

  EXPECT_TRUE(isTunneledModeBadValue(configTunneledMode(TunneledMode::SINK)));
  EXPECT_TRUE(setSinkOutputFailsWithoutResolving(C2_BAD_STATE));
}

TEST_F(C2CuttlefishHevcDecTest,
       TunneledModeDescriptorIsStrictAndResourcesNeededIsReadOnly) {
  std::vector<std::shared_ptr<C2ParamDescriptor>> descriptors;
  ASSERT_EQ(mIntf->querySupportedParams_nb(&descriptors), C2_OK);

  std::shared_ptr<C2ParamDescriptor> tunneledDesc;
  std::shared_ptr<C2ParamDescriptor> resourcesDesc;
  for (const std::shared_ptr<C2ParamDescriptor>& desc : descriptors) {
    ASSERT_NE(desc, nullptr);
    if (desc->index() ==
        C2Param::Index(C2PortTunneledModeTuning::output::PARAM_TYPE)) {
      tunneledDesc = desc;
    } else if (desc->index() ==
               C2Param::Index(C2ResourcesNeededTuning::PARAM_TYPE)) {
      resourcesDesc = desc;
    }
  }

  ASSERT_NE(tunneledDesc, nullptr);
  EXPECT_TRUE(tunneledDesc->isStrict());
  EXPECT_EQ(tunneledDesc->name(), C2_PARAMKEY_TUNNELED_RENDER);

  ASSERT_NE(resourcesDesc, nullptr);
  EXPECT_TRUE(resourcesDesc->isReadOnly());
  EXPECT_EQ(resourcesDesc->name(), C2_PARAMKEY_RESOURCES_NEEDED);
}

TEST_F(C2CuttlefishHevcDecTest,
       ConfigNullParamsFailStatusWhileApplyingValidParams) {
  std::vector<std::unique_ptr<C2SettingResult>> failures;
  EXPECT_EQ(mIntf->config_vb({nullptr}, C2_MAY_BLOCK, &failures), C2_BAD_VALUE);
  EXPECT_TRUE(failures.empty());

  C2StreamPictureSizeInfo::output size(0u, 640u, 480u);
  std::unique_ptr<C2PortTunneledModeTuning::output> sinkReq =
      makeTunneledModeParam(TunneledMode::SINK);
  EXPECT_EQ(mIntf->config_vb({nullptr, &size, sinkReq.get()}, C2_MAY_BLOCK,
                             &failures),
            C2_BAD_VALUE);
  EXPECT_TRUE(failures.empty());

  C2StreamPictureSizeInfo::output queriedSize(0u);
  ASSERT_EQ(mIntf->query_vb({&queriedSize}, {}, C2_MAY_BLOCK, nullptr), C2_OK);
  EXPECT_EQ(queriedSize.width, 640u);
  EXPECT_EQ(queriedSize.height, 480u);
  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::SINK);
}

TEST_F(C2CuttlefishHevcDecTest,
       ConfigInvalidatedParamFailsStatusWhileApplyingValidSinkMode) {
  C2StreamPictureSizeInfo::output invalidParam(0u, 320u, 240u);
  invalidParam.invalidate();
  std::unique_ptr<C2PortTunneledModeTuning::output> sinkReq =
      makeTunneledModeParam(TunneledMode::SINK);
  std::vector<std::unique_ptr<C2SettingResult>> failures;
  EXPECT_EQ(
      mIntf->config_vb({&invalidParam, sinkReq.get()}, C2_MAY_BLOCK, &failures),
      C2_BAD_VALUE);
  EXPECT_TRUE(failures.empty());
  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::SINK);
}

TEST_F(C2CuttlefishHevcDecTest,
       ConfigUnsupportedParamReturnsBadIndexAndBadValueTakesPrecedence) {
  std::unique_ptr<C2PortTunnelHandleTuning::output> unsupported =
      C2PortTunnelHandleTuning::output::AllocUnique(0u);
  std::unique_ptr<C2PortTunneledModeTuning::output> sinkReq =
      makeTunneledModeParam(TunneledMode::SINK);
  std::vector<std::unique_ptr<C2SettingResult>> failures;
  EXPECT_EQ(mIntf->config_vb({unsupported.get(), sinkReq.get()}, C2_MAY_BLOCK,
                             &failures),
            C2_BAD_INDEX);
  EXPECT_TRUE(failures.empty());
  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::SINK);

  // C2_BAD_VALUE from an invalid intercepted param overrides C2_BAD_INDEX.
  std::unique_ptr<C2PortTunneledModeTuning::output> sidebandReq =
      makeTunneledModeParam(TunneledMode::SIDEBAND);
  failures.clear();
  EXPECT_EQ(mIntf->config_vb({unsupported.get(), sidebandReq.get()},
                             C2_MAY_BLOCK, &failures),
            C2_BAD_VALUE);
  EXPECT_TRUE(hasSingleFailure(failures, C2SettingResult::BAD_VALUE,
                               tunneledModeField()));
  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::SINK);
}

TEST_F(C2CuttlefishHevcDecTest,
       ConfigValidNonInterceptedParamAppliesAlongsideRejectedModeChange) {
  ASSERT_TRUE(enterSinkMode());

  C2StreamPictureSizeInfo::output updatedSize(0u, 1280u, 720u);
  std::unique_ptr<C2PortTunneledModeTuning::output> noneReq =
      makeTunneledModeParam(TunneledMode::NONE);
  std::vector<std::unique_ptr<C2SettingResult>> failures;
  EXPECT_EQ(
      mIntf->config_vb({&updatedSize, noneReq.get()}, C2_MAY_BLOCK, &failures),
      C2_BAD_VALUE);
  EXPECT_TRUE(hasSingleFailure(failures, C2SettingResult::BAD_VALUE,
                               tunneledModeField()));

  C2StreamPictureSizeInfo::output queriedSize(0u);
  ASSERT_EQ(mIntf->query_vb({&queriedSize}, {}, C2_MAY_BLOCK, nullptr), C2_OK);
  EXPECT_EQ(queriedSize.width, 1280u);
  EXPECT_EQ(queriedSize.height, 720u);
  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::SINK);
}

TEST_F(C2CuttlefishHevcDecTest,
       ResourcesNeededTracksSinkModeAcrossBindResetAndRelease) {
  EXPECT_TRUE(hasEmptyResourcesNeeded());

  ASSERT_TRUE(enterSinkMode());
  EXPECT_TRUE(hasSinkResourceNeeded());

  ASSERT_TRUE(bindFakeSink());
  EXPECT_TRUE(hasSinkResourceNeeded());

  ASSERT_EQ(mComponent->start(), C2_OK);
  EXPECT_TRUE(hasSinkResourceNeeded());
  ASSERT_EQ(mComponent->stop(), C2_OK);
  EXPECT_TRUE(hasSinkResourceNeeded());

  ASSERT_EQ(mComponent->reset(), C2_OK);
  EXPECT_TRUE(hasEmptyResourcesNeeded());

  ASSERT_TRUE(enterSinkMode());
  EXPECT_TRUE(hasSinkResourceNeeded());

  ASSERT_EQ(mComponent->release(), C2_OK);
  EXPECT_TRUE(hasEmptyResourcesNeeded());
}

TEST_F(C2CuttlefishHevcDecTest, ResourcesNeededIsReadOnlyToConfig) {
  const std::vector<C2SystemResourceStruct> sinkResources = {
      C2SystemResourceStruct(kCuttlefishSinkResourceId, C2Config::CONST,
                             kCuttlefishSinkResourcePerDecoder),
  };
  const std::vector<C2SystemResourceStruct> wrongAmountResources = {
      C2SystemResourceStruct(kCuttlefishSinkResourceId, C2Config::CONST,
                             kCuttlefishSinkResourcePerDecoder + 1),
  };

  // In NONE, writing the identical empty list succeeds; writing a different
  // list fails with READ_ONLY on the whole param.
  EXPECT_TRUE(configResourcesNeededSucceeds({}));
  EXPECT_TRUE(configResourcesNeededFailsReadOnly(sinkResources));
  EXPECT_TRUE(hasEmptyResourcesNeeded());

  // In SINK, writing the identical sink-resource list succeeds; clearing or
  // changing the amount fails with READ_ONLY and preserves the resource.
  ASSERT_TRUE(enterSinkMode());
  EXPECT_TRUE(configResourcesNeededSucceeds(sinkResources));
  EXPECT_TRUE(configResourcesNeededFailsReadOnly({}));
  EXPECT_TRUE(hasSinkResourceNeeded());
  EXPECT_TRUE(configResourcesNeededFailsReadOnly(wrongAmountResources));
  EXPECT_TRUE(hasSinkResourceNeeded());
}

TEST_F(C2CuttlefishHevcDecTest,
       SetSinkOutputRejectsInvalidStatesBeforeInvokingResolver) {
  // Stopped in NONE.
  EXPECT_TRUE(setSinkOutputFailsWithoutResolving(C2_BAD_STATE));

  // Running in NONE.
  ASSERT_EQ(mComponent->start(), C2_OK);
  EXPECT_TRUE(setSinkOutputFailsWithoutResolving(C2_BAD_STATE));
  ASSERT_EQ(mComponent->stop(), C2_OK);

  // Running in SINK.
  ASSERT_TRUE(enterSinkMode());
  ASSERT_TRUE(bindFakeSink());
  ASSERT_EQ(mComponent->start(), C2_OK);
  EXPECT_TRUE(setSinkOutputFailsWithoutResolving(C2_BAD_STATE));
  ASSERT_EQ(mComponent->stop(), C2_OK);

  // Released.
  ASSERT_EQ(mComponent->release(), C2_OK);
  EXPECT_TRUE(setSinkOutputFailsWithoutResolving(C2_BAD_STATE));
}

TEST_F(C2CuttlefishHevcDecTest,
       SetSinkOutputBadValuePreservesBoundSinkAndValidCallReplacesIt) {
  ASSERT_TRUE(enterSinkMode());

  int nulloptCalls = 0;
  EXPECT_EQ(
      mDecoder->setSinkOutput(
          [&nulloptCalls]() -> std::optional<C2CuttlefishHevcDec::SinkOutput> {
            ++nulloptCalls;
            return std::nullopt;
          }),
      C2_BAD_VALUE);
  EXPECT_EQ(nulloptCalls, 1);
  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_TRUE(
      submitEmptyEosExpectFailure(/*frameIndex=*/0u, /*timestampUs=*/0));
  ASSERT_EQ(mComponent->stop(), C2_OK);

  std::shared_ptr<FakeSink> sinkA;
  ASSERT_TRUE(bindFakeSink(&sinkA));
  std::weak_ptr<FakeSink> weakSinkA = sinkA;

  // Failed re-bind (nullopt or empty queue) must not disturb sinkA.
  EXPECT_EQ(mDecoder->setSinkOutput(
                []() -> std::optional<C2CuttlefishHevcDec::SinkOutput> {
                  return std::nullopt;
                }),
            C2_BAD_VALUE);
  EXPECT_EQ(mDecoder->setSinkOutput(
                []() -> std::optional<C2CuttlefishHevcDec::SinkOutput> {
                  return C2CuttlefishHevcDec::SinkOutput{};
                }),
            C2_BAD_VALUE);

  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_TRUE(submitEmptyEosAndWait(/*frameIndex=*/1u, /*timestampUs=*/1000));
  ASSERT_EQ(mComponent->stop(), C2_OK);
  EXPECT_EQ(sinkA->snapshotFrames(),
            (std::vector<RecordedSinkFrame>{{1u, 1000, true}}));

  // Drop our local reference so replacement can be observed via weak_ptr.
  sinkA.reset();
  ASSERT_FALSE(weakSinkA.expired());

  // Valid second call while stopped in SINK replaces sinkA with sinkB.
  std::shared_ptr<FakeSink> sinkB;
  ASSERT_TRUE(bindFakeSink(&sinkB));
  EXPECT_TRUE(weakSinkA.expired());

  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_TRUE(submitEmptyEosAndWait(/*frameIndex=*/2u, /*timestampUs=*/2000));
  ASSERT_EQ(mComponent->stop(), C2_OK);
  EXPECT_EQ(sinkB->snapshotFrames(),
            (std::vector<RecordedSinkFrame>{{2u, 2000, true}}));
}

TEST_F(C2CuttlefishHevcDecTest, UnboundSinkModeStartSucceedsAndFailsWork) {
  ASSERT_TRUE(enterSinkMode());
  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_TRUE(
      submitEmptyEosExpectFailure(/*frameIndex=*/1u, /*timestampUs=*/1000));
  ASSERT_TRUE(
      submitEmptyEosExpectFailure(/*frameIndex=*/2u, /*timestampUs=*/2000));
  ASSERT_EQ(mComponent->drain_nb(C2Component::DRAIN_COMPONENT_WITH_EOS), C2_OK);
  ASSERT_TRUE(mListener->waitForError(1u));
  EXPECT_EQ(mListener->lastErrorCode(), C2_BAD_STATE);
  ASSERT_EQ(mComponent->stop(), C2_OK);

  std::shared_ptr<FakeSink> sink;
  ASSERT_TRUE(bindFakeSink(&sink));
  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_TRUE(submitEmptyEosAndWait(/*frameIndex=*/3u, /*timestampUs=*/3000));
  ASSERT_EQ(mComponent->stop(), C2_OK);
  EXPECT_EQ(sink->snapshotFrames(),
            (std::vector<RecordedSinkFrame>{{3u, 3000, true}}));
}

TEST_F(C2CuttlefishHevcDecTest,
       StopAndFlushKeepSinkWhileResetClearsModeAndSink) {
  ASSERT_TRUE(enterSinkMode());
  std::shared_ptr<FakeSink> sinkA;
  ASSERT_TRUE(bindFakeSink(&sinkA));
  std::weak_ptr<FakeSink> weakSinkA = sinkA;

  ASSERT_EQ(mComponent->start(), C2_OK);

  std::list<std::unique_ptr<C2Work>> flushed;
  ASSERT_EQ(mComponent->flush_sm(C2Component::FLUSH_COMPONENT, &flushed),
            C2_OK);
  EXPECT_GT(sinkA->wakeCount.load(std::memory_order_acquire), 0);
  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::SINK);
  EXPECT_TRUE(hasSinkResourceNeeded());

  ASSERT_TRUE(submitEmptyEosAndWait(/*frameIndex=*/10u, /*timestampUs=*/10000));
  ASSERT_EQ(sinkA->snapshotFrames().size(), 1u);

  // stop() keeps SINK mode and bound sinkA; next start() needs no re-bind.
  ASSERT_EQ(mComponent->stop(), C2_OK);
  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::SINK);
  EXPECT_TRUE(hasSinkResourceNeeded());

  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_TRUE(submitEmptyEosAndWait(/*frameIndex=*/11u, /*timestampUs=*/11000));
  ASSERT_EQ(mComponent->stop(), C2_OK);

  EXPECT_EQ(
      sinkA->snapshotFrames(),
      (std::vector<RecordedSinkFrame>{{10u, 10000, true}, {11u, 11000, true}}));

  // Drop our local reference so reset() detaching sinkA is observable.
  sinkA.reset();
  ASSERT_FALSE(weakSinkA.expired());

  // reset() clears both SINK mode and the bound sink.
  ASSERT_EQ(mComponent->reset(), C2_OK);
  EXPECT_TRUE(weakSinkA.expired());
  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::NONE);
  EXPECT_TRUE(hasEmptyResourcesNeeded());

  // Re-entering SINK after reset() leaves no sink bound, so work fails until a
  // sink is bound again.
  ASSERT_TRUE(enterSinkMode());
  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_TRUE(
      submitEmptyEosExpectFailure(/*frameIndex=*/12u, /*timestampUs=*/12000));
  ASSERT_EQ(mComponent->stop(), C2_OK);
  std::shared_ptr<FakeSink> sinkB;
  ASSERT_TRUE(bindFakeSink(&sinkB));
  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_TRUE(submitEmptyEosAndWait(/*frameIndex=*/13u, /*timestampUs=*/13000));
  ASSERT_EQ(mComponent->stop(), C2_OK);
  EXPECT_EQ(sinkB->snapshotFrames(),
            (std::vector<RecordedSinkFrame>{{13u, 13000, true}}));
}

TEST_F(C2CuttlefishHevcDecTest,
       LateConfigSinkWhileRunningKeepsActiveRunOffSinkAndRequiresSinkNextRun) {
  ASSERT_EQ(mComponent->start(), C2_OK);

  // Late config(SINK) while running updates the interface mode and needed
  // resources, but cannot bind a sink or switch the active run's output path.
  ASSERT_TRUE(enterSinkMode());
  EXPECT_TRUE(hasSinkResourceNeeded());
  EXPECT_TRUE(setSinkOutputFailsWithoutResolving(C2_BAD_STATE));

  // Work submitted during the active NONE run completes without a sink.
  ASSERT_TRUE(submitEmptyEosAndWait(/*frameIndex=*/1u, /*timestampUs=*/1000));

  ASSERT_EQ(mComponent->stop(), C2_OK);

  // The next run starts in SINK mode with no bound sink, so work fails with
  // C2_BAD_STATE and no output buffers.
  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_TRUE(
      submitEmptyEosExpectFailure(/*frameIndex=*/100u, /*timestampUs=*/100000));
  ASSERT_EQ(mComponent->stop(), C2_OK);

  // Binding a sink while stopped enables the SINK output path on the next run.
  std::shared_ptr<FakeSink> sink;
  ASSERT_TRUE(bindFakeSink(&sink));
  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_TRUE(submitEmptyEosAndWait(/*frameIndex=*/2u, /*timestampUs=*/2000));
  ASSERT_EQ(mComponent->stop(), C2_OK);
  EXPECT_EQ(sink->snapshotFrames(),
            (std::vector<RecordedSinkFrame>{{2u, 2000, true}}));
}

TEST_F(C2CuttlefishHevcDecTest,
       LateConfigSinkWhileRunningCanBeClearedByResetAfterStop) {
  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_TRUE(enterSinkMode());
  ASSERT_EQ(mComponent->stop(), C2_OK);

  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_TRUE(
      submitEmptyEosExpectFailure(/*frameIndex=*/1u, /*timestampUs=*/1000));
  ASSERT_EQ(mComponent->stop(), C2_OK);

  ASSERT_EQ(mComponent->reset(), C2_OK);
  EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::NONE);
  EXPECT_TRUE(hasEmptyResourcesNeeded());

  ASSERT_EQ(mComponent->start(), C2_OK);
  ASSERT_TRUE(submitEmptyEosAndWait(/*frameIndex=*/2u, /*timestampUs=*/2000));
  ASSERT_EQ(mComponent->stop(), C2_OK);
}

TEST_F(C2CuttlefishHevcDecTest,
       ConcurrentLifecycleCallsCompleteWithoutDeadlock) {
  constexpr int kRounds = 10;
  constexpr int kThreadCount = 6;

  for (int round = 0; round < kRounds; ++round) {
    SCOPED_TRACE(::testing::Message() << "round=" << round);
    if (round > 0) {
      ASSERT_TRUE(recreateDecoder(static_cast<c2_node_id_t>(round)));
    }
    ASSERT_TRUE(enterSinkMode());
    std::weak_ptr<FakeSink> weakSink;
    {
      std::shared_ptr<FakeSink> sink;
      ASSERT_TRUE(bindFakeSink(&sink));
      weakSink = sink;
    }
    ASSERT_FALSE(weakSink.expired());

    if (round % 2 == 1) {
      ASSERT_EQ(mComponent->start(), C2_OK);
    }

    StartBarrier barrier(kThreadCount);
    c2_status_t startStatusA = C2_CORRUPTED;
    c2_status_t startStatusB = C2_CORRUPTED;
    c2_status_t stopStatus = C2_CORRUPTED;
    c2_status_t resetStatus = C2_CORRUPTED;
    c2_status_t releaseStatusA = C2_CORRUPTED;
    c2_status_t releaseStatusB = C2_CORRUPTED;

    std::thread startThreadA([&] {
      barrier.arriveAndWait();
      startStatusA = mComponent->start();
    });
    std::thread startThreadB([&] {
      barrier.arriveAndWait();
      startStatusB = mComponent->start();
    });
    std::thread stopThread([&] {
      barrier.arriveAndWait();
      stopStatus = mComponent->stop();
    });
    std::thread resetThread([&] {
      barrier.arriveAndWait();
      resetStatus = mComponent->reset();
    });
    std::thread releaseThreadA([&] {
      barrier.arriveAndWait();
      releaseStatusA = mComponent->release();
    });
    std::thread releaseThreadB([&] {
      barrier.arriveAndWait();
      releaseStatusB = mComponent->release();
    });

    startThreadA.join();
    startThreadB.join();
    stopThread.join();
    resetThread.join();
    releaseThreadA.join();
    releaseThreadB.join();

    EXPECT_TRUE(
        isStatusOneOf(startStatusA, {C2_OK, C2_BAD_STATE, C2_DUPLICATE}))
        << "startStatusA=" << startStatusA;
    EXPECT_TRUE(
        isStatusOneOf(startStatusB, {C2_OK, C2_BAD_STATE, C2_DUPLICATE}))
        << "startStatusB=" << startStatusB;
    EXPECT_TRUE(isStatusOneOf(stopStatus, {C2_OK, C2_BAD_STATE}))
        << "stopStatus=" << stopStatus;
    EXPECT_TRUE(isStatusOneOf(resetStatus, {C2_OK, C2_BAD_STATE}))
        << "resetStatus=" << resetStatus;
    EXPECT_TRUE(isStatusOneOf(releaseStatusA, {C2_OK, C2_DUPLICATE}))
        << "releaseStatusA=" << releaseStatusA;
    EXPECT_TRUE(isStatusOneOf(releaseStatusB, {C2_OK, C2_DUPLICATE}))
        << "releaseStatusB=" << releaseStatusB;
    EXPECT_EQ((releaseStatusA == C2_OK) + (releaseStatusB == C2_OK), 1);
    EXPECT_EQ(
        (releaseStatusA == C2_DUPLICATE) + (releaseStatusB == C2_DUPLICATE), 1);
    EXPECT_TRUE(weakSink.expired());

    // Post-release invariants hold regardless of thread interleaving.
    EXPECT_EQ(mComponent->start(), C2_BAD_STATE);
    EXPECT_EQ(mComponent->stop(), C2_BAD_STATE);
    EXPECT_EQ(mComponent->reset(), C2_BAD_STATE);
    EXPECT_EQ(mComponent->release(), C2_DUPLICATE);
    EXPECT_TRUE(setSinkOutputFailsWithoutResolving(C2_BAD_STATE));
    EXPECT_EQ(queryActiveTunneledMode(), TunneledMode::NONE);
    EXPECT_TRUE(hasEmptyResourcesNeeded());
    EXPECT_TRUE(hasSupportedTunneledModes(C2FieldSupportedValuesQuery::CURRENT,
                                          {TunneledMode::NONE}));
  }
}

#else  // !CUTTLEFISH_C2_SINK_MODE

TEST_F(C2CuttlefishHevcDecTest,
       SetSinkOutputReturnsOmittedWhenSinkModeDisabled) {
  EXPECT_TRUE(setSinkOutputFailsWithoutResolving(C2_OMITTED));

  std::vector<std::unique_ptr<C2Param>> heapParams;
  EXPECT_EQ(mIntf->query_vb({}, {C2PortTunneledModeTuning::output::PARAM_TYPE},
                            C2_MAY_BLOCK, &heapParams),
            C2_BAD_INDEX);
  heapParams.clear();
  EXPECT_EQ(mIntf->query_vb({}, {C2ResourcesNeededTuning::PARAM_TYPE},
                            C2_MAY_BLOCK, &heapParams),
            C2_BAD_INDEX);
}

#endif  // CUTTLEFISH_C2_SINK_MODE

}  // namespace
}  // namespace android

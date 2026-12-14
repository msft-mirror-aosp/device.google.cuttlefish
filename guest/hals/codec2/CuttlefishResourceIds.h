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

#pragma once

#include <cstdint>

#include <C2Config.h>

namespace android {

// Vendor resource ID for Cuttlefish's SINK presentation path, shared between
// CuttlefishComponentStore (C2ResourcesCapacityTuning) and decoders that
// support mode_t::SINK (C2ResourcesNeededTuning).
inline constexpr uint32_t kCuttlefishSinkResourceId =
    C2PlatformConfig::resource_id_t::VENDOR_START;

// Total sink-path capacity reported by CuttlefishComponentStore, matching
// PresentationHal's per-UID session limit (32; the global session limit is
// larger) and media_codecs.xml concurrent-instances maximum.
inline constexpr uint64_t kCuttlefishSinkResourceCapacity = 32;

// Sink-path resource units needed by a single decoder configured in SINK mode.
inline constexpr uint64_t kCuttlefishSinkResourcePerDecoder = 1;

}  // namespace android

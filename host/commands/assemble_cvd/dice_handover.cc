//
// Copyright (C) 2026 The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "host/commands/assemble_cvd/dice_handover.h"

#include <cstdint>
#include <format>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <absl/strings/numbers.h>

#include "common/libs/utils/result.h"
#include "guest_config.pb.h"
#include "host/commands/assemble_cvd/system_image_dir_path_resolution.h"

namespace cuttlefish {
namespace {

Result<OpenDiceConfig> BuildOpenDiceConfig(
    uint64_t memory_addr, uint64_t memory_size,
    std::optional<std::string> acpi_table,
    std::optional<std::string> device_tree_overlay) {
  CF_EXPECT(memory_size > 0,
            "open_dice.memory.size in guest config must be > 0");
  CF_EXPECT(acpi_table.has_value() != device_tree_overlay.has_value(),
            "open_dice in guest config must specify exactly one of "
            "acpi_table or device_tree_overlay");
  if (acpi_table.has_value()) {
    CF_EXPECT(!acpi_table->empty(),
              "open_dice.acpi_table in guest config must not be empty");
  }
  if (device_tree_overlay.has_value()) {
    CF_EXPECT(
        !device_tree_overlay->empty(),
        "open_dice.device_tree_overlay in guest config must not be empty");
  }
  return OpenDiceConfig{
      .memory_addr = memory_addr,
      .memory_size = memory_size,
      .acpi_table = std::move(acpi_table),
      .device_tree_overlay = std::move(device_tree_overlay),
  };
}

std::optional<std::string> MapGetOptional(
    const std::map<std::string, std::string>& info, const std::string& key) {
  const auto it = info.find(key);
  if (it == info.end()) {
    return std::nullopt;
  }
  return it->second;
}

}  // namespace

Result<OpenDiceConfig> ParseOpenDiceConfig(
    const config::OpenDice& open_dice_proto) {
  CF_EXPECT(open_dice_proto.has_memory(),
            "virtualization.open_dice in guest config is missing memory");
  const config::MemoryRegion& memory = open_dice_proto.memory();
  CF_EXPECT(memory.has_addr(),
            "virtualization.open_dice.memory in guest config is missing addr");
  CF_EXPECT(memory.has_size(),
            "virtualization.open_dice.memory in guest config is missing size");

  std::optional<std::string> acpi_table;
  std::optional<std::string> device_tree_overlay;
  switch (open_dice_proto.firmware_table_case()) {
    case config::OpenDice::kAcpiTable:
      acpi_table = open_dice_proto.acpi_table();
      break;
    case config::OpenDice::kDeviceTreeOverlay:
      device_tree_overlay = open_dice_proto.device_tree_overlay();
      break;
    case config::OpenDice::FIRMWARE_TABLE_NOT_SET:
      break;
  }
  return BuildOpenDiceConfig(memory.addr(), memory.size(),
                             std::move(acpi_table),
                             std::move(device_tree_overlay));
}

Result<std::optional<OpenDiceConfig>> ParseOpenDiceConfig(
    const std::map<std::string, std::string>& info) {
  const std::optional<std::string> open_dice_addr =
      MapGetOptional(info, "open_dice_memory_addr");
  const std::optional<std::string> open_dice_size =
      MapGetOptional(info, "open_dice_memory_size");
  const std::optional<std::string> open_dice_acpi =
      MapGetOptional(info, "open_dice_acpi_table");
  const std::optional<std::string> open_dice_dtbo =
      MapGetOptional(info, "open_dice_device_tree_overlay");
  if (!open_dice_addr.has_value() && !open_dice_size.has_value() &&
      !open_dice_acpi.has_value() && !open_dice_dtbo.has_value()) {
    return std::nullopt;
  }

  CF_EXPECT(open_dice_addr.has_value(),
            "open_dice_memory_addr must be set when configuring "
            "open_dice in android-info.txt");
  CF_EXPECT(open_dice_size.has_value(),
            "open_dice_memory_size must be set when configuring "
            "open_dice in android-info.txt");
  uint64_t memory_addr = 0;
  CF_EXPECTF(absl::SimpleHexAtoi(*open_dice_addr, &memory_addr),
             "Failed to parse value '{}' for open_dice_memory_addr",
             *open_dice_addr);
  uint64_t memory_size = 0;
  CF_EXPECTF(absl::SimpleHexAtoi(*open_dice_size, &memory_size),
             "Failed to parse value '{}' for open_dice_memory_size",
             *open_dice_size);
  return CF_EXPECT(BuildOpenDiceConfig(memory_addr, memory_size, open_dice_acpi,
                                       open_dice_dtbo));
}

Result<std::optional<DiceHandoverCrosvmArgs>> ResolveDiceHandoverCrosvmArgs(
    std::string_view dice_handover,
    const std::optional<OpenDiceConfig>& guest_open_dice,
    std::string_view system_image_dir,
    std::string_view existing_crosvm_file_backed_mapping,
    std::string_view existing_crosvm_acpi_table,
    std::string_view existing_crosvm_device_tree_overlay) {
  if (dice_handover.empty()) {
    return std::nullopt;
  }

  CF_EXPECT(guest_open_dice.has_value(),
            "--dice_handover is set, but guest config has no "
            "open_dice section");
  CF_EXPECT(existing_crosvm_file_backed_mapping.empty(),
            "--dice_handover conflicts with "
            "--crosvm_file_backed_mapping");

  const OpenDiceConfig& open_dice = *guest_open_dice;
  if (open_dice.acpi_table.has_value()) {
    CF_EXPECT(existing_crosvm_acpi_table.empty(),
              "--dice_handover conflicts with --crosvm_acpi_table");
  } else if (open_dice.device_tree_overlay.has_value()) {
    CF_EXPECT(existing_crosvm_device_tree_overlay.empty(),
              "--dice_handover conflicts with --crosvm_device_tree_overlay");
  } else {
    return CF_ERR(
        "guest config open_dice must specify acpi_table or "
        "device_tree_overlay");
  }

  const std::string resolved_handover = CF_EXPECT(ResolveSystemImageDirPath(
      dice_handover, system_image_dir, "--dice_handover"));
  DiceHandoverCrosvmArgs args{
      .file_backed_mapping =
          std::format("path={},addr=0x{:x},size=0x{:x}", resolved_handover,
                      open_dice.memory_addr, open_dice.memory_size),
  };

  if (open_dice.acpi_table.has_value()) {
    args.acpi_table = CF_EXPECT(ResolveSystemImageDirPath(
        *open_dice.acpi_table, system_image_dir, "open_dice.acpi_table"));
  } else {
    args.device_tree_overlay = CF_EXPECT(ResolveSystemImageDirPath(
        *open_dice.device_tree_overlay, system_image_dir,
        "open_dice.device_tree_overlay"));
  }

  return args;
}

}  // namespace cuttlefish

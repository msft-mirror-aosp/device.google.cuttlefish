#!/vendor/bin/sh

# Copyright 2024 Google Inc. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# This script is run right after Cuttlefish resumes the VM as part of taking a
# snapshot.

set -eux

check_service() {
  case "$(/system/bin/service check "$1")" in
    "Service $1: found") return 0 ;;
    "Service $1: not found") return 1 ;;
    *)
      echo "Failed to check service: $1" >&2
      exit 1
      ;;
  esac
}

if check_service bluetooth_manager; then
  /system/bin/cmd bluetooth_manager enable
fi

if check_service uwb; then
  /system/bin/cmd uwb enable-uwb
fi

if check_service nfc; then
  /system/bin/cmd nfc enable-nfc
fi

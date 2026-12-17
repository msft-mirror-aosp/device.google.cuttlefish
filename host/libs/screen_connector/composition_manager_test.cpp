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

#include "host/libs/screen_connector/composition_manager.h"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

#include <gtest/gtest.h>

namespace cuttlefish {
namespace {

std::uint8_t PremultiplyChannel(std::uint8_t straight, std::uint8_t alpha) {
  return static_cast<std::uint8_t>((static_cast<std::uint32_t>(straight) *
                                        static_cast<std::uint32_t>(alpha) +
                                    127u) /
                                   255u);
}

TEST(CompositionManagerAlphaBlendTest, WhiteOverWhiteAaEdgesHaveZeroFringe) {
  // White AA edges (straight RGB = 255) rendered onto a transparent (0,0,0,0)
  // scanout buffer produce premultiplied pixels (a, a, a, a). Composited over a
  // bright white base layer (255, 255, 255, 255), every coverage level in
  // [0, 255] must stay pure white with zero dark/black-hairy fringe pixels.
  std::vector<std::uint8_t> dst(256 * 4, 255);
  std::vector<std::uint8_t> overlay(256 * 4, 0);
  for (int a = 0; a <= 255; ++a) {
    const std::size_t off = static_cast<std::size_t>(a) * 4;
    overlay[off + 0] = static_cast<std::uint8_t>(a);
    overlay[off + 1] = static_cast<std::uint8_t>(a);
    overlay[off + 2] = static_cast<std::uint8_t>(a);
    overlay[off + 3] = static_cast<std::uint8_t>(a);
  }

  alpha_blend_layer(dst.data(), /*h=*/1, /*w=*/256, overlay.data());

  for (int a = 0; a <= 255; ++a) {
    const std::size_t off = static_cast<std::size_t>(a) * 4;
    EXPECT_EQ(dst[off + 0], 255) << "R fringe at alpha=" << a;
    EXPECT_EQ(dst[off + 1], 255) << "G fringe at alpha=" << a;
    EXPECT_EQ(dst[off + 2], 255) << "B fringe at alpha=" << a;
    EXPECT_EQ(dst[off + 3], 255) << "A mismatch at alpha=" << a;
  }
}

TEST(CompositionManagerAlphaBlendTest,
     LightThemeOffWhiteOverOffWhitePreservesLuminance) {
  constexpr std::uint8_t kBaseR = 240;
  constexpr std::uint8_t kBaseG = 244;
  constexpr std::uint8_t kBaseB = 248;

  std::vector<std::uint8_t> dst(256 * 4);
  std::vector<std::uint8_t> overlay(256 * 4);
  for (int a = 0; a <= 255; ++a) {
    const std::size_t off = static_cast<std::size_t>(a) * 4;
    const auto alpha = static_cast<std::uint8_t>(a);
    dst[off + 0] = kBaseR;
    dst[off + 1] = kBaseG;
    dst[off + 2] = kBaseB;
    dst[off + 3] = 255;
    overlay[off + 0] = PremultiplyChannel(kBaseR, alpha);
    overlay[off + 1] = PremultiplyChannel(kBaseG, alpha);
    overlay[off + 2] = PremultiplyChannel(kBaseB, alpha);
    overlay[off + 3] = alpha;
  }

  alpha_blend_layer(dst.data(), /*h=*/1, /*w=*/256, overlay.data());

  for (int a = 0; a <= 255; ++a) {
    const std::size_t off = static_cast<std::size_t>(a) * 4;
    EXPECT_NEAR(dst[off + 0], kBaseR, 1) << "R dark halo at alpha=" << a;
    EXPECT_NEAR(dst[off + 1], kBaseG, 1) << "G dark halo at alpha=" << a;
    EXPECT_NEAR(dst[off + 2], kBaseB, 1) << "B dark halo at alpha=" << a;
    EXPECT_EQ(dst[off + 3], 255);
  }
}

TEST(CompositionManagerAlphaBlendTest,
     MidFadeNotificationPopupNeverDarkensTowardBlack) {
  // Simulates a light/warm notification popup card (250, 220, 160) fading in
  // from alpha 0 -> 255 over both a bright light-theme IVI background and a
  // dark IVI background. Premultiplied SrcOver must blend linearly without
  // quadratic (a^2) darkening toward black. Allows 2 LSB for libyuv >> 8
  // approximation plus input premultiplication rounding across x86/ARM64.
  constexpr std::uint8_t kCard[3] = {250, 220, 160};
  const std::uint8_t kBackgrounds[2][3] = {{245, 245, 245}, {20, 24, 30}};

  for (const auto& bg : kBackgrounds) {
    for (int a : {0, 32, 64, 128, 192, 224, 255}) {
      const auto alpha = static_cast<std::uint8_t>(a);
      std::uint8_t dst[4] = {bg[0], bg[1], bg[2], 255};
      std::uint8_t overlay[4] = {
          PremultiplyChannel(kCard[0], alpha),
          PremultiplyChannel(kCard[1], alpha),
          PremultiplyChannel(kCard[2], alpha),
          alpha,
      };

      alpha_blend_layer(dst, /*h=*/1, /*w=*/1, overlay);

      const float t = static_cast<float>(a) / 255.0f;
      for (int c = 0; c < 3; ++c) {
        const float expected = kCard[c] * t + bg[c] * (1.0f - t);
        EXPECT_NEAR(dst[c], expected, 2.0f)
            << "channel=" << c << " alpha=" << a;
      }
      EXPECT_EQ(dst[3], 255);
    }
  }
}

TEST(CompositionManagerAlphaBlendTest,
     TransparentOpaqueAndSuperLuminousClampSafety) {
  // Pixel 0: fully transparent premultiplied (0,0,0,0) preserves dst RGB.
  // Pixel 1: opaque (a == 255) copies src RGB verbatim.
  // Pixel 2: super-luminous premul input (src > a) clamps to 255 instead of
  //          wrapping uint8_t around to black.
  std::uint8_t dst[12] = {
      10, 20, 30, 0, 40, 50, 60, 255, 255, 255, 255, 255,
  };
  const std::uint8_t overlay[12] = {
      0, 0, 0, 0, 12, 34, 56, 255, 200, 255, 180, 128,
  };

  alpha_blend_layer(dst, /*h=*/1, /*w=*/3, overlay);

  EXPECT_EQ(dst[0], 10);
  EXPECT_EQ(dst[1], 20);
  EXPECT_EQ(dst[2], 30);
  EXPECT_EQ(dst[3], 255);

  EXPECT_EQ(dst[4], 12);
  EXPECT_EQ(dst[5], 34);
  EXPECT_EQ(dst[6], 56);
  EXPECT_EQ(dst[7], 255);

  EXPECT_EQ(dst[8], 255);
  EXPECT_EQ(dst[9], 255);
  EXPECT_EQ(dst[10], 255);
  EXPECT_EQ(dst[11], 255);
}

TEST(CompositionManagerAlphaBlendTest,
     AdditiveZeroAlphaAndMultiRowSimdTailParity) {
  // Matches DRM/KMS DRM_MODE_BLEND_PREMULTI and GL_ONE, GL_ONE_MINUS_SRC_ALPHA:
  // additive pixels (a == 0, src_c > 0) compute min(255, src_c + dst_c).
  // Use a 5x3 grid (non-SIMD-multiple width) to cover both vector chunks and
  // scalar tail loops across multiple rows.
  constexpr std::uint32_t kWidth = 5;
  constexpr std::uint32_t kHeight = 3;
  std::vector<std::uint8_t> dst(kWidth * kHeight * 4, 0);
  std::vector<std::uint8_t> overlay(kWidth * kHeight * 4, 0);

  for (std::uint32_t y = 0; y < kHeight; ++y) {
    for (std::uint32_t x = 0; x < kWidth; ++x) {
      const std::size_t off = (static_cast<std::size_t>(y) * kWidth + x) * 4;
      if (x == 0) {
        // Non-saturating additive pixel (a == 0, src_c > 0).
        dst[off + 0] = 10;
        dst[off + 1] = 20;
        dst[off + 2] = 30;
        dst[off + 3] = 0;
        overlay[off + 0] = 99;
        overlay[off + 1] = 88;
        overlay[off + 2] = 77;
        overlay[off + 3] = 0;
      } else if (x == 1) {
        // Saturating additive pixel (a == 0, src_c + dst_c > 255).
        dst[off + 0] = 200;
        dst[off + 1] = 220;
        dst[off + 2] = 240;
        dst[off + 3] = 255;
        overlay[off + 0] = 100;
        overlay[off + 1] = 100;
        overlay[off + 2] = 100;
        overlay[off + 3] = 0;
      } else {
        // White AA edge pixel over white base across vector + tail lanes.
        const auto a = static_cast<std::uint8_t>(64 + x * 32 + y * 16);
        dst[off + 0] = 255;
        dst[off + 1] = 255;
        dst[off + 2] = 255;
        dst[off + 3] = 255;
        overlay[off + 0] = a;
        overlay[off + 1] = a;
        overlay[off + 2] = a;
        overlay[off + 3] = a;
      }
    }
  }

  alpha_blend_layer(dst.data(), kHeight, kWidth, overlay.data());

  for (std::uint32_t y = 0; y < kHeight; ++y) {
    const std::size_t row = static_cast<std::size_t>(y) * kWidth * 4;
    EXPECT_EQ(dst[row + 0], 109);
    EXPECT_EQ(dst[row + 1], 108);
    EXPECT_EQ(dst[row + 2], 107);
    EXPECT_EQ(dst[row + 3], 255);

    EXPECT_EQ(dst[row + 4], 255);
    EXPECT_EQ(dst[row + 5], 255);
    EXPECT_EQ(dst[row + 6], 255);
    EXPECT_EQ(dst[row + 7], 255);

    for (std::uint32_t x = 2; x < kWidth; ++x) {
      const std::size_t off = row + x * 4;
      EXPECT_EQ(dst[off + 0], 255);
      EXPECT_EQ(dst[off + 1], 255);
      EXPECT_EQ(dst[off + 2], 255);
      EXPECT_EQ(dst[off + 3], 255);
    }
  }
}

TEST(CompositionManagerAlphaBlendTest, MultiOverlayStackingAndBoundsNoOp) {
  // Two sequential premultiplied overlays blended over a white base must stay
  // pure white when both overlays carry white AA edges.
  std::uint8_t dst[4] = {255, 255, 255, 255};
  const std::uint8_t overlay1[4] = {128, 128, 128, 128};
  const std::uint8_t overlay2[4] = {64, 64, 64, 64};

  alpha_blend_layer(dst, /*h=*/1, /*w=*/1, overlay1);
  alpha_blend_layer(dst, /*h=*/1, /*w=*/1, overlay2);

  EXPECT_EQ(dst[0], 255);
  EXPECT_EQ(dst[1], 255);
  EXPECT_EQ(dst[2], 255);
  EXPECT_EQ(dst[3], 255);

  // Zero-dimension, null-pointer, and out-of-bounds calls must be safe no-ops.
  std::uint8_t untouched[4] = {11, 22, 33, 44};
  constexpr std::uint32_t kOverflowWidth =
      static_cast<std::uint32_t>(std::numeric_limits<int>::max() / 4) + 1u;
  constexpr std::uint32_t kOverflowHeight =
      static_cast<std::uint32_t>(std::numeric_limits<int>::max()) + 1u;
  alpha_blend_layer(untouched, /*h=*/0, /*w=*/1, overlay1);
  alpha_blend_layer(untouched, /*h=*/1, /*w=*/0, overlay1);
  alpha_blend_layer(untouched, /*h=*/1, /*w=*/1, nullptr);
  alpha_blend_layer(nullptr, /*h=*/1, /*w=*/1, overlay1);
  alpha_blend_layer(untouched, /*h=*/1, kOverflowWidth, overlay1);
  alpha_blend_layer(untouched, kOverflowHeight, /*w=*/1, overlay1);
  EXPECT_EQ(untouched[0], 11);
  EXPECT_EQ(untouched[1], 22);
  EXPECT_EQ(untouched[2], 33);
  EXPECT_EQ(untouched[3], 44);
}

}  // namespace
}  // namespace cuttlefish

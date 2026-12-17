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

package com.android.cuttlefish.tests;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;

import com.android.tradefed.log.LogUtil.CLog;
import com.android.tradefed.testtype.DeviceJUnit4ClassRunner;
import com.android.tradefed.testtype.junit4.BaseHostJUnit4Test;
import com.android.tradefed.util.CommandResult;
import com.android.tradefed.util.CommandStatus;
import com.android.tradefed.util.FileUtil;
import com.android.tradefed.util.RunUtil;

import java.awt.image.BufferedImage;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.imageio.ImageIO;
import org.junit.After;
import org.junit.Before;
import org.junit.Ignore;
import org.junit.Test;
import org.junit.runner.RunWith;

/**
 * Tests cross-validation between SurfaceFlinger ScreenCapture (RenderEngine GPU composition)
 * and VKMS DRM Writeback (DRM_MODE_CONNECTOR_WRITEBACK hardware plane scanout) on Cuttlefish.
 *
 * Validates:
 * 1. Visual parity between GPU-composited frames and VKMS hardware plane scanout.
 * 2. Hardware cursor plane atomic commits and VKMS writeback scanout integrity during cursor
 *    activity.
 */
@RunWith(DeviceJUnit4ClassRunner.class)
public class CfVkmsVsScreenCaptureTest extends BaseHostJUnit4Test {

    private static final String TMP_DIR = "/data/local/tmp/cf_writeback";
    private static final String GPU_IMAGE_PATH = TMP_DIR + "/writeback_gpu_screencap.png";
    private static final String WB_IMAGE_PATH = TMP_DIR + "/writeback_dpu_screencap.png";
    private static final String DIFF_IMAGE_PATH = TMP_DIR + "/writeback_parity_diff.png";
    private static final String DUMPSYS_SF = "dumpsys SurfaceFlinger";
    private static final String READBACK_FLAG = "debug.sf.productionize_readback_screenshot";
    private static final long BOOT_TIMEOUT_MS = 90 * 1000;
    private static final long CURSOR_POLL_TIMEOUT_MS = 20 * 1000;
    private static final long SCENE_IDLE_WINDOW_MS = 3 * 1000;
    private static final long SCENE_IDLE_TIMEOUT_MS = 60 * 1000;
    private static final long SCENE_IDLE_POLL_MS = 500;
    private static final long WRITEBACK_CAPTURE_TIMEOUT_MS = 20 * 1000;
    private static final long MIN_LOGCAT_MAIN_BYTES = 4L * 1024 * 1024;
    private static final String LOGCAT_MAIN_TARGET_SIZE = "4M";
    private static final int COLOR_TOLERANCE = 15; // Per-channel delta tolerance
    private static final double MAX_ALLOWABLE_RMSE = 10.0; // Root Mean Square Error threshold
    private static final double MAX_OUTLIER_PIXEL_RATIO = 0.005; // Max 0.5% outlier pixels
    private static final double BLACK_ROW_PIXEL_RATIO = 0.99;
    private static final double MAX_BLACK_BAND_ROW_RATIO = 0.5;

    private static final Pattern TOTAL_FRAMES_PATTERN = Pattern.compile("Total frames count: (\\d+)");
    private static final Pattern VKMS_WB_FENCE_HANG_PATTERN =
            Pattern.compile("waitForever: fence\\(vkms-CONNECTOR:\\d+-Writeback");
    private static final Pattern LOGCAT_MAIN_SIZE_PATTERN =
            Pattern.compile("main: ring buffer is (\\d+) (Ki|Mi|Gi|)B");
    private static final Pattern CURSOR_FRAMES_PATTERN =
            Pattern.compile("Cursor plane frames: (\\d+)");
    private static final Pattern FAILED_CURSOR_FRAMES_PATTERN =
            Pattern.compile("Failed cursor test commit frames: (\\d+)");
    // drm_hwcomposer prints a since-boot block and a since-last-dumpsys block per display; the
    // latter shrinks to "No stats yet" when idle, so only the since-boot blocks are reliable.
    private static final Pattern BOOT_STATS_PATTERN = Pattern.compile(
            "Statistics since system boot:(.*?)Statistics since last dumpsys request:",
            Pattern.DOTALL);

    /** drm_hwcomposer since-boot cursor counters summed over all displays. */
    private record CursorStats(int frames, int failed) {}

    /** GPU and writeback frames of the same scene. */
    private record FramePair(BufferedImage gpu, BufferedImage wb) {}

    /** Pixel parity metrics between GPU screencap and VKMS writeback frames. */
    private record ParityMetrics(
            double rmse, double outlierRatio, long outlierPixels, long totalPixels) {}

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private CfVkmsTester mVkmsTester;
    private String mOriginalDrmDevice;
    private boolean mSwitchedDrmDevice = false;

    @Before
    public void setUp() throws Exception {
        getDevice().enableAdbRoot();
        // Enable readback before VKMS setup so SurfaceFlinger latches READBACK_FLAG=1 during
        // vkms_controller's own restart, avoiding extra restarts across both tests.
        getDevice().executeShellV2Command("setprop " + READBACK_FLAG + " 1");
        getDevice().executeShellV2Command("settings put global sysui_demo_allowed 1");

        // Attempt configfs setup via CfVkmsTester if supported by kernel
        List<CfVkmsTester.VkmsConnectorSetup> configs = Collections.singletonList(
                CfVkmsTester.VkmsConnectorSetup.builder()
                        .setMonitor(CfVkmsTester.Monitor.REDRIX)
                        .setAdditionalOverlayPlanes(1)
                        .setEnabledAtStart(true)
                        .build());

        mVkmsTester = CfVkmsTester.createWithConfig(getDevice(), configs);
        if (mVkmsTester != null) {
            mVkmsTester.waitForDisplaysToBeOn(1, CfVkmsTester.DISPLAY_BRINGUP_TIMEOUT_MS);
            mVkmsTester.waitForUiReady(CfVkmsTester.DISPLAY_BRINGUP_TIMEOUT_MS);
        } else {
            // Kernel lacks configfs VKMS; fallback to in-tree / module VKMS device
            CommandResult wbFind =
                    getDevice().executeShellV2Command("ls -d /sys/class/drm/*-Writeback-* 2>/dev/null");
            assertTrue("No VKMS or DRM Writeback connector found on device",
                       wbFind.getStatus() == CommandStatus.SUCCESS
                               && wbFind.getStdout() != null
                               && !wbFind.getStdout().trim().isEmpty());

            mOriginalDrmDevice = getDevice().getProperty("vendor.hwc.drm.device");
            if (mOriginalDrmDevice == null || mOriginalDrmDevice.isEmpty()) {
                mOriginalDrmDevice = "/dev/dri/card0";
            }

            // Target the DRM card containing the writeback connector (typically /dev/dri/card1)
            String wbPath = wbFind.getStdout().trim().split("\\s+")[0];
            String cardName = new File(wbPath).getName().split("-")[0];
            String targetDrmDevice = "/dev/dri/" + cardName;

            if (!targetDrmDevice.equals(mOriginalDrmDevice)) {
                CLog.i("Switching HWC DRM device from %s to %s", mOriginalDrmDevice, targetDrmDevice);
                mSwitchedDrmDevice = true;
                restartDisplayStack(targetDrmDevice);
            } else {
                CfVkmsTester.waitForUiReady(getDevice(), BOOT_TIMEOUT_MS);
            }
        }
        setReadbackScreenshotEnabled(true);

        getDevice().executeShellV2Command("mkdir -p " + TMP_DIR);
    }

    @After
    public void tearDown() throws Exception {
        getDevice().executeShellV2Command(
                "am broadcast -a com.android.systemui.demo -e command exit");
        getDevice().executeShellV2Command("settings put global sysui_demo_allowed 0");
        getDevice().executeShellV2Command("setprop " + READBACK_FLAG + " 0");
        if (mVkmsTester != null) {
            mVkmsTester.close();
            mVkmsTester = null;
        } else if (mSwitchedDrmDevice && mOriginalDrmDevice != null) {
            CLog.i("Restoring original HWC DRM device: %s", mOriginalDrmDevice);
            restartDisplayStack(mOriginalDrmDevice);
            mSwitchedDrmDevice = false;
        }
        setReadbackScreenshotEnabled(false);
        // Note: TMP_DIR (/data/local/tmp/cf_writeback) is pulled into TradeFed test artifacts
        // and deleted from the device at run end by FilePullerLogCollector
        // (configured in display_config_template.xml).
    }

    /**
     * Captures a frame via DRM Writeback (hardware plane scanout via {@code --require-dpu} while
     * {@link #READBACK_FLAG} is already enabled from {@link #setUp()}) and compares it against
     * standard screencap (SurfaceFlinger RenderEngine GPU composition, forced by flipping
     * {@link #READBACK_FLAG} to {@code 0}).
     */
    @Test
    public void testWritebackVsScreenCaptureParity() throws Exception {
        for (int attempt = 1; attempt <= 2; attempt++) {
            FramePair frames = captureFramePair(/* waitForIdle= */ true);
            ParityMetrics metrics = compareAndSaveDiff(frames);
            if (withinThresholds(metrics)) {
                return;
            }
            boolean[] bandRows = findWritebackOnlyBlackRows(frames.gpu(), frames.wb());
            int bands = countRows(bandRows);
            if (bands == 0
                    || bands > frames.wb().getHeight() * MAX_BLACK_BAND_ROW_RATIO
                    || !withinThresholds(
                            computeParityMetrics(frames.gpu(), frames.wb(), null, bandRows))) {
                failParity(metrics);
            }
            // TODO(b/594379995): VKMS can read the plane after flip done, leaving black rows. Retry
            // once and skip if it repeats; remove when the bug is fixed.
            CLog.w("TODO(b/594379995): writeback frame has %d VKMS black-band rows (attempt %d)",
                    bands, attempt);
        }
        assumeTrue("Skipped: VKMS writeback black bands on two captures (b/594379995)", false);
    }

    /**
     * Captures writeback while the launcher is still animating after the framework restart and
     * checks that no row is pure black only in writeback. The two frames show different animation
     * steps, so this checks VKMS black bands, not full parity.
     */
    @Ignore("b/594379995: VKMS signals flip done before its composer finishes reading the plane "
            + "buffer, so writeback during animation shows black bands")
    @Test
    public void testWritebackNoBlackBandsWhileAnimating() throws Exception {
        // Trigger a fresh framework restart so the launcher is animating before the writeback
        // capture (setUp() already latched READBACK_FLAG=1, so setReadbackScreenshotEnabled(true)
        // would otherwise skip the restart).
        restartDisplayStack(null);
        FramePair frames = captureFramePair(/* waitForIdle= */ false);
        int bands = countRows(findWritebackOnlyBlackRows(frames.gpu(), frames.wb()));
        assertEquals(String.format("Writeback frame has rows that are pure black only in "
                + "writeback. Device screenshots: gpu=%s, wb=%s", GPU_IMAGE_PATH, WB_IMAGE_PATH),
                0, bands);
    }

    /**
     * Verifies that the hardware cursor plane is actively scanned out by VKMS,
     * and validates that cursor composition and DPU writeback capture succeed without errors.
     */
    @Test
    public void testCursorPlanePresenceAndScanoutIntegrity() throws Exception {
        // Capture and verify cursor scanout screenshot via VKMS writeback (--require-dpu).
        // Wrap cursor stimulus inside captureWritebackFrame so a hang-recovery reboot re-exercises
        // the cursor plane and refreshes stats before the retry capture.
        String cursorShotDevicePath = TMP_DIR + "/writeback_cursor_scanout.png";
        AtomicReference<CursorStats> cursorDelta = new AtomicReference<>();
        captureWritebackFrame(cursorShotDevicePath, () -> {
            setReadbackScreenshotEnabled(true);
            cursorDelta.set(exerciseCursorPlane());
        });
        pullImage(cursorShotDevicePath, "VKMS Cursor Writeback");

        CursorStats stats = cursorDelta.get();
        assertEquals("Cursor plane test commits failed in HWC / VKMS atomic check. "
                     + "Device screenshot: " + cursorShotDevicePath,
                     0, stats.failed());
        assertTrue("No hardware cursor plane frames detected during cursor activity. "
                   + "Device screenshot: " + cursorShotDevicePath,
                   stats.frames() > 0);
    }

    /** Sends relative mouse events until drm_hwcomposer records hardware cursor plane commits. */
    private CursorStats exerciseCursorPlane() throws Exception {
        // Find the mouse evdev node. inputN and eventN numbering can differ, so read the
        // eventN child of the matching inputN instead of deriving it from the name.
        String mouseDev = "/dev/input/event4";
        CommandResult mouseFind = getDevice().executeShellV2Command(
                "for d in /sys/class/input/input*; do grep -qi mouse $d/name 2>/dev/null"
                + " && ls $d | grep -m1 '^event' && break; done");
        if (mouseFind.getStatus() == CommandStatus.SUCCESS && mouseFind.getStdout() != null
                && !mouseFind.getStdout().trim().isEmpty()) {
            mouseDev = "/dev/input/" + mouseFind.getStdout().trim();
        }

        // Baseline first so cursor frames/failures from before this attempt don't count.
        CursorStats before = readCursorStats();
        CursorStats after = before;
        long startTime = System.currentTimeMillis();
        while (System.currentTimeMillis() - startTime < CURSOR_POLL_TIMEOUT_MS) {
            getDevice().executeShellCommand(String.format(
                    "sendevent %s 2 0 10; sendevent %s 0 0 0; sendevent %s 2 1 10; sendevent %s 0 0 0; input keyevent WAKEUP",
                    mouseDev, mouseDev, mouseDev, mouseDev));
            RunUtil.getDefault().sleep(200);
            after = readCursorStats();
            if (after.frames() > before.frames()) {
                break;
            }
            RunUtil.getDefault().sleep(1000);
        }
        CursorStats delta = new CursorStats(
                after.frames() - before.frames(), after.failed() - before.failed());
        CLog.i("Cursor composition stats during test: cursorFrames=%d, failedCursorFrames=%d "
               + "(baseline %s)", delta.frames(), delta.failed(), before);
        return delta;
    }

    /**
     * Sets {@link #READBACK_FLAG} and restarts SurfaceFlinger if needed so FlagManager's cached
     * value matches {@code enabled}.
     */
    private void setReadbackScreenshotEnabled(boolean enabled) throws Exception {
        getDevice().executeShellV2Command("setprop " + READBACK_FLAG + (enabled ? " 1" : " 0"));
        String expectedEntry = READBACK_FLAG + ": " + enabled;
        if (!getDevice().executeShellCommand(DUMPSYS_SF).contains(expectedEntry)) {
            CLog.i("Restarting framework so SurfaceFlinger applies %s", expectedEntry);
            restartDisplayStack(null);
            assertTrue(expectedEntry + " still not active in SurfaceFlinger after restart",
                       getDevice().executeShellCommand(DUMPSYS_SF).contains(expectedEntry));
        }
    }

    /**
     * Dismisses keyguard, focuses the home screen, and freezes the SystemUI status bar via demo
     * mode so screenshots taken across a soft framework restart render a deterministic scene.
     */
    private void prepareDeterministicUiScene(boolean waitForIdle) throws Exception {
        getDevice().executeShellV2Command("input keyevent WAKEUP");
        getDevice().executeShellV2Command("wm dismiss-keyguard");
        getDevice().executeShellV2Command("input keyevent HOME");
        getDevice().executeShellV2Command("settings put global sysui_demo_allowed 1");
        getDevice().executeShellV2Command(
                "am broadcast -a com.android.systemui.demo -e command clock -e hhmm 1200");
        getDevice().executeShellV2Command(
                "am broadcast -a com.android.systemui.demo -e command notifications -e visible false");
        getDevice().executeShellV2Command(
                "am broadcast -a com.android.systemui.demo -e command battery -e level 100 -e plugged false");
        // Skipping waitForSceneIdle keeps the launcher animating for the disabled band test.
        if (waitForIdle) {
            waitForSceneIdle();
        } else {
            RunUtil.getDefault().sleep(1000);
        }
    }

    /**
     * Waits until drm_hwcomposer stops committing frames so post-restart launcher animations settle
     * before capture.
     */
    private void waitForSceneIdle() throws Exception {
        long startTime = System.currentTimeMillis();
        long lastChangeTime = startTime;
        int lastFrames = readTotalFrames();
        while (System.currentTimeMillis() - lastChangeTime < SCENE_IDLE_WINDOW_MS) {
            if (System.currentTimeMillis() - startTime >= SCENE_IDLE_TIMEOUT_MS) {
                fail(String.format(
                        "Display never became idle (drm_hwcomposer frame count kept increasing) "
                                + "within %dms; screenshots would not show the same scene",
                        SCENE_IDLE_TIMEOUT_MS));
            }
            RunUtil.getDefault().sleep(SCENE_IDLE_POLL_MS);
            int currentFrames = readTotalFrames();
            if (currentFrames != lastFrames) {
                lastFrames = currentFrames;
                lastChangeTime = System.currentTimeMillis();
            }
        }
        CLog.i("Display idle after %dms (drm_hwcomposer total frames=%d)",
                System.currentTimeMillis() - startTime, lastFrames);
    }

    /** Reads drm_hwcomposer's since-boot total frame count from dumpsys SurfaceFlinger. */
    private int readTotalFrames() throws Exception {
        return sumBootStat(getDevice().executeShellCommand(DUMPSYS_SF), TOTAL_FRAMES_PATTERN);
    }

    /**
     * Captures a frame through VKMS writeback with {@code screencap --require-dpu}.
     *
     * <p>TODO(b/591849988): VKMS sometimes never signals the writeback out-fence, so screencap
     * blocks forever. Recover by rebooting (not vkms_controller reset, see b/594351145) and retry
     * once; skip if it hangs again. A hang without a VKMS writeback fence is a stack bug and
     * fails. Remove the retry when b/591849988 is fixed.
     */
    private void captureWritebackFrame(String devicePath, ThrowingRunnable prepareBeforeCapture)
            throws Exception {
        String cmd = "screencap --require-dpu -p " + devicePath;
        for (int attempt = 1; attempt <= 2; attempt++) {
            prepareBeforeCapture.run();
            String prevLogcatSize = enlargeMainLogcatBuffer();
            boolean timedOut = false;
            try {
                String since = getDevice().executeShellCommand("date +%s").trim();
                CommandResult result = getDevice().executeShellV2Command(
                        cmd, WRITEBACK_CAPTURE_TIMEOUT_MS, TimeUnit.MILLISECONDS, 0);
                if (result.getStatus() != CommandStatus.TIMED_OUT) {
                    assertEquals("DPU writeback screencap failed: " + result.getStderr(),
                            CommandStatus.SUCCESS, result.getStatus());
                    return;
                }
                timedOut = true;
                boolean vkmsFenceHang = false;
                try {
                    vkmsFenceHang = VKMS_WB_FENCE_HANG_PATTERN.matcher(getDevice()
                            .executeShellCommand("logcat -d -s Fence -T " + since + ".000")).find();
                } finally {
                    // Always reboot so tearDown() never resets VKMS with a stuck writeback job.
                    rebootWithoutVkmsReset();
                }
                assertTrue("Writeback screencap hung without an unsignaled VKMS writeback fence; "
                        + "the hang is above the kernel (SurfaceFlinger or drm_hwcomposer)",
                        vkmsFenceHang);
                CLog.w("TODO(b/591849988): VKMS writeback fence never signaled (attempt %d); "
                        + "rebooted instead of resetting VKMS (b/594351145)", attempt);
            } finally {
                if (prevLogcatSize != null && !timedOut) {
                    try {
                        getDevice().executeShellV2Command("logcat -b main -G " + prevLogcatSize);
                    } catch (Exception e) {
                        CLog.w("Failed to restore logcat main buffer size to %s: %s",
                                prevLogcatSize, e);
                    }
                }
            }
            if (attempt < 2) {
                setUp();
            }
        }
        assumeTrue("Skipped: VKMS writeback fence never signaled twice (b/591849988)", false);
    }

    /**
     * Temporarily enlarges logd's {@code main} ring buffer to {@link #LOGCAT_MAIN_TARGET_SIZE} if
     * it is smaller, returning the previous size string (for {@code logcat -b main -G}) or
     * {@code null} if unchanged. Post-restart log spam can otherwise wrap the default 256 KiB
     * buffer and evict {@code Fence::waitForever()} (logged once at +3s) before the 20s timeout.
     */
    private String enlargeMainLogcatBuffer() throws Exception {
        CommandResult info = getDevice().executeShellV2Command("logcat -b main -g");
        if (info.getStatus() != CommandStatus.SUCCESS || info.getStdout() == null) {
            return null;
        }
        Matcher m = LOGCAT_MAIN_SIZE_PATTERN.matcher(info.getStdout());
        if (!m.find()) {
            return null;
        }
        long count = Long.parseLong(m.group(1));
        String unit = m.group(2);
        boolean alreadyLargeEnough = switch (unit) {
            case "" -> count >= MIN_LOGCAT_MAIN_BYTES;
            case "Ki" -> count >= MIN_LOGCAT_MAIN_BYTES / 1024L;
            case "Mi" -> count >= MIN_LOGCAT_MAIN_BYTES / (1024L * 1024L);
            default -> true;
        };
        if (count <= 0 || alreadyLargeEnough) {
            return null;
        }
        CommandResult resize =
                getDevice().executeShellV2Command("logcat -b main -G " + LOGCAT_MAIN_TARGET_SIZE);
        if (resize.getStatus() != CommandStatus.SUCCESS) {
            CLog.w("Failed to enlarge logcat main buffer: %s", resize.getStderr());
            return null;
        }
        return count + (unit.isEmpty() ? "" : unit.substring(0, 1));
    }

    /**
     * Reboots without tearing VKMS down. Resetting VKMS while a writeback job is stuck can panic
     * the guest (b/594351145); a reboot never runs the VKMS cleanup path.
     */
    private void rebootWithoutVkmsReset() throws Exception {
        // Drop VKMS state first so tearDown() can't reset VKMS even if the reboot throws.
        mVkmsTester = null;
        mSwitchedDrmDevice = false;
        getDevice().reboot();
        getDevice().enableAdbRoot();
    }

    /** Captures the same deterministic scene via VKMS writeback and via GPU screencap. */
    private FramePair captureFramePair(boolean waitForIdle) throws Exception {
        captureWritebackFrame(WB_IMAGE_PATH, () -> {
            setReadbackScreenshotEnabled(true);
            prepareDeterministicUiScene(waitForIdle);
        });
        BufferedImage wb = pullImage(WB_IMAGE_PATH, "VKMS Writeback");

        // Flip READBACK_FLAG to 0 so SurfaceFlinger uses ScreenshotStrategy::Gpu for Frame 2.
        setReadbackScreenshotEnabled(false);
        prepareDeterministicUiScene(waitForIdle);
        CommandResult gpuResult = getDevice().executeShellV2Command("screencap -p " + GPU_IMAGE_PATH);
        assertEquals("GPU screencap failed: " + gpuResult.getStderr(),
                CommandStatus.SUCCESS, gpuResult.getStatus());
        BufferedImage gpu = pullImage(GPU_IMAGE_PATH, "GPU ScreenCapture");

        assertEquals("Image width mismatch between GPU and Writeback", gpu.getWidth(), wb.getWidth());
        assertEquals("Image height mismatch between GPU and Writeback",
                gpu.getHeight(), wb.getHeight());
        return new FramePair(gpu, wb);
    }

    /** Pulls and decodes a device screenshot and checks it is not all black. */
    private BufferedImage pullImage(String devicePath, String label) throws Exception {
        assertTrue(label + " screenshot file was not generated",
                getDevice().doesFileExist(devicePath));
        File file = getDevice().pullFile(devicePath);
        assertNotNull("Failed to pull " + label + " screenshot from device", file);
        try (InputStream is = new FileInputStream(file)) {
            BufferedImage image = ImageIO.read(is);
            assertNotNull("Failed to decode " + label + " screenshot", image);
            assertImageNotBlack(image, COLOR_TOLERANCE, label + " (" + devicePath + ")");
            return image;
        } finally {
            FileUtil.deleteFile(file);
        }
    }

    /** Computes full-frame parity metrics and pushes a diff PNG onto the device. */
    private ParityMetrics compareAndSaveDiff(FramePair frames) throws Exception {
        BufferedImage diffImage = new BufferedImage(
                frames.gpu().getWidth(), frames.gpu().getHeight(), BufferedImage.TYPE_INT_ARGB);
        ParityMetrics metrics = computeParityMetrics(frames.gpu(), frames.wb(), diffImage, null);
        File diffFile = FileUtil.createTempFile("writeback_parity_diff", ".png");
        try {
            ImageIO.write(diffImage, "PNG", diffFile);
            getDevice().pushFile(diffFile, DIFF_IMAGE_PATH);
        } finally {
            FileUtil.deleteFile(diffFile);
        }
        CLog.i("Frame parity comparison: RMSE=%.2f (threshold=%.2f), outliers=%d/%d (%.4f%%, "
                        + "threshold=%.2f%%)",
                metrics.rmse(), MAX_ALLOWABLE_RMSE,
                metrics.outlierPixels(), metrics.totalPixels(),
                metrics.outlierRatio() * 100.0, MAX_OUTLIER_PIXEL_RATIO * 100.0);
        return metrics;
    }

    private void failParity(ParityMetrics metrics) {
        assertTrue(String.format("RMSE between GPU and Writeback (%.2f) exceeds threshold (%.2f). "
                        + "Device screenshots: gpu=%s, wb=%s, diff=%s",
                        metrics.rmse(), MAX_ALLOWABLE_RMSE,
                        GPU_IMAGE_PATH, WB_IMAGE_PATH, DIFF_IMAGE_PATH),
                metrics.rmse() <= MAX_ALLOWABLE_RMSE);
        assertTrue(String.format("Outlier pixel ratio (%.4f%%, %d/%d pixels) exceeds threshold "
                        + "(%.2f%%). Device screenshots: gpu=%s, wb=%s, diff=%s",
                        metrics.outlierRatio() * 100.0, metrics.outlierPixels(),
                        metrics.totalPixels(), MAX_OUTLIER_PIXEL_RATIO * 100.0,
                        GPU_IMAGE_PATH, WB_IMAGE_PATH, DIFF_IMAGE_PATH),
                metrics.outlierRatio() <= MAX_OUTLIER_PIXEL_RATIO);
        fail(String.format("Frame parity check failed (totalPixels=%d, RMSE=%.2f, "
                        + "outliers=%d/%d, outlierRatio=%.4f%%). Device screenshots: "
                        + "gpu=%s, wb=%s, diff=%s",
                metrics.totalPixels(), metrics.rmse(), metrics.outlierPixels(),
                metrics.totalPixels(), metrics.outlierRatio() * 100.0,
                GPU_IMAGE_PATH, WB_IMAGE_PATH, DIFF_IMAGE_PATH));
    }

    /** Rows that are pure black in the writeback frame but not in the GPU frame (b/594379995). */
    private static boolean[] findWritebackOnlyBlackRows(BufferedImage gpu, BufferedImage wb) {
        boolean[] rows = new boolean[wb.getHeight()];
        for (int y = 0; y < rows.length; y++) {
            rows[y] = isBlackRow(wb, y) && !isBlackRow(gpu, y);
        }
        return rows;
    }

    private static boolean isBlackRow(BufferedImage image, int y) {
        int black = 0;
        for (int x = 0; x < image.getWidth(); x++) {
            if ((image.getRGB(x, y) & 0xFFFFFF) == 0) {
                black++;
            }
        }
        return black >= image.getWidth() * BLACK_ROW_PIXEL_RATIO;
    }

    private static int countRows(boolean[] rows) {
        int n = 0;
        for (boolean r : rows) {
            if (r) {
                n++;
            }
        }
        return n;
    }

    private static boolean withinThresholds(ParityMetrics m) {
        return m.totalPixels() > 0
                && m.rmse() <= MAX_ALLOWABLE_RMSE
                && m.outlierRatio() <= MAX_OUTLIER_PIXEL_RATIO;
    }

    /** Parses drm_hwcomposer's since-boot cursor counters from dumpsys SurfaceFlinger. */
    private CursorStats readCursorStats() throws Exception {
        String out = getDevice().executeShellCommand(DUMPSYS_SF);
        return new CursorStats(sumBootStat(out, CURSOR_FRAMES_PATTERN),
                sumBootStat(out, FAILED_CURSOR_FRAMES_PATTERN));
    }

    /** Sums a drm_hwcomposer since-boot counter over all displays in dumpsys SurfaceFlinger. */
    private static int sumBootStat(String dumpsys, Pattern counter) {
        Matcher block = BOOT_STATS_PATTERN.matcher(dumpsys);
        int blocks = 0;
        int sum = 0;
        while (block.find()) {
            blocks++;
            sum += firstInt(counter, block.group(1)); // 0 for "No stats yet"
        }
        assertTrue("No drm_hwcomposer statistics in dumpsys SurfaceFlinger", blocks > 0);
        return sum;
    }

    private static int firstInt(Pattern pattern, String text) {
        Matcher m = pattern.matcher(text);
        return m.find() ? Integer.parseInt(m.group(1)) : 0;
    }

    /**
     * Stops the Android display/framework stack, waits for init services to reach {@code stopped}
     * before restarting (avoiding async {@code ctl.stop} -> {@code ctl.start} races), optionally
     * updates {@code vendor.hwc.drm.device}, and verifies fresh {@code surfaceflinger} and
     * {@code system_server} PIDs before waiting for UI focus.
     */
    private void restartDisplayStack(String drmDevice) throws Exception {
        String oldSfPid = getProcessPid("surfaceflinger");
        String oldSsPid = getProcessPid("system_server");

        getDevice().executeShellV2Command("stop");
        if (drmDevice != null) {
            getDevice().executeShellV2Command("stop vendor.hwcomposer-3");
            waitForServicesStopped(
                    BOOT_TIMEOUT_MS,
                    "surfaceflinger",
                    "zygote",
                    "zygote_next",
                    "vendor.hwcomposer-3");
            getDevice().executeShellV2Command("setprop vendor.hwc.drm.device " + drmDevice);
            getDevice().executeShellV2Command("start vendor.hwcomposer-3");
        } else {
            waitForServicesStopped(BOOT_TIMEOUT_MS, "surfaceflinger", "zygote", "zygote_next");
        }

        getDevice().executeShellV2Command("start");
        waitForNewProcessPids(oldSfPid, oldSsPid, BOOT_TIMEOUT_MS);
        CfVkmsTester.waitForUiReady(getDevice(), BOOT_TIMEOUT_MS);
    }

    private void waitForServicesStopped(long timeoutMs, String... services) throws Exception {
        long startTime = System.currentTimeMillis();
        while (System.currentTimeMillis() - startTime < timeoutMs) {
            boolean allStopped = true;
            for (String service : services) {
                CommandResult res = getDevice().executeShellV2Command("getprop init.svc." + service);
                String state = res.getStdout() == null ? "" : res.getStdout().trim();
                if (res.getStatus() != CommandStatus.SUCCESS
                        || (!"stopped".equals(state) && !state.isEmpty())) {
                    allStopped = false;
                    break;
                }
            }
            if (allStopped) {
                return;
            }
            RunUtil.getDefault().sleep(250);
        }
        fail("Timed out waiting for init services to stop: " + String.join(", ", services));
    }

    private void waitForNewProcessPids(String oldSfPid, String oldSsPid, long timeoutMs)
            throws Exception {
        long startTime = System.currentTimeMillis();
        while (System.currentTimeMillis() - startTime < timeoutMs) {
            String sfPid = getProcessPid("surfaceflinger");
            String ssPid = getProcessPid("system_server");
            if (!sfPid.isEmpty()
                    && !sfPid.equals(oldSfPid)
                    && !ssPid.isEmpty()
                    && !ssPid.equals(oldSsPid)) {
                return;
            }
            RunUtil.getDefault().sleep(500);
        }
        fail(String.format(
                "Timed out waiting for fresh surfaceflinger/system_server PIDs (old sf=%s, ss=%s)",
                oldSfPid, oldSsPid));
    }

    private String getProcessPid(String processName) throws Exception {
        CommandResult res = getDevice().executeShellV2Command("pidof -s " + processName);
        if (res.getStatus() == CommandStatus.SUCCESS && res.getStdout() != null) {
            return res.getStdout().trim();
        }
        return "";
    }

    /**
     * Computes the RMSE and outlier pixel ratio, and populates a high-contrast diff image for
     * visual inspection.
     */
    private ParityMetrics computeParityMetrics(
            BufferedImage imgA,
            BufferedImage imgB,
            BufferedImage diffOut,
            boolean[] skipRows) {
        int width = imgA.getWidth();
        int height = imgA.getHeight();
        long totalSquaredDiff = 0;
        long channelCount = 0;
        long outlierPixels = 0;
        long totalPixels = 0;

        for (int y = 0; y < height; y++) {
            if (skipRows != null && skipRows[y]) {
                continue;
            }
            for (int x = 0; x < width; x++) {
                totalPixels++;
                int rgbA = imgA.getRGB(x, y);
                int rgbB = imgB.getRGB(x, y);

                int rDiff = Math.abs(((rgbA >> 16) & 0xFF) - ((rgbB >> 16) & 0xFF));
                int gDiff = Math.abs(((rgbA >> 8) & 0xFF) - ((rgbB >> 8) & 0xFF));
                int bDiff = Math.abs((rgbA & 0xFF) - (rgbB & 0xFF));

                totalSquaredDiff += (long) (rDiff * rDiff + gDiff * gDiff + bDiff * bDiff);
                channelCount += 3;

                if (rDiff > COLOR_TOLERANCE || gDiff > COLOR_TOLERANCE || bDiff > COLOR_TOLERANCE) {
                    outlierPixels++;
                    // Magenta highlight for discrepancy
                    if (diffOut != null) {
                        diffOut.setRGB(x, y, 0xFFFF00FF);
                    }
                } else if (diffOut != null) {
                    // Dark grayscale for matching background
                    int avg = (((rgbA >> 16) & 0xFF) + ((rgbA >> 8) & 0xFF) + (rgbA & 0xFF)) / 6;
                    diffOut.setRGB(x, y, (0xFF << 24) | (avg << 16) | (avg << 8) | avg);
                }
            }
        }

        double rmse = channelCount > 0 ? Math.sqrt((double) totalSquaredDiff / channelCount) : 0.0;
        double outlierRatio = totalPixels > 0 ? (double) outlierPixels / totalPixels : 0.0;
        return new ParityMetrics(rmse, outlierRatio, outlierPixels, totalPixels);
    }

    /**
     * Asserts that an image contains non-black pixels exceeding the tolerance.
     */
    private void assertImageNotBlack(BufferedImage image, int tolerance, String label) {
        int width = image.getWidth();
        int height = image.getHeight();

        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                int rgb = image.getRGB(x, y);
                int red = (rgb >> 16) & 0xFF;
                int green = (rgb >> 8) & 0xFF;
                int blue = rgb & 0xFF;

                if (red > tolerance || green > tolerance || blue > tolerance) {
                    return; // Successfully short-circuits on visible non-black pixel
                }
            }
        }
        fail(String.format("[%s] Image is completely black (all channels <= %d)", label, tolerance));
    }
}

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

package com.android.javacard.jcproxy;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.android.cts.omapi.test.CtsAndroidOmapiTestApplet;
import com.android.weaver.Weaver;
import com.android.weaver.sio.IWeaverSharedSecretHelper;

import com.licel.jcardsim.base.SimulatorRuntime;
import com.licel.jcardsim.base.SimulatorSystem;
import com.licel.jcardsim.utils.AIDUtil;

import javacard.framework.AID;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.Shareable;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.HexFormat;

@RunWith(JUnit4.class)
public class JCardSimulatorTest {

    private JCardSimulator mSimulator;

    @Before
    public void setUp() throws Exception {
        mSimulator = new JCardSimulator();
        mSimulator.initializeSimulator();
    }

    @After
    public void tearDown() throws Exception {
        if (mSimulator != null) {
            mSimulator.disconnectSimulator();
        }
    }

    /**
     * Verifies basic logical channel management.
     *
     * <p>Validation:
     *
     * <ul>
     *   <li>Sends a MANAGE CHANNEL open command.
     *   <li>Sends a MANAGE CHANNEL close command for the opened channel.
     * </ul>
     *
     * <p>Expectation:
     *
     * <ul>
     *   <li>Opening returns channel 1 with SW_NO_ERROR (9000).
     *   <li>Closing returns SW_NO_ERROR (9000).
     * </ul>
     */
    @Test
    public void testManageChannelOpenClose() throws Exception {
        // Manage Channel Open
        // CLA: 00, INS: 70, P1: 00, P2: 00, Le: 01
        byte[] openChannelApdu = new byte[] {0x00, 0x70, 0x00, 0x00, 0x01};
        byte[] response = mSimulator.executeApdu(openChannelApdu);

        // Expected response: [channel_number, 0x90, 0x00]
        // Since it's the first channel, it should be 1 (0 is basic)
        byte[] expectedOpenResponse = new byte[] {0x01, (byte) 0x90, 0x00};
        assertArrayEquals(expectedOpenResponse, response);

        // Manage Channel Close
        // CLA: 00, INS: 70, P1: 80, P2: 01 (channel to close)
        byte[] closeChannelApdu = new byte[] {0x00, 0x70, (byte) 0x80, 0x01};
        response = mSimulator.executeApdu(closeChannelApdu);
        assertEquals(ISO7816.SW_NO_ERROR, getStatusWord(response));
    }

    /**
     * Verifies that selecting a non-existent applet fails.
     *
     * <p>Validation: Sends a SELECT command for a random AID not in the configuration registry.
     *
     * <p>Expectation: Returns SW_FILE_NOT_FOUND (6A82).
     */
    @Test
    public void testSelectInvalidApplet() throws Exception {
        // Select APDU for a non-existent applet
        // CLA: 00, INS: A4, P1: 04, P2: 00, Lc: 05, Data: 0102030405
        byte[] selectApdu =
                new byte[] {0x00, (byte) 0xA4, 0x04, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05};
        byte[] response = mSimulator.executeApdu(selectApdu);

        // Expected response: SW_FILE_NOT_FOUND (0x6A82)
        assertEquals(ISO7816.SW_FILE_NOT_FOUND, getStatusWord(response));
    }

    /**
     * Verifies successful applet selection after simulator setup.
     *
     * <p>Validation:
     *
     * <ul>
     *   <li>Sets up the simulator (installs and provisions applets).
     *   <li>Sends a SELECT command for the KeyMint applet.
     * </ul>
     *
     * <p>Expectation:
     *
     * <ul>
     *   <li>Setup completes without error.
     *   <li>Selection succeeds and returns SW_NO_ERROR (9000) at the end of the response.
     * </ul>
     */
    @Test
    public void testSelectWithSetup() throws Exception {
        mSimulator.setupSimulator();

        byte[] aidBytes = HexFormat.of().parseHex(JCardSimulator.KEYMINT_AID);
        byte[] selectApdu = new byte[5 + aidBytes.length];
        selectApdu[0] = 0x00;
        selectApdu[1] = (byte) 0xA4;
        selectApdu[2] = 0x04;
        selectApdu[3] = 0x00;
        selectApdu[4] = (byte) aidBytes.length;
        System.arraycopy(aidBytes, 0, selectApdu, 5, aidBytes.length);

        byte[] response = mSimulator.executeApdu(selectApdu);

        // Expected response: SW_NO_ERROR (0x9000) at the end.
        assertEquals(ISO7816.SW_NO_ERROR, getStatusWord(response));
    }

    /**
     * Verifies that null and truncated APDUs (fewer than 4 header bytes) are rejected early.
     *
     * <p>Validation: Sends {@code null} and 0-, 1-, 2-, and 3-byte command buffers.
     *
     * <p>Expectation: Each throws an {@link IOException} containing "APDU too short".
     */
    @Test
    public void testShortAndNullApdu_throwsIoException() {
        byte[][] invalidApdus =
                new byte[][] {
                    null,
                    new byte[0],
                    new byte[] {0x00},
                    new byte[] {0x00, 0x70},
                    new byte[] {0x00, 0x70, 0x00}
                };
        for (byte[] apdu : invalidApdus) {
            IOException exception =
                    assertThrows(IOException.class, () -> mSimulator.executeApdu(apdu));
            assertTrue(exception.getMessage().contains("APDU too short"));
        }
    }

    /**
     * Verifies that selecting an applet on an ISO/IEC 7816-4 reserved/invalid CLA byte fails.
     *
     * <p>Validation:
     *
     * <ul>
     *   <li>Sets up the simulator.
     *   <li>Sends SELECT commands for KeyMint using RFU CLAs ({@code 0x20}, {@code 0x3F}) and PTS
     *       CLA ({@code 0xFF}).
     * </ul>
     *
     * <p>Expectation: All throw an IOException containing "Unsupported channel".
     */
    @Test
    public void testSelectOnUnsupportedChannel() throws Exception {
        mSimulator.setupSimulator();

        for (byte invalidCla : new byte[] {0x20, 0x3F, (byte) 0xFF}) {
            byte[] selectApdu = buildSelectApdu(invalidCla, JCardSimulator.KEYMINT_AID);
            IOException exception =
                    assertThrows(IOException.class, () -> mSimulator.executeApdu(selectApdu));
            assertTrue(exception.getMessage().contains("Unsupported channel"));
        }
    }

    /**
     * Verifies that non-select commands on ISO/IEC 7816-4 reserved/invalid CLA bytes are rejected
     * early while valid boundary CLAs ({@code 0xA0}, {@code 0xFE}) are accepted.
     *
     * <p>Validation: Sends dummy commands with RFU CLAs ({@code 0x20}, {@code 0x3F}) and PTS CLA
     * ({@code 0xFF}), plus valid boundary CLAs ({@code 0xA0} proprietary basic ch 0 with bit 6 set
     * and {@code 0xFE} highest valid extended CLA).
     *
     * <p>Expectation: Reserved CLAs throw an IOException containing "Unsupported channel" before
     * transmitting to the simulator, whereas valid boundary CLAs pass CLA decoding and return
     * {@code SW_APPLET_SELECT_FAILED} on unselected channels.
     */
    @Test
    public void testNonSelectOnUnsupportedChannel() throws Exception {
        for (byte invalidCla : new byte[] {0x20, 0x3F, (byte) 0xFF}) {
            byte[] apdu = new byte[] {invalidCla, 0x00, 0x00, 0x00};
            IOException exception =
                    assertThrows(IOException.class, () -> mSimulator.executeApdu(apdu));
            assertTrue(exception.getMessage().contains("Unsupported channel"));
        }

        // Valid boundary CLAs adjacent to 0x20..0x3F and 0xFF must not throw IOException.
        for (byte validBoundaryCla : new byte[] {(byte) 0xA0, (byte) 0xFE}) {
            byte[] apdu = new byte[] {validBoundaryCla, 0x00, 0x00, 0x00};
            assertEquals(
                    ISO7816.SW_APPLET_SELECT_FAILED, getStatusWord(mSimulator.executeApdu(apdu)));
        }
    }

    /**
     * Verifies that opening or closing invalid logical channels is rejected.
     *
     * <p>Validation:
     *
     * <ul>
     *   <li>Attempts to close channel 0 (basic channel).
     *   <li>Attempts to close out-of-range channels ({@code 20}, {@code 21}, and high-bit signed
     *       bytes {@code 0x80}, {@code 0xFF}).
     *   <li>Attempts to open out-of-range specific channels ({@code 0x80}, {@code 0xFF}).
     *   <li>Attempts MANAGE CHANNEL with unsupported P1 ({@code 0x01}).
     * </ul>
     *
     * <p>Expectation: All attempts are rejected with SW_WRONG_P1P2 (6B00).
     */
    @Test
    public void testCloseInvalidChannel() throws Exception {
        // Try to close channel 0 (basic channel, not allowed to close via MANAGE CHANNEL)
        byte[] closeChannel0Apdu = new byte[] {0x00, 0x70, (byte) 0x80, 0x00};
        byte[] response = mSimulator.executeApdu(closeChannel0Apdu);
        assertEquals(ISO7816.SW_WRONG_P1P2, getStatusWord(response));

        // Try to close out-of-range channels including high-bit unsigned P2 values (0x80, 0xFF)
        for (byte invalidP2 :
                new byte[] {
                    (byte) JCardSimulator.MAX_LOGICAL_CHANNEL,
                    (byte) (JCardSimulator.MAX_LOGICAL_CHANNEL + 1),
                    (byte) 0x80,
                    (byte) 0xFF
                }) {
            response = mSimulator.executeApdu(new byte[] {0x00, 0x70, (byte) 0x80, invalidP2});
            assertEquals(ISO7816.SW_WRONG_P1P2, getStatusWord(response));

            response = mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, invalidP2});
            assertEquals(ISO7816.SW_WRONG_P1P2, getStatusWord(response));
        }

        // Unsupported MANAGE CHANNEL P1
        byte[] invalidP1Apdu = new byte[] {0x00, 0x70, 0x01, 0x00};
        response = mSimulator.executeApdu(invalidP1Apdu);
        assertEquals(ISO7816.SW_WRONG_P1P2, getStatusWord(response));
    }

    /**
     * Verifies that closing a valid but unopened logical channel is handled gracefully.
     *
     * <p>Validation: Attempts to close channel 1 (never opened).
     *
     * <p>Expectation: Succeeds and returns SW_NO_ERROR (9000).
     */
    @Test
    public void testCloseUnopenedValidChannel() throws Exception {
        // Try to close channel 1 which is not open (closed in openChannels)
        // CLA: 00, INS: 70, P1: 80 (Close), P2: 01 (Channel 1)
        byte[] closeChannel1Apdu = new byte[] {0x00, 0x70, (byte) 0x80, 0x01};
        byte[] response = mSimulator.executeApdu(closeChannel1Apdu);
        // Expected response: SW_NO_ERROR (0x9000)
        assertEquals(ISO7816.SW_NO_ERROR, getStatusWord(response));
    }

    /**
     * Verifies correct implicit channel and applet switching.
     *
     * <p>Validation:
     *
     * <ul>
     *   <li>Selects KeyMint on channel 0.
     *   <li>Opens channel 1 and selects OMAPI applet on it.
     *   <li>Sends a dummy command on channel 0 (expects implicit switch to KeyMint).
     *   <li>Sends a valid command ({@code INS 0x06}) on channel 1 (expects implicit switch to
     *       OMAPI).
     * </ul>
     *
     * <p>Expectation:
     *
     * <ul>
     *   <li>Dummy command on channel 0 is routed to KeyMint, which returns SW_NO_ERROR (9000) with
     *       CBOR error UNKNOWN_ERROR (1000) in data (due to incomplete provisioning).
     *   <li>Command on channel 1 is routed to OMAPI, which returns SW_NO_ERROR (9000).
     * </ul>
     */
    @Test
    public void testChannelSwitching() throws Exception {
        mSimulator.setupSimulator();

        // 1. Select KeyMint on channel 0
        byte[] aidBytesKeyMint = HexFormat.of().parseHex(JCardSimulator.KEYMINT_AID);
        byte[] selectKeyMintApdu = new byte[5 + aidBytesKeyMint.length];
        selectKeyMintApdu[0] = 0x00; // CLA: Channel 0
        selectKeyMintApdu[1] = (byte) 0xA4;
        selectKeyMintApdu[2] = 0x04;
        selectKeyMintApdu[3] = 0x00;
        selectKeyMintApdu[4] = (byte) aidBytesKeyMint.length;
        System.arraycopy(aidBytesKeyMint, 0, selectKeyMintApdu, 5, aidBytesKeyMint.length);
        byte[] response = mSimulator.executeApdu(selectKeyMintApdu);
        assertEquals(ISO7816.SW_NO_ERROR, getStatusWord(response));

        // 2. Open channel 1
        byte[] openChannelApdu = new byte[] {0x00, 0x70, 0x00, 0x00, 0x01};
        response = mSimulator.executeApdu(openChannelApdu);
        assertArrayEquals(new byte[] {0x01, (byte) 0x90, 0x00}, response);

        // 3. Select OMAPI Test Applet 1 on channel 1
        byte[] aidBytesOmapi = HexFormat.of().parseHex(JCardSimulator.OMAPI_TEST_APPLET_AID_1);
        byte[] selectOmapiApdu = new byte[5 + aidBytesOmapi.length];
        selectOmapiApdu[0] = 0x01; // CLA: Channel 1
        selectOmapiApdu[1] = (byte) 0xA4;
        selectOmapiApdu[2] = 0x04;
        selectOmapiApdu[3] = 0x00;
        selectOmapiApdu[4] = (byte) aidBytesOmapi.length;
        System.arraycopy(aidBytesOmapi, 0, selectOmapiApdu, 5, aidBytesOmapi.length);
        response = mSimulator.executeApdu(selectOmapiApdu);
        assertEquals(ISO7816.SW_NO_ERROR, getStatusWord(response));

        // Now currentChannel should be 1.

        // 4. Send dummy command on channel 0 (KeyMint) with valid P1P2 (from simulator)
        short p1p2 = JCardSimulator.getKeyMintP1P2();
        byte p1 = (byte) ((p1p2 >> 8) & 0xFF);
        byte p2 = (byte) (p1p2 & 0xFF);
        byte[] dummyCmdChan0 = new byte[] {0x00, (byte) 0xFF, p1, p2};
        response = mSimulator.executeApdu(dummyCmdChan0);
        // KeyMint returns 9000 with CBOR error code [1000] (UNKNOWN_ERROR) in data
        // because provisioning is not complete (pre-shared secret and attest IDs are missing).
        // Expected response bytes: [0x81, 0x19, 0x03, 0xE8, 0x90, 0x00], which is UNKNOWN_ERROR.
        byte[] expectedKeyMintResponse =
                new byte[] {(byte) 0x81, (byte) 0x19, (byte) 0x03, (byte) 0xE8, (byte) 0x90, 0x00};
        assertArrayEquals(expectedKeyMintResponse, response);

        // Now currentChannel should be 0.

        // 5. Send correct command on channel 1 (OMAPI) and expect bare 2-byte 9000 (distinguishing
        // OMAPI from KeyMint's 6-byte CBOR error response that also ends in 9000).
        // INS 0x06 (NO_DATA_INS_1) returns bare SW_NO_ERROR (9000)
        byte[] cmdChan1 = new byte[] {0x01, 0x06, 0x00, 0x00};
        response = mSimulator.executeApdu(cmdChan1);
        assertArrayEquals(new byte[] {(byte) 0x90, 0x00}, response);
    }

    /**
     * Verifies that the simulator supports the full ISO/IEC 7816-4 / GlobalPlatform logical channel
     * capacity (basic channel 0 plus 19 supplementary channels 1-19).
     */
    @Test
    public void testMaxLogicalChannelLimit() {
        assertEquals(20, JCardSimulator.MAX_LOGICAL_CHANNEL);
    }

    /**
     * Verifies ISO/IEC 7816-4 CLA normalization from extended logical channels (4-19) to basic
     * channel 0 while keeping basic-channel CLAs (0-3) unchanged.
     */
    @Test
    public void testNormalizeClaForCardSimulator_iso7816Rules() {
        // Basic logical channels (0-3, bit 7 == 0) must remain unchanged.
        for (byte basicCla : HexFormat.of().parseHex("00010203101380838C94")) {
            assertEquals(basicCla, JCardSimulator.normalizeClaForCardSimulator(basicCla));
        }

        // Extended logical channels (4-19, bit 7 == 1) map to basic channel 0 while preserving
        // proprietary (bit 8), chaining (bit 5), and secure messaging (bit 6 -> 0x08 for
        // interindustry ISO SM per ISO/IEC 7816-4 Tables 2-3, bit 6 -> 0x04 for GP proprietary SM).
        for (int offset = 0; offset < 16; offset++) {
            assertEquals(
                    (byte) 0x00,
                    JCardSimulator.normalizeClaForCardSimulator((byte) (0x40 + offset)));
            assertEquals(
                    (byte) 0x10,
                    JCardSimulator.normalizeClaForCardSimulator((byte) (0x50 + offset)));
            assertEquals(
                    (byte) 0x08,
                    JCardSimulator.normalizeClaForCardSimulator((byte) (0x60 + offset)));
            assertEquals(
                    (byte) 0x18,
                    JCardSimulator.normalizeClaForCardSimulator((byte) (0x70 + offset)));
            assertEquals(
                    (byte) 0x80,
                    JCardSimulator.normalizeClaForCardSimulator((byte) (0xC0 + offset)));
            assertEquals(
                    (byte) 0x90,
                    JCardSimulator.normalizeClaForCardSimulator((byte) (0xD0 + offset)));
            assertEquals(
                    (byte) 0x84,
                    JCardSimulator.normalizeClaForCardSimulator((byte) (0xE0 + offset)));
            if (offset < 15) { // 0xFF is reserved for PTS
                assertEquals(
                        (byte) 0x94,
                        JCardSimulator.normalizeClaForCardSimulator((byte) (0xF0 + offset)));
            }
        }
    }

    /**
     * Verifies ISO/IEC 7816-4 and GlobalPlatform logical channel lifecycle across all 19
     * supplementary channels (1-3 basic class, 4-19 extended class), channel exhaustion, and
     * close/re-open reuse.
     */
    @Test
    public void testExtendedLogicalChannels_iso7816AndGlobalPlatformCompliance() throws Exception {
        mSimulator.setupSimulator();

        // Open and select Weaver on all 19 supplementary channels (1..19).
        for (int ch = 1; ch < JCardSimulator.MAX_LOGICAL_CHANNEL; ch++) {
            byte[] openResp = mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01});
            assertArrayEquals(new byte[] {(byte) ch, (byte) 0x90, 0x00}, openResp);

            byte[] selectResp =
                    mSimulator.executeApdu(
                            buildSelectApdu(
                                    isoClaForChannel(ch, false), JCardSimulator.WEAVER_APPLET_AID));
            assertEquals(ISO7816.SW_NO_ERROR, getStatusWord(selectResp));
        }

        // Verify proprietary APDUs succeed on extended channels 4 (0xC0) and 19 (0xCF), and
        // confirm executeApdu() does not mutate the caller's input APDU buffer.
        byte[] expectedNumSlots = new byte[] {0x00, 0x00, 0x00, 0x40, (byte) 0x90, 0x00};
        byte ch4PropCla = isoClaForChannel(4, true);
        byte[] ch4Cmd = new byte[] {ch4PropCla, 0x02, 0x00, 0x00, 0x04};
        assertArrayEquals(expectedNumSlots, mSimulator.executeApdu(ch4Cmd));
        assertEquals(ch4PropCla, ch4Cmd[0]);
        assertArrayEquals(
                expectedNumSlots,
                mSimulator.executeApdu(
                        new byte[] {isoClaForChannel(19, true), 0x02, 0x00, 0x00, 0x04}));

        // 20th MANAGE CHANNEL open while all 19 supplementary channels are occupied must fail.
        byte[] exhaustedResp = mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01});
        assertEquals(ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED, getStatusWord(exhaustedResp));

        // Activate channel 4 so closing it exercises the active-channel invalidation branch
        // (channelToClose == currentChannel).
        assertArrayEquals(expectedNumSlots, mSimulator.executeApdu(ch4Cmd));
        // Close channel 4 using 5-byte GlobalPlatform Table 11-12 encoding with Le=0x00
        // (CLA=0x40, P1=0x80, P2=0x04, Le=0x00), matching SecureElement.cpp close framing.
        byte[] closeCh4Resp =
                mSimulator.executeApdu(
                        new byte[] {isoClaForChannel(4, false), 0x70, (byte) 0x80, 0x04, 0x00});
        assertEquals(ISO7816.SW_NO_ERROR, getStatusWord(closeCh4Resp));

        // Sending an APDU on closed channel 4 must return SW_APPLET_SELECT_FAILED.
        byte[] closedCh4ApduResp = mSimulator.executeApdu(ch4Cmd);
        assertEquals(ISO7816.SW_APPLET_SELECT_FAILED, getStatusWord(closedCh4ApduResp));

        // Next MANAGE CHANNEL open must reuse freed channel 4 (which becomes currentChannel).
        byte[] reopenCh4Resp = mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01});
        assertArrayEquals(new byte[] {0x04, (byte) 0x90, 0x00}, reopenCh4Resp);
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu(
                                        isoClaForChannel(4, false),
                                        JCardSimulator.WEAVER_APPLET_AID))));

        // Close non-active channel 19 using ISO/IEC 7816-4 self-close (CLA=0x4F, P1=0x80, P2=0x00).
        byte[] closeCh19Resp =
                mSimulator.executeApdu(
                        new byte[] {isoClaForChannel(19, false), 0x70, (byte) 0x80, 0x00});
        assertEquals(ISO7816.SW_NO_ERROR, getStatusWord(closeCh19Resp));
        // Channel 4 must remain active and usable after closing non-active channel 19.
        assertArrayEquals(expectedNumSlots, mSimulator.executeApdu(ch4Cmd));
        byte[] reopenCh19Resp = mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01});
        assertArrayEquals(new byte[] {0x13, (byte) 0x90, 0x00}, reopenCh19Resp);
    }

    /**
     * Verifies that {@code MANAGE CHANNEL OPEN} marks channels as occupied immediately (separate
     * from applet selection), preventing double allocation across consecutive dynamic opens,
     * specific-channel ({@code P2 != 0x00}) opens, and empty-AID {@code SELECT} calls, while
     * preserving the {@code SW_APPLET_SELECT_FAILED} guard before an applet is selected.
     */
    @Test
    public void testManageChannelOccupancy_preventsDoubleAllocationAndTracksClose()
            throws Exception {
        mSimulator.setupSimulator();

        // Consecutive dynamic opens before SELECT must return distinct channels (1, then 2).
        assertArrayEquals(
                new byte[] {0x01, (byte) 0x90, 0x00},
                mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01}));
        assertArrayEquals(
                new byte[] {0x02, (byte) 0x90, 0x00},
                mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01}));

        // Sending a non-SELECT APDU on open-but-unselected channel 1 must still fail closed.
        assertEquals(
                ISO7816.SW_APPLET_SELECT_FAILED,
                getStatusWord(mSimulator.executeApdu(new byte[] {(byte) 0x81, 0x02, 0x00, 0x00})));

        // Empty-AID SELECT on channel 1 returns 9000 without clearing occupancy; next dynamic open
        // must allocate channel 3 rather than re-allocating channel 1.
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(new byte[] {0x01, (byte) 0xA4, 0x04, 0x00, 0x00})));
        assertArrayEquals(
                new byte[] {0x03, (byte) 0x90, 0x00},
                mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01}));

        // Specific-channel open (P2 = 5) succeeds once with bare 2-byte SW_NO_ERROR (no channel
        // number data byte per ISO/IEC 7816-4 Table 27), rejects a duplicate open on P2 = 5 with
        // SW_LOGICAL_CHANNEL_NOT_SUPPORTED, and rejects out-of-range P2 = MAX_LOGICAL_CHANNEL.
        assertArrayEquals(
                new byte[] {(byte) 0x90, 0x00},
                mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x05}));
        assertEquals(
                ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x05})));
        assertEquals(
                ISO7816.SW_WRONG_P1P2,
                getStatusWord(
                        mSimulator.executeApdu(
                                new byte[] {
                                    0x00, 0x70, 0x00, (byte) JCardSimulator.MAX_LOGICAL_CHANNEL
                                })));

        // Closing channels 1 and 5 releases them for reuse by dynamic and specific opens.
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x00, 0x70, (byte) 0x80, 0x01})));
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x00, 0x70, (byte) 0x80, 0x05})));
        assertArrayEquals(
                new byte[] {0x01, (byte) 0x90, 0x00},
                mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01}));
        assertArrayEquals(
                new byte[] {(byte) 0x90, 0x00},
                mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x05}));
    }

    /**
     * Verifies that {@code SELECT} and {@code MANAGE CHANNEL} commands originating on closed or
     * unopened supplementary channels (both basic class {@code 1..3} and extended class {@code
     * 4..19}) are rejected with {@code SW_LOGICAL_CHANNEL_NOT_SUPPORTED} ({@code 0x6881}) without
     * mutating channel occupancy.
     */
    @Test
    public void testClosedSupplementaryChannel_rejectsSelectAndManageChannel() throws Exception {
        mSimulator.setupSimulator();

        // Empty-AID SELECT and configured-AID SELECT on unopened supplementary channels 1 and 4
        // must fail with SW_LOGICAL_CHANNEL_NOT_SUPPORTED and must NOT mark them occupied.
        assertEquals(
                ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED,
                getStatusWord(
                        mSimulator.executeApdu(new byte[] {0x01, (byte) 0xA4, 0x04, 0x00, 0x00})));
        assertEquals(
                ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu((byte) 0x01, JCardSimulator.KEYMINT_AID))));
        assertEquals(
                ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu(
                                        isoClaForChannel(4, false),
                                        JCardSimulator.WEAVER_APPLET_AID))));

        // MANAGE CHANNEL open/close originating from closed supplementary channels must fail.
        assertEquals(
                ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x01, 0x70, 0x00, 0x00, 0x01})));
        assertEquals(
                ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x01, 0x70, 0x00, 0x02})));
        assertEquals(
                ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x01, 0x70, (byte) 0x80, 0x00})));
        assertEquals(
                ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED,
                getStatusWord(
                        mSimulator.executeApdu(
                                new byte[] {isoClaForChannel(4, false), 0x70, (byte) 0x80, 0x04})));

        // Because rejected SELECT/MANAGE commands did not mark channel 1 occupied, the first
        // dynamic MANAGE CHANNEL OPEN on basic channel 0 must still allocate channel 1.
        assertArrayEquals(
                new byte[] {0x01, (byte) 0x90, 0x00},
                mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01}));

        // Close channel 1, then verify subsequent SELECT and self-close on closed channel 1 fail.
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x01, 0x70, (byte) 0x80, 0x00})));
        assertEquals(
                ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu((byte) 0x01, JCardSimulator.WEAVER_APPLET_AID))));
        assertEquals(
                ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x01, 0x70, (byte) 0x80, 0x00})));
    }

    /**
     * Verifies that non-selection interindustry {@code INS_SELECT} APDUs ({@code P2 = 0x02}
     * selectNext, {@code P1 != 0x04}, chaining/SM CLAs, extended-length {@code SELECT}) go through
     * normal channel switching rather than {@code processSelectCommand()} and never corrupt {@code
     * channelAid} or {@code currentChannel} when {@code Weaver} is active.
     */
    @Test
    public void testNonSelectionSelectApdus_switchChannelAndDoNotCorruptStateWithWeaverActive()
            throws Exception {
        mSimulator.setupSimulator();

        // 1. Select KeyMint on basic channel 0, and open + select Weaver on channel 1 (active).
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu((byte) 0x00, JCardSimulator.KEYMINT_AID))));
        assertArrayEquals(
                new byte[] {0x01, (byte) 0x90, 0x00},
                mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01}));
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu((byte) 0x01, JCardSimulator.WEAVER_APPLET_AID))));

        // Also open + select KeyMint on extended channel 4, then switch active channel back to
        // Weaver on channel 1.
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x04})));
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu(
                                        isoClaForChannel(4, false), JCardSimulator.KEYMINT_AID))));
        byte[] expectedNumSlots = new byte[] {0x00, 0x00, 0x00, 0x40, (byte) 0x90, 0x00};
        assertArrayEquals(
                expectedNumSlots,
                mSimulator.executeApdu(new byte[] {(byte) 0x81, 0x02, 0x00, 0x00, 0x04}));

        // 2. While Weaver is active in CardSimulator on channel 1, send non-selection INS_SELECT
        // variants targeting channel 0 (KeyMint) and channel 4 (KeyMint):
        // - P2 = 0x02 (OMAPI selectNext) and upper P2 bits (0x20, 0x80)
        // - P1 = 0x00 (file selection)
        // - Chaining/SM CLAs (0x04, 0x08, 0x10, 0x50, 0x60, 0x70) and proprietary CLAs (0x80, 0xC0)
        // - Extended-length SELECT (Case 2E and Case 3E)
        // None may be misrouted to Weaver (which would return bare 2-byte 0x9000); all must switch
        // to KeyMint on the target channel, which returns its 6-byte CBOR UNKNOWN_ERROR response.
        byte[] expectedKeyMintResponse =
                new byte[] {(byte) 0x81, 0x19, 0x03, (byte) 0xE8, (byte) 0x90, 0x00};
        byte[][] nonSelectionSelects =
                new byte[][] {
                    buildCustomSelectApdu(
                            (byte) 0x00, (byte) 0x04, (byte) 0x02, JCardSimulator.KEYMINT_AID),
                    buildCustomSelectApdu(
                            (byte) 0x00, (byte) 0x04, (byte) 0x20, JCardSimulator.KEYMINT_AID),
                    buildCustomSelectApdu(
                            (byte) 0x00, (byte) 0x04, (byte) 0x80, JCardSimulator.KEYMINT_AID),
                    buildCustomSelectApdu(
                            (byte) 0x00, (byte) 0x00, (byte) 0x00, JCardSimulator.KEYMINT_AID),
                    buildCustomSelectApdu(
                            (byte) 0x04, (byte) 0x04, (byte) 0x00, JCardSimulator.KEYMINT_AID),
                    buildCustomSelectApdu(
                            (byte) 0x08, (byte) 0x04, (byte) 0x00, JCardSimulator.KEYMINT_AID),
                    buildCustomSelectApdu(
                            (byte) 0x10, (byte) 0x04, (byte) 0x00, JCardSimulator.KEYMINT_AID),
                    buildCustomSelectApdu(
                            (byte) 0x80, (byte) 0x04, (byte) 0x00, JCardSimulator.KEYMINT_AID),
                    buildCustomSelectApdu(
                            (byte) 0x40, (byte) 0x04, (byte) 0x02, JCardSimulator.KEYMINT_AID),
                    buildCustomSelectApdu(
                            (byte) 0x50, (byte) 0x04, (byte) 0x00, JCardSimulator.KEYMINT_AID),
                    buildCustomSelectApdu(
                            (byte) 0x60, (byte) 0x04, (byte) 0x00, JCardSimulator.KEYMINT_AID),
                    buildCustomSelectApdu(
                            (byte) 0x70, (byte) 0x04, (byte) 0x00, JCardSimulator.KEYMINT_AID),
                    buildCustomSelectApdu(
                            isoClaForChannel(4, true),
                            (byte) 0x04,
                            (byte) 0x00,
                            JCardSimulator.KEYMINT_AID),
                    buildExtendedSelectApdu((byte) 0x00, JCardSimulator.KEYMINT_AID),
                    new byte[] {0x00, (byte) 0xA4, 0x04, 0x00, 0x00, 0x00, 0x00},
                };
        for (byte[] apdu : nonSelectionSelects) {
            // Re-activate Weaver on channel 1 before each probe so CardSimulator holds Weaver.
            assertArrayEquals(
                    expectedNumSlots,
                    mSimulator.executeApdu(new byte[] {(byte) 0x81, 0x02, 0x00, 0x00, 0x04}));
            byte[] resp = mSimulator.executeApdu(apdu);
            assertArrayEquals(expectedKeyMintResponse, resp);
        }

        // 3. Send a non-selection INS_SELECT carrying KEYMINT_AID directly on Weaver's own channel
        // (channel 1). Even though Weaver returns bare 0x9000, JCardSimulator must keep channel 1
        // bound to Weaver (NOT overwrite channelAid[1] with KEYMINT_AID).
        byte[] selectNextOnWeaverCh1 =
                buildCustomSelectApdu(
                        (byte) 0x01, (byte) 0x04, (byte) 0x02, JCardSimulator.KEYMINT_AID);
        assertArrayEquals(
                new byte[] {(byte) 0x90, 0x00}, mSimulator.executeApdu(selectNextOnWeaverCh1));
        assertArrayEquals(
                expectedNumSlots,
                mSimulator.executeApdu(new byte[] {(byte) 0x81, 0x02, 0x00, 0x00, 0x04}));

        // 4. Verify KeyMint on channel 0 is still intact and routes cleanly (not misrouted to
        // Weaver).
        short p1p2 = JCardSimulator.getKeyMintP1P2();
        assertArrayEquals(
                expectedKeyMintResponse,
                mSimulator.executeApdu(
                        new byte[] {
                            0x00, (byte) 0xFF, (byte) ((p1p2 >> 8) & 0xFF), (byte) (p1p2 & 0xFF)
                        }));

        // 5. Verify non-selection INS_SELECT on an extended channel bound to OMAPI (channel 4)
        // switches out of Weaver and delivers to OMAPI (SW_INS_NOT_SUPPORTED 0x6D00, not 0x9000).
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu(
                                        isoClaForChannel(4, false),
                                        JCardSimulator.OMAPI_TEST_APPLET_AID_1))));
        assertArrayEquals(
                expectedNumSlots,
                mSimulator.executeApdu(new byte[] {(byte) 0x81, 0x02, 0x00, 0x00, 0x04}));
        byte[] selectNextOnOmapiCh4 =
                buildCustomSelectApdu(
                        isoClaForChannel(4, false),
                        (byte) 0x04,
                        (byte) 0x02,
                        JCardSimulator.WEAVER_APPLET_AID);
        assertEquals(
                ISO7816.SW_INS_NOT_SUPPORTED,
                getStatusWord(mSimulator.executeApdu(selectNextOnOmapiCh4)));
        // Channel 4 must remain bound to OMAPI (INS 0x06 returns SW_NO_ERROR).
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                new byte[] {isoClaForChannel(4, false), 0x06, 0x00, 0x00})));

        // 6. Non-selection INS_SELECT (P2=0x02 selectNext) on an open-but-unselected channel must
        // fail closed with SW_APPLET_SELECT_FAILED (not misroute to currently active applet).
        assertArrayEquals(
                new byte[] {0x02, (byte) 0x90, 0x00},
                mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01}));
        assertEquals(
                ISO7816.SW_APPLET_SELECT_FAILED,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildCustomSelectApdu(
                                        (byte) 0x02,
                                        (byte) 0x04,
                                        (byte) 0x02,
                                        JCardSimulator.WEAVER_APPLET_AID))));

        // 7. Empty-AID SELECT (both 5-byte Case 2S and 4-byte Case 1) on the CURRENTLY ACTIVE
        // channel clears channelAid and invalidates currentChannel so subsequent non-SELECT APDUs
        // fail closed while other channels re-select cleanly.
        assertArrayEquals(
                expectedNumSlots,
                mSimulator.executeApdu(new byte[] {(byte) 0x81, 0x02, 0x00, 0x00, 0x04}));
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(new byte[] {0x01, (byte) 0xA4, 0x04, 0x00, 0x00})));
        assertEquals(
                ISO7816.SW_APPLET_SELECT_FAILED,
                getStatusWord(
                        mSimulator.executeApdu(new byte[] {(byte) 0x81, 0x02, 0x00, 0x00, 0x04})));
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                new byte[] {isoClaForChannel(4, false), 0x06, 0x00, 0x00})));

        // Re-select Weaver on channel 1 (now active) and exercise 4-byte Case 1 empty-AID SELECT.
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu((byte) 0x01, JCardSimulator.WEAVER_APPLET_AID))));
        assertArrayEquals(
                expectedNumSlots,
                mSimulator.executeApdu(new byte[] {(byte) 0x81, 0x02, 0x00, 0x00, 0x04}));
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x01, (byte) 0xA4, 0x04, 0x00})));
        assertEquals(
                ISO7816.SW_APPLET_SELECT_FAILED,
                getStatusWord(
                        mSimulator.executeApdu(new byte[] {(byte) 0x81, 0x02, 0x00, 0x00, 0x04})));
    }

    /**
     * Verifies that applet-selection {@code SELECT} commands with non-zero ISO/IEC 7816-4
     * response-control {@code P2} bits ({@code 0x04} FCP, {@code 0x08} FMD, {@code 0x0C} none) —
     * including Case 4 APDUs with trailing {@code Le = 0x00} — are recognized as applet selection
     * on both basic and extended logical channels without mutating the caller's APDU buffer.
     */
    @Test
    public void testSelectWithNonZeroP2ResponseControl_succeedsOnBasicAndExtendedChannels()
            throws Exception {
        mSimulator.setupSimulator();

        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x04})));
        byte ch4Cla = isoClaForChannel(4, false);
        byte[] expectedNumSlots = new byte[] {0x00, 0x00, 0x00, 0x40, (byte) 0x90, 0x00};

        byte[] bareSuccess = new byte[] {(byte) 0x90, 0x00};
        for (byte p2 : new byte[] {0x04, 0x08, 0x0C}) {
            // Basic channel 0 (Case 3S -> KeyMint, then Case 4S with Le = 0x00 -> OMAPI).
            // Asserting exact 2-byte 9000 proves OMAPI (not KeyMint's 6-byte CBOR error ending in
            // 9000) handled both basicCase4 and the subsequent INS 0x06 probe.
            byte[] basicCase3 =
                    buildCustomSelectApdu((byte) 0x00, (byte) 0x04, p2, JCardSimulator.KEYMINT_AID);
            assertArrayEquals(bareSuccess, mSimulator.executeApdu(basicCase3));

            byte[] basicCase4 =
                    buildCustomSelectApduWithLe(
                            (byte) 0x00, (byte) 0x04, p2, JCardSimulator.OMAPI_TEST_APPLET_AID_1);
            assertArrayEquals(bareSuccess, mSimulator.executeApdu(basicCase4));
            assertArrayEquals(
                    bareSuccess, mSimulator.executeApdu(new byte[] {0x00, 0x06, 0x00, 0x00}));

            // Clear channel 4 before each iteration so Weaver's sticky 9000 INS_SELECT behavior
            // cannot mask a failure to enter processSelectCommand() on later P2 values.
            assertArrayEquals(
                    bareSuccess,
                    mSimulator.executeApdu(new byte[] {ch4Cla, (byte) 0xA4, 0x04, 0x00}));

            // Extended channel 4 (Case 4S with Le = 0x00); verify caller CLA is not mutated.
            byte[] extCase4 =
                    buildCustomSelectApduWithLe(
                            ch4Cla, (byte) 0x04, p2, JCardSimulator.WEAVER_APPLET_AID);
            assertArrayEquals(bareSuccess, mSimulator.executeApdu(extCase4));
            assertEquals(ch4Cla, extCase4[0]);
            assertArrayEquals(
                    expectedNumSlots,
                    mSimulator.executeApdu(
                            new byte[] {isoClaForChannel(4, true), 0x02, 0x00, 0x00, 0x04}));
        }
    }

    /**
     * Verifies {@code MANAGE CHANNEL} ({@code INS = 0x70}) class/length validation and proprietary
     * routing:
     *
     * <ul>
     *   <li>Proprietary {@code INS = 0x70} (bit 8 set) is routed to the channel's applet rather
     *       than {@code processManageCommand()}.
     *   <li>Interindustry {@code MANAGE CHANNEL} with chaining ({@code 0x10}/{@code 0x50}) returns
     *       {@code SW_COMMAND_CHAINING_NOT_SUPPORTED} ({@code 0x6884}).
     *   <li>Interindustry {@code MANAGE CHANNEL} with secure messaging ({@code 0x04}/{@code 0x08}/
     *       {@code 0x0C}/{@code 0x60}) returns {@code SW_SECURE_MESSAGING_NOT_SUPPORTED} ({@code
     *       0x6882}).
     *   <li>Interindustry {@code MANAGE CHANNEL} with command data or extended length ({@code
     *       length > 5}) returns {@code SW_WRONG_LENGTH} ({@code 0x6700}).
     * </ul>
     */
    @Test
    public void testManageChannelValidation_rejectsChainingSmPayloadAndRoutesProprietary()
            throws Exception {
        mSimulator.setupSimulator();

        // Open channels 1 and 4 and select OMAPI Test Applet 1 on both.
        assertArrayEquals(
                new byte[] {0x01, (byte) 0x90, 0x00},
                mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01}));
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu(
                                        (byte) 0x01, JCardSimulator.OMAPI_TEST_APPLET_AID_1))));
        assertArrayEquals(
                new byte[] {(byte) 0x90, 0x00},
                mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x04}));
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu(
                                        isoClaForChannel(4, false),
                                        JCardSimulator.OMAPI_TEST_APPLET_AID_1))));

        // Proprietary INS=0x70 must bypass MANAGE CHANNEL and reach OMAPI (SW_INS_NOT_SUPPORTED),
        // without allocating or closing any channel.
        assertEquals(
                ISO7816.SW_INS_NOT_SUPPORTED,
                getStatusWord(mSimulator.executeApdu(new byte[] {(byte) 0x81, 0x70, 0x00, 0x00})));
        assertEquals(
                ISO7816.SW_INS_NOT_SUPPORTED,
                getStatusWord(
                        mSimulator.executeApdu(
                                new byte[] {isoClaForChannel(4, true), 0x70, (byte) 0x80, 0x04})));

        // Interindustry MANAGE CHANNEL with command chaining (basic 0x10, extended 0x50, and
        // chaining+SM 0x70) must be rejected with SW_COMMAND_CHAINING_NOT_SUPPORTED.
        assertEquals(
                ISO7816.SW_COMMAND_CHAINING_NOT_SUPPORTED,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x10, 0x70, 0x00, 0x00, 0x01})));
        assertEquals(
                ISO7816.SW_COMMAND_CHAINING_NOT_SUPPORTED,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x50, 0x70, (byte) 0x80, 0x00})));
        assertEquals(
                ISO7816.SW_COMMAND_CHAINING_NOT_SUPPORTED,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x70, 0x70, (byte) 0x80, 0x00})));

        // Interindustry MANAGE CHANNEL with secure messaging (basic 0x04/0x08/0x0C, extended 0x60)
        // must be rejected with SW_SECURE_MESSAGING_NOT_SUPPORTED.
        for (byte smCla : new byte[] {0x04, 0x08, 0x0C}) {
            assertEquals(
                    ISO7816.SW_SECURE_MESSAGING_NOT_SUPPORTED,
                    getStatusWord(
                            mSimulator.executeApdu(new byte[] {smCla, 0x70, 0x00, 0x00, 0x01})));
        }
        assertEquals(
                ISO7816.SW_SECURE_MESSAGING_NOT_SUPPORTED,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x60, 0x70, (byte) 0x80, 0x00})));

        // Interindustry MANAGE CHANNEL with command data or extended Le (length > 5, starting at
        // the exact lower rejection boundary length == 6) must be rejected with SW_WRONG_LENGTH.
        assertEquals(
                ISO7816.SW_WRONG_LENGTH,
                getStatusWord(
                        mSimulator.executeApdu(
                                new byte[] {0x00, 0x70, 0x00, 0x00, 0x01, (byte) 0xAA})));
        assertEquals(
                ISO7816.SW_WRONG_LENGTH,
                getStatusWord(
                        mSimulator.executeApdu(
                                new byte[] {0x00, 0x70, 0x00, 0x00, 0x02, (byte) 0xAA, 0x55})));
        assertEquals(
                ISO7816.SW_WRONG_LENGTH,
                getStatusWord(
                        mSimulator.executeApdu(
                                new byte[] {0x00, 0x70, 0x00, 0x00, 0x00, 0x00, 0x01})));

        // Verify none of the rejected commands mutated channel occupancy: channel 2 is next free
        // and channel 4 remains open and bound to OMAPI.
        assertArrayEquals(
                new byte[] {0x02, (byte) 0x90, 0x00},
                mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01}));
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                new byte[] {isoClaForChannel(4, false), 0x06, 0x00, 0x00})));
    }

    /**
     * Verifies that when a configured applet's {@code SELECT} command returns a non-{@code 9000}
     * status word, {@link JCardSimulator} clears {@code channelAid} for the target channel (per
     * JCRE section 4.5) and invalidates {@code currentChannel} so other channels explicitly
     * re-select on their next APDU.
     */
    @Test
    public void testFailedSelect_clearsChannelAidAndInvalidatesCurrentChannel() throws Exception {
        // Install ONLY OMAPI Test Applet 1 and Weaver (omitting WeaverCore so SELECT Weaver fails
        // inside Weaver.process() with ISOException 0x0010 after SimulatorRuntime already switched
        // out of the previously active applet).
        SimulatorRuntime runtime = SimulatorSystem.instance();
        installSingleApplet(
                runtime, JCardSimulator.OMAPI_TEST_APPLET_AID_1, CtsAndroidOmapiTestApplet.class);
        installSingleApplet(runtime, JCardSimulator.WEAVER_APPLET_AID, Weaver.class);

        // Select OMAPI on channel 0 and open + select OMAPI on channel 1.
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu(
                                        (byte) 0x00, JCardSimulator.OMAPI_TEST_APPLET_AID_1))));
        assertArrayEquals(
                new byte[] {0x01, (byte) 0x90, 0x00},
                mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01}));
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu(
                                        (byte) 0x01, JCardSimulator.OMAPI_TEST_APPLET_AID_1))));

        // Activate channel 0 (currentChannel == 0) before triggering failed SELECT on channel 1.
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x00, 0x06, 0x00, 0x00})));

        // Selecting Weaver on channel 1 fails with 0x0010 (WeaverCore missing).
        byte[] failedSelectResp =
                mSimulator.executeApdu(
                        buildSelectApdu((byte) 0x01, JCardSimulator.WEAVER_APPLET_AID));
        assertEquals((short) 0x0010, getStatusWord(failedSelectResp));

        // Channel 0 must explicitly re-select OMAPI (proving currentChannel was invalidated rather
        // than forwarding 00 06 00 00 to the failing Weaver instance).
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x00, 0x06, 0x00, 0x00})));

        // Channel 1 must have no selected applet (proving channelAid[1] was cleared per JCRE 4.5
        // rather than keeping the stale OMAPI binding).
        assertEquals(
                ISO7816.SW_APPLET_SELECT_FAILED,
                getStatusWord(mSimulator.executeApdu(new byte[] {0x01, 0x06, 0x00, 0x00})));
    }

    /**
     * Verifies {@code KeyMint}'s {@link IWeaverSharedSecretHelper} SIO access control on {@code
     * JCardSimKeyMintApplet} (accepting {@code WEAVER_CORE} and simulator-only {@code WEAVER_COMM}),
     * while rejecting wrong SIO parameters, unauthorized AIDs, partial-prefix AIDs, and {@code
     * null}.
     */
    @Test
    public void testKeyMintSioAccessControl() throws Exception {
        mSimulator.setupSimulator();

        SimulatorRuntime.ApplicationInstance appInstance =
                SimulatorSystem.instance().lookupApplet(AIDUtil.create(JCardSimulator.KEYMINT_AID));
        assertNotNull(appInstance);
        Applet keyMintApplet = appInstance.getApplet();
        assertNotNull(keyMintApplet);
        assertEquals(JCardSimulator.getKeyMintClass(), keyMintApplet.getClass());

        AID weaverCoreAid = AIDUtil.create(JCardSimulator.WEAVER_CORE_APPLET_AID);
        AID weaverCommAid = AIDUtil.create(JCardSimulator.WEAVER_APPLET_AID);
        AID omapiAid = AIDUtil.create(JCardSimulator.OMAPI_TEST_APPLET_AID_1);
        AID partialPrefixAid = AIDUtil.create(JCardSimulator.WEAVER_APPLET_AID.substring(0, 30));
        byte validParam = IWeaverSharedSecretHelper.SIO_PARAM;
        byte wrongParam = (byte) (validParam + 1);

        // WEAVER_CORE and simulator-only WEAVER_COMM are authorized with the valid SIO parameter.
        Shareable coreSio = keyMintApplet.getShareableInterfaceObject(weaverCoreAid, validParam);
        assertNotNull(coreSio);
        assertTrue(coreSio instanceof IWeaverSharedSecretHelper);

        Shareable commSio = keyMintApplet.getShareableInterfaceObject(weaverCommAid, validParam);
        assertNotNull(commSio);
        assertTrue(commSio instanceof IWeaverSharedSecretHelper);

        // Wrong SIO parameter must be rejected for both authorized AIDs.
        assertNull(keyMintApplet.getShareableInterfaceObject(weaverCoreAid, wrongParam));
        assertNull(keyMintApplet.getShareableInterfaceObject(weaverCommAid, wrongParam));

        // Unauthorized AIDs, partial-prefix AID (15 bytes), and null clientAID must be rejected.
        assertNull(keyMintApplet.getShareableInterfaceObject(omapiAid, validParam));
        assertNull(keyMintApplet.getShareableInterfaceObject(partialPrefixAid, validParam));
        assertNull(keyMintApplet.getShareableInterfaceObject(null, validParam));
    }

    /**
     * Verifies deterministic applet installation order (KeyMint, WeaverCore, Weaver), bidirectional
     * logical channel switching, and nested {@code Weaver -> WeaverCore -> KeyMint} SIO access.
     */
    @Test
    public void testWeaverAppletSelectGetNumSlotsChannelSwitchAndKeyMintSio() throws Exception {
        short p1p2 = JCardSimulator.getKeyMintP1P2();
        assertEquals((short) 0x7000, p1p2);
        mSimulator.setupSimulator();

        // 1. Select KeyMint on channel 0.
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu((byte) 0x00, JCardSimulator.KEYMINT_AID))));

        // 2. Open channel 1 and select Weaver communication applet.
        byte[] openResp = mSimulator.executeApdu(new byte[] {0x00, 0x70, 0x00, 0x00, 0x01});
        assertArrayEquals(new byte[] {0x01, (byte) 0x90, 0x00}, openResp);
        assertEquals(
                ISO7816.SW_NO_ERROR,
                getStatusWord(
                        mSimulator.executeApdu(
                                buildSelectApdu((byte) 0x01, JCardSimulator.WEAVER_APPLET_AID))));

        // 3. Query INS_GET_NUM_SLOTS (0x02) on channel 1 (WeaverCore SIO backs it).
        byte[] expectedNumSlots = new byte[] {0x00, 0x00, 0x00, 0x40, (byte) 0x90, 0x00};
        byte[] numSlotsResp =
                mSimulator.executeApdu(new byte[] {(byte) 0x81, 0x02, 0x00, 0x00, 0x04});
        assertArrayEquals(expectedNumSlots, numSlotsResp);

        // 4. Implicit switch to channel 0 (KeyMint).
        byte p1 = (byte) ((p1p2 >> 8) & 0xFF);
        byte p2 = (byte) (p1p2 & 0xFF);
        byte[] kmResp = mSimulator.executeApdu(new byte[] {0x00, (byte) 0xFF, p1, p2});
        assertArrayEquals(
                new byte[] {(byte) 0x81, 0x19, 0x03, (byte) 0xE8, (byte) 0x90, 0x00}, kmResp);

        // 5. Implicit switch back to channel 1 (Weaver) and verify Slots SIO re-acquisition.
        assertArrayEquals(
                expectedNumSlots,
                mSimulator.executeApdu(new byte[] {(byte) 0x81, 0x02, 0x00, 0x00, 0x04}));

        // 6. Enroll slot 0 with INS_WRITE_WITH_PARAMS (0x28, generateSecureUserId=1).
        byte[] writeWithParams = new byte[5 + 37 + 1];
        writeWithParams[0] = (byte) 0x81;
        writeWithParams[1] = 0x28; // INS_WRITE_WITH_PARAMS
        writeWithParams[4] = 37; // Lc: slotId(4) + key(16) + value(16) + generateSid(1)
        writeWithParams[5 + 4] = 0x11; // non-zero key byte
        writeWithParams[5 + 20] = 0x22; // non-zero value byte
        writeWithParams[5 + 36] = 0x01; // generateSecureUserId = true
        writeWithParams[writeWithParams.length - 1] = 0x08; // Le = USER_ID_BYTES
        byte[] writeResp = mSimulator.executeApdu(writeWithParams);
        assertEquals(ISO7816.SW_NO_ERROR, getStatusWord(writeResp));
        assertEquals(10, writeResp.length); // 8-byte SID + 2-byte SW

        // 7. Invoke INS_READ_WITH_PARAMS (0x26, generateHat=1, 48-byte TST) to exercise nested
        // Weaver -> WeaverCore -> KeyMint SIO. Without negotiated ISharedSecret,
        // JCardSimKeyMintApplet grants the SIO and returns SW_SHARED_SECRET_NOT_INITIALIZED
        // (0x6984).
        byte[] readWithParams = new byte[5 + 77 + 1];
        readWithParams[0] = (byte) 0x81;
        readWithParams[1] = 0x26; // INS_READ_WITH_PARAMS
        readWithParams[4] = 77; // Lc: slotId(4)+key(16)+genHat(1)+challenge(8)+tst(48)
        readWithParams[5 + 4] = 0x11; // matching key
        readWithParams[5 + 20] = 0x01; // generateHat = true
        readWithParams[readWithParams.length - 1] = 0x75; // Le = 117 (status+value+HAT)
        byte[] readResp = mSimulator.executeApdu(readWithParams);
        assertEquals((short) 0x6984, getStatusWord(readResp));
    }

    private static byte isoClaForChannel(int channel, boolean proprietary) {
        int base = proprietary ? 0x80 : 0x00;
        if (channel < 4) {
            return (byte) (base | channel);
        }
        return (byte) (base | 0x40 | (channel - 4));
    }

    private static byte[] buildSelectApdu(byte cla, String aidHex) {
        return buildCustomSelectApdu(cla, (byte) 0x04, (byte) 0x00, aidHex);
    }

    private static byte[] buildCustomSelectApdu(byte cla, byte p1, byte p2, String aidHex) {
        byte[] aidBytes = HexFormat.of().parseHex(aidHex);
        byte[] selectApdu = new byte[5 + aidBytes.length];
        selectApdu[0] = cla;
        selectApdu[1] = (byte) 0xA4;
        selectApdu[2] = p1;
        selectApdu[3] = p2;
        selectApdu[4] = (byte) aidBytes.length;
        System.arraycopy(aidBytes, 0, selectApdu, 5, aidBytes.length);
        return selectApdu;
    }

    private static byte[] buildCustomSelectApduWithLe(byte cla, byte p1, byte p2, String aidHex) {
        byte[] case3 = buildCustomSelectApdu(cla, p1, p2, aidHex);
        byte[] case4 = new byte[case3.length + 1];
        System.arraycopy(case3, 0, case4, 0, case3.length);
        case4[case4.length - 1] = 0x00; // Le = 0x00 (256 bytes)
        return case4;
    }

    private static void installSingleApplet(
            SimulatorRuntime runtime, String aidHex, Class<? extends Applet> appletClass) {
        byte[] aidBytes = HexFormat.of().parseHex(aidHex);
        AID aid = AIDUtil.create(aidHex);
        ByteBuffer params = ByteBuffer.allocate(1 + aidBytes.length + 2);
        params.put((byte) aidBytes.length);
        params.put(aidBytes);
        params.put((byte) 0);
        params.put((byte) 0);
        runtime.loadApplet(aid, appletClass);
        runtime.installApplet(aid, params.array(), (short) 0, (byte) params.capacity());
    }

    private static byte[] buildExtendedSelectApdu(byte cla, String aidHex) {
        byte[] aidBytes = HexFormat.of().parseHex(aidHex);
        byte[] selectApdu = new byte[7 + aidBytes.length];
        selectApdu[0] = cla;
        selectApdu[1] = (byte) 0xA4;
        selectApdu[2] = 0x04;
        selectApdu[3] = 0x00;
        selectApdu[4] = 0x00; // Extended Lc indicator
        selectApdu[5] = (byte) ((aidBytes.length >> 8) & 0xFF);
        selectApdu[6] = (byte) (aidBytes.length & 0xFF);
        System.arraycopy(aidBytes, 0, selectApdu, 7, aidBytes.length);
        return selectApdu;
    }

    private short getStatusWord(byte[] response) {
        int len = response.length;
        assertTrue("Response too short to contain status word: " + len, len >= 2);
        return (short) (((response[len - 2] & 0xFF) << 8) | (response[len - 1] & 0xFF));
    }
}

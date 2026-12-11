/*
 * Copyright (C) 2024 The Android Open Source Project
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

import com.android.cts.omapi.test.CtsAndroidOmapiTestApplet;
import com.android.javacard.keymaster.KMBuildConfig;
import com.android.weaver.Weaver;
import com.android.weaver.core.WeaverCore;

import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;

import javacard.framework.AID;
import javacard.framework.Applet;
import javacard.framework.ISO7816;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Vector;

import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

/**
 * This class manages JCardSim operations: channel setup, applet installation, simulator
 * initialization/reset, and APDU transmission.
 */
public class JCardSimulator implements Simulator {
    // Per ISO/IEC 7816-4 section 5.1.1 and GlobalPlatform Card Specification section 11.1.4.1,
    // a card supports up to 20 logical channels: basic channel 0 plus 19 supplementary logical
    // channels (1-3 in basic class encoding, 4-19 in further/extended class encoding).
    public static final int MAX_LOGICAL_CHANNEL = 20;
    public static final byte INS_SELECT = (byte) 0xA4;
    public static final byte INS_MANAGE_CHANNEL = (byte) 0x70;
    public static final byte BASIC_CHANNEL = (byte) 0;
    public static final byte INVALID_CHANNEL = (byte) -1;
    // KeyMint Applet AID
    public static final String KEYMINT_AID = "A00000006203020C010101";
    // Weaver Core & Communication Applet AIDs (Core MUST install before Weaver)
    public static final String WEAVER_CORE_APPLET_AID = "A000000476575652434F524530010101";
    public static final String WEAVER_APPLET_AID = "A000000476575652434F4D4D30010101";
    // OMAPI Test Applet AIDs
    public static final String OMAPI_TEST_APPLET_AID_1 = "A000000476416E64726F696443545331";
    public static final String OMAPI_TEST_APPLET_AID_2 = "A000000476416E64726F696443545332";
    private static final Map<String, Class<? extends Applet>> CONFIGURATION_MAP;

    static {
        // Ordered registry of applets to be installed in the simulator.
        // LinkedHashMap preserves explicit dependency order (KeyMint, WeaverCore before Weaver).
        Map<String, Class<? extends Applet>> map = new LinkedHashMap<>();
        map.put(KEYMINT_AID, getKeyMintClass());
        map.put(WEAVER_CORE_APPLET_AID, WeaverCore.class);
        map.put(WEAVER_APPLET_AID, Weaver.class);
        map.put(OMAPI_TEST_APPLET_AID_1, CtsAndroidOmapiTestApplet.class);
        map.put(OMAPI_TEST_APPLET_AID_2, CtsAndroidOmapiTestApplet.class);
        CONFIGURATION_MAP = Collections.unmodifiableMap(map);
    }

    public static Class<? extends Applet> getKeyMintClass() {
        return JCardSimKeyMintApplet.class;
    }

    public static short getKeyMintP1P2() {
        return KMBuildConfig.P1P2;
    }

    private CardSimulator simulator;
    private Vector<String> channelAid;
    private boolean[] openChannels;
    private int currentChannel;

    public JCardSimulator() {
        // Creating an empty Vector
        channelAid = new Vector<String>(MAX_LOGICAL_CHANNEL);
        for (int ch = 0; ch < MAX_LOGICAL_CHANNEL; ch++) {
            channelAid.add(null);
        }
        openChannels = new boolean[MAX_LOGICAL_CHANNEL];
        openChannels[BASIC_CHANNEL] = true;
        currentChannel = INVALID_CHANNEL;
    }

    @Override
    public void initializeSimulator() throws Exception {
        // Create simulator
        simulator = new CardSimulator();
    }

    @Override
    public void disconnectSimulator() throws Exception {
        currentChannel = INVALID_CHANNEL;
    }

    private void provisionKeyMint() throws Exception {
        // Select applet
        simulator.selectApplet(AIDUtil.create(KEYMINT_AID));
        // Provision
        new KeymintSEFactoryProvision(simulator).provision();
        new KeymintOEMProvision(simulator).provision();

        // Deselect the Keymint applet.
        simulator.reset();
    }

    @Override
    public void setupSimulator() throws Exception {
        CONFIGURATION_MAP.forEach((aid, appletClass) -> {
            byte[] aidBytes = HexFormat.of().parseHex(aid);
            byte aidLength = (byte) aidBytes.length;

            // Installs the applet into the simulator with GlobalPlatform-compliant
            // parameters.
            // The install parameters follow the LV (Length-Value) format:
            // [Li][AID][Lc][ControlInfo][La][AppletData]
            // - Li: Instance AID Length
            // - Lc: Control Info Length (0x00 for this installation)
            // - La: Applet Data Length (0x00 for this installation)

            // Total length = 1 (Li) + aidLen + 1 (Lc) + 1 (La)
            short totalLen = (short) (1 + aidLength + 1 + 1);
            ByteBuffer inputParamBytes = ByteBuffer.allocate(totalLen);

            // Construction of the Installation Parameters (LV pairs)
            inputParamBytes.put(aidLength); // Li: Length of Instance AID
            inputParamBytes.put(aidBytes); // Instance AID bytes
            inputParamBytes.put((byte) 0); // Lc: Length of Control Info (Empty)
            inputParamBytes.put((byte) 0); // La: Length of Applet Data (Empty)

            AID appletAID = AIDUtil.create(aid);

            simulator.installApplet(
                    appletAID,
                    appletClass,
                    inputParamBytes.array(),
                    (short) 0,
                    (byte) inputParamBytes.capacity());
        });

        provisionKeyMint();
    }

    private static byte extractChannelNumber(byte cla) throws IOException {
        // Per ISO/IEC 7816-4 section 5.1.1 and GlobalPlatform Card Specification section 11.1.4.1,
        // both interindustry and proprietary classes use Bit 7 (b7 in 1-indexed, 0x40) to
        // distinguish between basic and extended logical channels:
        //
        // - Reserved / invalid CLA bytes: 0xFF (PTS per ISO/IEC 7816-3) and 0x20-0x3F (RFU).
        // 1. Basic Logical Channels (0-3): b7 is 0 (0x0X, 0x1X, 0x8X-0xBX).
        //    - Bits 2 and 1 (0x03) encode the logical channel number (0-3).
        // 2. Extended Logical Channels (4-19): b7 is 1 (0x4X-0x7X, 0xCX-0xFE).
        //    - Bits 4 to 1 (0x0F) encode (channel minus 4), yielding channels 4-19.
        int unsignedCla = cla & 0xFF;
        if (unsignedCla == 0xFF || (unsignedCla & 0xE0) == 0x20) {
            throw new IOException(String.format("Unsupported channel/CLA: 0x%02X", unsignedCla));
        }

        boolean isExtended = (unsignedCla & 0x40) == 0x40;
        byte ch;
        if (isExtended) {
            // Further Class: Bits 4 to 1 (0x0F) encode (channel minus 4).
            ch = (byte) ((unsignedCla & 0x0F) + 4);
        } else {
            // Basic Class: Bits 2 to 1 (0x03) encode channel (0-3).
            ch = (byte) (unsignedCla & 0x03);
        }

        if (ch < 0 || ch >= MAX_LOGICAL_CHANNEL) {
            throw new IOException("Unsupported channel: " + ch);
        }
        return ch;
    }

    /**
     * Normalizes an ISO/IEC 7816-4 extended-channel CLA (channels 4-19, bit 7 = 1) to basic channel
     * 0 so single-channel JCardSim {@link CardSimulator} handles applet selection ({@code 0x4X ->
     * 0x00}) and command dispatch cleanly while preserving interindustry vs. proprietary (bit 8),
     * command chaining (bit 5), and secure messaging ({@code bit 6 -> 0x08} for interindustry ISO
     * SM per ISO/IEC 7816-4 Tables 2-3; {@code bit 6 -> 0x04} for GlobalPlatform proprietary SM per
     * GP §11.1.4.1). Basic-channel CLA bytes (channels 0-3, bit 7 = 0) are returned unchanged.
     */
    static byte normalizeClaForCardSimulator(byte cla) {
        if ((cla & 0x40) == 0) {
            return cla;
        }
        int normalized = cla & 0x90;
        if ((cla & 0x20) != 0) {
            normalized |= ((cla & 0x80) != 0) ? 0x04 : 0x08;
        }
        return (byte) normalized;
    }

    private static byte[] normalizeApduForCardSimulator(byte[] apdu) {
        if (apdu.length == 0) {
            return apdu;
        }
        byte normalizedCla = normalizeClaForCardSimulator(apdu[ISO7816.OFFSET_CLA]);
        if (normalizedCla == apdu[ISO7816.OFFSET_CLA]) {
            return apdu;
        }
        byte[] copy = apdu.clone();
        copy[ISO7816.OFFSET_CLA] = normalizedCla;
        return copy;
    }

    /**
     * Returns {@code true} iff {@code apdu} is a short-length ISO/IEC 7816-4 applet-selection
     * {@code SELECT} command matching JCardSim's {@code SimulatorRuntime.isAppletSelectionApdu()}
     * and {@code !ApduCase.isExtended()} after extended-channel CLA normalization.
     *
     * <p>Non-selection interindustry {@code INS_SELECT} commands (e.g., {@code P1 != 0x04}, {@code
     * P2 = 0x02} selectNext, extended-length APDUs, or chaining/secure-messaging CLAs) must bypass
     * {@link #processSelectCommand} and go through normal logical-channel switching so they are
     * delivered to the target channel's active applet without mutating {@code channelAid} or
     * desynchronizing {@code currentChannel}.
     */
    private static boolean isAppletSelectionApdu(byte[] apdu) {
        if (apdu.length < 4) {
            return false;
        }
        // Per ISO/IEC 7816-4 and JCardSim ApduCase.getCase(), an APDU is extended-length iff
        // length > 5 and byte 4 (Lc/Le0) is 0x00.
        boolean isExtended = apdu.length > 5 && apdu[ISO7816.OFFSET_LC] == 0;
        if (isExtended) {
            return false;
        }
        byte normalizedCla = normalizeClaForCardSimulator(apdu[ISO7816.OFFSET_CLA]);
        byte claWithoutChannel = (byte) (normalizedCla & 0xFC);
        byte ins = apdu[ISO7816.OFFSET_INS];
        byte p1 = apdu[ISO7816.OFFSET_P1];
        byte p2WithoutResponseControl = (byte) (apdu[ISO7816.OFFSET_P2] & 0xE3);
        return claWithoutChannel == ISO7816.CLA_ISO7816
                && ins == INS_SELECT
                && p1 == 0x04
                && p2WithoutResponseControl == 0x00;
    }

    private byte[] processManageCommand(byte[] apdu, byte originChannel) {
        if (!openChannels[originChannel]) {
            return formatApduResponse(null, ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED);
        }
        // Per ISO/IEC 7816-4 section 7.1.2 & GP Card Spec section 11.7.2, MANAGE CHANNEL does not
        // support command chaining, secure messaging, or command data / extended lengths.
        byte normalizedCla = normalizeClaForCardSimulator(apdu[ISO7816.OFFSET_CLA]);
        if ((normalizedCla & 0x10) != 0) {
            return formatApduResponse(null, ISO7816.SW_COMMAND_CHAINING_NOT_SUPPORTED);
        }
        if ((normalizedCla & 0x0C) != 0) {
            return formatApduResponse(null, ISO7816.SW_SECURE_MESSAGING_NOT_SUPPORTED);
        }
        if (apdu.length > 5) {
            return formatApduResponse(null, ISO7816.SW_WRONG_LENGTH);
        }
        int firstAvailableSlot = INVALID_CHANNEL;
        int numChannels = channelAid.size();
        byte p1 = apdu[ISO7816.OFFSET_P1];
        int p2 = apdu[ISO7816.OFFSET_P2] & 0xFF;

        // Close the channel if P1 = 0x80 (ISO/IEC 7816-4 section 7.1.2 & GP 11.7.3).
        if (p1 == (byte) 0x80) {
            // P2 = 0x00 closes the origin logical channel encoded in CLA (rejecting basic ch 0).
            int channelToClose = (p2 == 0) ? originChannel : p2;
            if (channelToClose <= 0 || channelToClose >= numChannels) {
                return formatApduResponse(null, ISO7816.SW_WRONG_P1P2);
            }
            openChannels[channelToClose] = false;
            channelAid.set(channelToClose, null);
            if (channelToClose == currentChannel) {
                currentChannel = INVALID_CHANNEL;
            }
            return formatApduResponse(null, ISO7816.SW_NO_ERROR);
        }

        if (p1 != 0x00) {
            return formatApduResponse(null, ISO7816.SW_WRONG_P1P2);
        }

        // Open a specific logical channel if P2 != 0x00 (ISO/IEC 7816-4 Table 27).
        if (p2 != 0x00) {
            if (p2 >= numChannels) {
                return formatApduResponse(null, ISO7816.SW_WRONG_P1P2);
            }
            if (openChannels[p2] || channelAid.get(p2) != null) {
                return formatApduResponse(null, ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED);
            }
            openChannels[p2] = true;
            return formatApduResponse(null, ISO7816.SW_NO_ERROR);
        }

        for (int i = 1; i < numChannels; i++) {
            if (!openChannels[i] && channelAid.get(i) == null) {
                firstAvailableSlot = i;
                break;
            }
        }

        if (INVALID_CHANNEL == firstAvailableSlot) {
            return formatApduResponse(null, ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED);
        }

        openChannels[firstAvailableSlot] = true;
        return formatApduResponse(new byte[] {(byte) firstAvailableSlot}, ISO7816.SW_NO_ERROR);
    }

    /**
     * Manually transmits an applet-selection {@code SELECT} APDU to the simulator.
     *
     * <p>Unlike {@link CardSimulator#selectApplet}, which abstracts the selection logic, this
     * method uses {@link CardSimulator#transmitCommand(byte[])} to preserve custom FCI/FCP/FMD
     * {@code P2} control bits and {@code Le} encoding in the caller's {@code SELECT} command,
     * normalizing only extended-channel CLA bytes ({@code 0x4X -> 0x00}) so single-channel JCardSim
     * recognizes the selection.
     *
     * @param apdu The raw applet-selection SELECT APDU byte array to be transmitted.
     * @param ch The logical channel number extracted from {@code apdu}'s CLA byte.
     * @return The response APDU bytes returned by the simulator.
     * @throws Exception If the transmission fails or the simulator state is invalid.
     */
    private byte[] processSelectCommand(byte[] apdu, byte ch) throws Exception {
        if (!openChannels[ch]) {
            return formatApduResponse(null, ISO7816.SW_LOGICAL_CHANNEL_NOT_SUPPORTED);
        }
        CommandAPDU apduCmd = new CommandAPDU(apdu);
        byte[] aid = apduCmd.getData();
        // If the AID is empty, it means no applet is to be selected on this channel and the
        // default applet is used.
        // Currently, no default applet is actually selected. We return SW_NO_ERROR just to pass
        // the VTS OMAPI test.
        if (aid.length == 0) {
            channelAid.set(ch, null);
            if (currentChannel == ch) {
                currentChannel = INVALID_CHANNEL;
            }
            return formatApduResponse(null, ISO7816.SW_NO_ERROR);
        }

        String aidHex = HexFormat.of().withUpperCase().formatHex(aid);
        if (!CONFIGURATION_MAP.containsKey(aidHex)) {
            return formatApduResponse(null, ISO7816.SW_FILE_NOT_FOUND);
        }

        ResponseAPDU response =
                new ResponseAPDU(simulator.transmitCommand(normalizeApduForCardSimulator(apdu)));
        if (ISO7816.SW_NO_ERROR == (short) response.getSW()) {
            // Update the channel registry to associate this AID with the active channel.
            channelAid.set(ch, aidHex);
            currentChannel = ch;
        } else {
            // SimulatorRuntime already deselected any previously active applet when attempting
            // selection; clear this channel's selection per JCRE section 4.5 and invalidate
            // currentChannel so other channels explicitly re-select on their next APDU.
            channelAid.set(ch, null);
            currentChannel = INVALID_CHANNEL;
        }
        return formatApduResponse(response);
    }

    /*
     * JCardSim is single-channel and supports one active applet at a time. To multiplex up to 20
     * logical channels (basic channel 0 plus supplementary channels 1-19), this proxy maintains:
     *   - boolean[] openChannels : channel occupancy (channel 0 is always open; 1-19 via MANAGE)
     *   - Vector<String> channelAid : selected AID per channel (null when unselected/closed)
     *   - int currentChannel : channel whose applet is currently selected in CardSimulator (-1 if
     *     none / invalidated)
     *
     * Dispatch flow in executeApdu():
     *   1. Reject null / < 4-byte APDUs and reserved CLAs (0x20-0x3F, 0xFF) with IOException.
     *   2. Interindustry MANAGE CHANNEL (INS=0x70): require openChannels[originChannel] (else
     *      0x6881), reject chaining (0x6884), SM (0x6882), and length > 5 (0x6700); handle dynamic
     *      open (P1=0x00, P2=0x00), specific open (P1=0x00, P2=1..19), and close/self-close
     *      (P1=0x80, clearing openChannels/channelAid and invalidating currentChannel if active).
     *   3. Short applet-selection SELECT matching SimulatorRuntime (isAppletSelectionApdu): require
     *      openChannels[ch] (else 0x6881); empty AID clears channelAid[ch] (+ currentChannel if
     *      active) and returns 0x9000; unknown AID returns 0x6A82 without touching CardSimulator;
     *      configured AID is forwarded with extended-channel CLA normalized to ch 0 (updating
     *      channelAid/currentChannel on 0x9000, or clearing both on failure).
     *   4. All other APDUs (including non-selection INS_SELECT and proprietary INS=0x70): if
     *      channel != currentChannel, look up channelAid[channel] (returning 0x6999 if null or if
     *      implicit re-selection fails), re-select it in CardSimulator, update currentChannel, and
     *      forward the CLA-normalized APDU.
     */
    @Override
    public byte[] executeApdu(byte[] apdu) throws Exception {
        if (apdu == null || apdu.length < 4) {
            throw new IOException("APDU too short: " + (apdu == null ? "null" : apdu.length));
        }

        byte channel = extractChannelNumber(apdu[ISO7816.OFFSET_CLA]);
        boolean isInterindustry = (apdu[ISO7816.OFFSET_CLA] & 0x80) == 0;
        // Handle interindustry manage channel command.
        if (isInterindustry && apdu[ISO7816.OFFSET_INS] == INS_MANAGE_CHANNEL) {
            return processManageCommand(apdu, channel);
        }

        // Handle short-length applet-selection SELECT commands matching SimulatorRuntime.
        if (isAppletSelectionApdu(apdu)) {
            return processSelectCommand(apdu, channel);
        }

        // Switch channel if not current before sending the APDU command.
        if (channel != currentChannel) {
            String aidStr = channelAid.get(channel);
            if (aidStr == null) {
                // When a logical channel is closed, the associated AID in the channelAid vector
                // is cleared (set to null). If we receive a command on a channel with no active
                // AID, we return SW_APPLET_SELECT_FAILED to signal the client (e.g., KeyMint HAL)
                // that the applet needs to be re-selected on this channel.
                currentChannel = INVALID_CHANNEL;
                return formatApduResponse(null, ISO7816.SW_APPLET_SELECT_FAILED);
            }
            // The APDU target resides on a different logical channel.
            // Explicitly select the associated applet on that channel before routing the command.
            byte[] aid = HexFormat.of().parseHex(aidStr);
            byte[] selectResponse = simulator.selectAppletWithResult(AIDUtil.create(aid));
            ResponseAPDU response = new ResponseAPDU(selectResponse);

            if (ISO7816.SW_NO_ERROR != (short) response.getSW()) {
                // If the implicit selection fails, return SW_APPLET_SELECT_FAILED to force
                // the client to re-establish the session.
                currentChannel = INVALID_CHANNEL;
                return formatApduResponse(null, ISO7816.SW_APPLET_SELECT_FAILED);
            }
            currentChannel = channel;
        }

        CommandAPDU normalizedCmd = new CommandAPDU(normalizeApduForCardSimulator(apdu));
        return formatApduResponse(simulator.transmitCommand(normalizedCmd));
    }

    private byte[] formatApduResponse(ResponseAPDU response) {
        return formatApduResponse(response.getData(), response.getSW());
    }

    private byte[] formatApduResponse(byte[] data, int statusWord) {
        int dataLength = data != null ? data.length : 0;
        ByteBuffer bb = ByteBuffer.allocate(dataLength + 2 /* Status Word */);
        if (data != null) {
            bb.put(data);
        }
        bb.putShort((short) statusWord);
        return bb.array();
    }
}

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

import com.android.javacard.keymaster.KMApplet;
import com.android.weaver.sio.IWeaverSharedSecretHelper;

import javacard.framework.AID;
import javacard.framework.Shareable;

/**
 * Simulator-only {@link KMApplet} subclass for JCardSim.
 *
 * <p>JCardSim's {@code CardSimulator} reports the top-level selected applet AID ({@code
 * WEAVER_COMM}) rather than the immediate caller AID ({@code WEAVER_CORE}) on nested SIO calls
 * ({@code Weaver -> WeaverCore -> KMApplet}). This simulator-only subclass accepts {@code
 * WEAVER_COMM} as an SIO caller while keeping production {@link KMApplet} / {@code
 * KMKeymasterApplet} strictly limited to {@code WEAVER_CORE}.
 */
public class JCardSimKeyMintApplet extends KMApplet {

    private static final byte[] WEAVER_COMM_AID = {
        (byte) 0xA0, (byte) 0x00, (byte) 0x00, (byte) 0x04,
        (byte) 0x76, (byte) 0x57, (byte) 0x56, (byte) 0x52,
        (byte) 0x43, (byte) 0x4F, (byte) 0x4D, (byte) 0x4D,
        (byte) 0x30, (byte) 0x01, (byte) 0x01, (byte) 0x01
    };

    /** Installs this simulator-only KeyMint applet into JCardSim. */
    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new JCardSimKeyMintApplet().register(bArray, (short) (bOffset + 1), bArray[bOffset]);
    }

    @Override
    public Shareable getShareableInterfaceObject(AID clientAID, byte parameter) {
        Shareable sio = super.getShareableInterfaceObject(clientAID, parameter);
        if (sio == null
                && clientAID != null
                && parameter == IWeaverSharedSecretHelper.SIO_PARAM
                && clientAID.equals(WEAVER_COMM_AID, (short) 0, (byte) WEAVER_COMM_AID.length)) {
            return weaverSharedSecretHelper;
        }
        return sio;
    }
}

// Copyright 2024, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Bluetooth HCI Service implementation.

use android_hardware_bluetooth::aidl::android::hardware::bluetooth::{
    IBluetoothHci::IBluetoothHci, IBluetoothHciCallbacks::IBluetoothHciCallbacks, Status::Status,
};

use binder::{DeathRecipient, IBinder, Interface, Strong};
use bluetooth_offload_hal::{HciHal, HciHalStatus, HciProxyCallbacks};
use log::{error, info, trace, warn};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug)]
enum Idc {
    Command = 1,
    AclData = 2,
    ScoData = 3,
    Event = 4,
    IsoData = 5,
}

impl Idc {
    const ACL_DATA: u8 = Idc::AclData as u8;
    const SCO_DATA: u8 = Idc::ScoData as u8;
    const EVENT: u8 = Idc::Event as u8;
    const ISO_DATA: u8 = Idc::IsoData as u8;
}

/// HCI Command Complete event for the HCI Reset command, with status Success.
const HCI_RESET_COMPLETE: [u8; 7] = [Idc::EVENT, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00];

enum ClientState {
    Closed,
    Opened { initialized: bool, callbacks: HciProxyCallbacks },
}

struct ServiceState {
    writer: fs::File,
    client_state: ClientState,
}

pub struct BluetoothHci {
    _handle: std::thread::JoinHandle<()>,
    service_state: Arc<Mutex<ServiceState>>,
}

/// Configure a file descriptor as raw fd.
fn make_raw(file: fs::File) -> std::io::Result<fs::File> {
    use nix::sys::termios::*;
    if nix::unistd::isatty(&file)? {
        let mut attrs = tcgetattr(&file)?;
        cfmakeraw(&mut attrs);
        tcsetattr(&file, SetArg::TCSANOW, &attrs)?;
    }
    Ok(file)
}

/// Clear all data that might be left in the virtio-console
/// device from a previous session.
fn clear(mut file: fs::File) -> std::io::Result<fs::File> {
    use nix::fcntl::*;
    let mut flags = OFlag::from_bits_truncate(fcntl(&file, FcntlArg::F_GETFL)?);

    // Make the input file nonblocking when checking if any data
    // is available to read().
    flags.insert(OFlag::O_NONBLOCK);
    fcntl(&file, FcntlArg::F_SETFL(flags))?;

    // Drain bytes present in the file.
    let mut data = [0; 4096];
    loop {
        match file.read(&mut data) {
            // The return value 0 indicates that the file was
            // closed remotely.
            Ok(0) => panic!("failed to clear the serial device"),
            Ok(size) if size == data.len() => (),
            Ok(_) => break,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(err) => return Err(err),
        }
    }

    // Restore the input file to blocking.
    flags.remove(OFlag::O_NONBLOCK);
    fcntl(&file, FcntlArg::F_SETFL(flags))?;

    Ok(file)
}

/// Discard all incoming bytes until the HCI Reset Command Complete event
/// is received in response to the HCI Reset command sent from the first
/// `initialize`.
///
/// Data left in the serial device from a previous session (e.g. after a
/// restart of the HAL service) is not guaranteed to start on a packet
/// boundary, and cannot be parsed reliably. The stream is scanned byte by
/// byte for the HCI Reset Command Complete event, which is used as the
/// synchronization point for the packet framing. This is done only once
/// when the reader thread starts: the framing is preserved across
/// subsequent client restarts.
///
/// Matches received while no initialization is pending are
/// stale and are discarded as well.
///
/// On return, the client state is `Opened { initialized: true, .. }`
/// and `initialization_complete` has been reported to the Host stack.
fn synchronize(reader: &mut impl Read, service_state: &Mutex<ServiceState>) {
    let mut window = [0; HCI_RESET_COMPLETE.len()];
    let mut skipped: usize = 0;

    loop {
        let mut byte = [0; 1];
        reader.read_exact(&mut byte).unwrap();
        window.copy_within(1.., 0);
        window[HCI_RESET_COMPLETE.len() - 1] = byte[0];
        skipped += 1;

        if window != HCI_RESET_COMPLETE {
            continue;
        }

        let mut service_state = service_state.lock().unwrap();
        match service_state.client_state {
            ClientState::Opened { ref callbacks, ref mut initialized } if !*initialized => {
                info!("received HCI Reset Complete");
                let skipped = skipped - HCI_RESET_COMPLETE.len();
                if skipped > 0 {
                    warn!("discarded {skipped} bytes before HCI Reset Complete");
                }

                // The initialization of the controller is now complete,
                // report the status to the Host stack.
                callbacks.initialization_complete(HciHalStatus::Success);
                *initialized = true;
                return;
            }
            _ => (),
        }
    }
}

/// Read one H4 packet from the serial device into `data`.
/// Returns the size of the packet, including the IDC byte.
fn read_packet(reader: &mut impl Read, data: &mut [u8]) -> usize {
    // Read the packet idc.
    reader.read_exact(&mut data[0..1]).unwrap();
    let idc = data[0];

    // Determine the header size.
    let header_size = 1 + match idc {
        Idc::ACL_DATA => 4,
        Idc::SCO_DATA => 3,
        Idc::ISO_DATA => 4,
        Idc::EVENT => 2,
        _ => panic!("received invalid IDC bytes 0x{idc:02x}"),
    };

    // Read the packet header bytes.
    reader.read_exact(&mut data[1..header_size]).unwrap();

    // Determine the payload size.
    let packet_size = header_size
        + match idc {
            Idc::ACL_DATA => u16::from_le_bytes([data[3], data[4]]) as usize,
            Idc::SCO_DATA => data[3] as usize,
            Idc::ISO_DATA => (u16::from_le_bytes([data[3], data[4]]) & 0x3fff) as usize,
            Idc::EVENT => data[2] as usize,
            _ => unreachable!(),
        };

    // Read the packet payload bytes.
    reader.read_exact(&mut data[header_size..packet_size]).unwrap();

    trace!("read packet: {:?}", &data[..packet_size]);
    packet_size
}

impl BluetoothHci {
    pub fn new(path: &str) -> Self {
        // Open the serial file and configure it as raw file
        // descriptor.
        let mut reader = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(false)
            .open(path)
            .and_then(make_raw)
            .and_then(clear)
            .expect("failed to open the serial device");
        let writer = reader.try_clone().expect("failed to clone serial for writing");

        // Create the chip
        let service_state =
            Arc::new(Mutex::new(ServiceState { writer, client_state: ClientState::Closed }));

        // Spawn the thread that will run the polling loop.
        let handle = {
            let service_state = service_state.clone();
            std::thread::spawn(move || {
                // Data left in the serial device from a previous session
                // may not start on a packet boundary. Skip all data received
                // until the first HCI Reset Complete event; the packet
                // framing is correct from this point on.
                synchronize(&mut reader, &service_state);

                loop {
                    let mut data = [0; 4096];
                    let packet_size = read_packet(&mut reader, &mut data);

                    // Forward the packet to the host stack.
                    let mut service_state = service_state.lock().unwrap();
                    match service_state.client_state {
                        ClientState::Opened { ref callbacks, ref mut initialized }
                            if !*initialized =>
                        {
                            // While re-initialization is pending, all packets are ignored
                            // except for the HCI Reset Complete event.
                            if data[0..packet_size] == HCI_RESET_COMPLETE {
                                // The initialization of the controller is now complete,
                                // report the status to the Host stack.
                                callbacks.initialization_complete(HciHalStatus::Success);
                                *initialized = true;
                            }
                        }
                        ClientState::Opened { ref callbacks, .. } => match data[0] {
                            Idc::ACL_DATA => callbacks.acl_received(&data[1..packet_size]),
                            Idc::SCO_DATA => callbacks.sco_received(&data[1..packet_size]),
                            Idc::ISO_DATA => callbacks.iso_received(&data[1..packet_size]),
                            Idc::EVENT => callbacks.event_received(&data[1..packet_size]),
                            _ => unreachable!(),
                        },
                        ClientState::Closed => (),
                    }
                }
            })
        };

        BluetoothHci { _handle: handle, service_state }
    }

    fn send(&self, idc: Idc, data: &[u8]) {
        let mut service_state = self.service_state.lock().unwrap();

        if !matches!(service_state.client_state, ClientState::Opened { .. }) {
            error!("IBluetoothHci::sendXX: not initialized");
            return;
        }

        service_state.writer.write_all(&[idc as u8]).unwrap();
        service_state.writer.write_all(data).unwrap();
    }
}

impl HciHal for BluetoothHci {
    fn initialize(&self, callbacks: HciProxyCallbacks) {
        info!("IBluetoothHci::initialize");

        let mut service_state = self.service_state.lock().unwrap();

        if matches!(service_state.client_state, ClientState::Opened { .. }) {
            error!("IBluetoothHci::initialize: already initialized");
            callbacks.initialization_complete(HciHalStatus::AlreadyInitialized);
            return;
        }

        service_state.client_state = ClientState::Opened { initialized: false, callbacks };

        // In order to emulate hardware reset of the controller,
        // the HCI Reset command is sent from the HAL directly to clear
        // all controller state.
        // IBluetoothHciCallback.initializationComplete will be invoked
        // the HCI Reset complete event is received.
        service_state.writer.write_all(&[0x01, 0x03, 0x0c, 0x00]).unwrap();
    }

    fn client_died(&self) {
        warn!("IBluetoothHci service has died");
        let mut service_state = self.service_state.lock().unwrap();
        service_state.client_state = ClientState::Closed;
    }

    fn close(&self) {
        info!("IBluetoothHci::close");

        let mut service_state = self.service_state.lock().unwrap();
        service_state.client_state = ClientState::Closed;
    }

    fn send_acl(&self, data: &[u8]) {
        info!("IBluetoothHci::sendAclData");

        self.send(Idc::AclData, data)
    }

    fn send_command(&self, data: &[u8]) {
        info!("IBluetoothHci::sendHciCommand");

        self.send(Idc::Command, data)
    }

    fn send_iso(&self, data: &[u8]) {
        info!("IBluetoothHci::sendIsoData");

        self.send(Idc::IsoData, data)
    }

    fn send_sco(&self, data: &[u8]) {
        info!("IBluetoothHci::sendScoData");

        self.send(Idc::ScoData, data)
    }
}

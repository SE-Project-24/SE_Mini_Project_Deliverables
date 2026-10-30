# Wi-Fi monitor capture (FR-01, issue #27)

Use **Start Wi-Fi Monitor** beside the desired interface in the dashboard.
The regular **Start Capture** remains Ethernet-style capture. The authenticated
API accepts `POST /api/v1/captures` with `{"interface":"mon0","mode":"wifi"}`.
Monitor sessions record Radiotap/802.11 PCAPNG (link type 127), including management
frames needed by the AP detector. Bare 802.11 frames get a minimal Radiotap header.
Non-802.11 packets are ignored; Ethernet-emulating sockets are rejected.

Check capability without starting capture:

```bash
pps-agent wifi mon0
```

## Linux

Install `iw`. PPS inspects `iw dev INTERFACE info` and the selected PHY's
`Supported interface modes` section. An unsupported adapter, missing tool,
inaccessible device, or an interface still in managed mode gets a clear message.
PPS does not alter Linux interface configuration. Create and bring up a dedicated
monitor interface yourself, selecting the correct PHY and lawful channel:

```bash
sudo iw phy phy0 interface add mon0 type monitor
sudo ip link set mon0 up
sudo iw dev mon0 set channel 6
```

Run capture with raw-socket privileges (`CAP_NET_RAW` or root). Interface creation
requires network-administration privileges. When finished, stop PPS capture before
removing the interface with `sudo iw dev mon0 del`.

## Windows

Install current Npcap with **Support raw 802.11 traffic (and monitor mode) for
wireless adapters** enabled. Use the interface name shown in the PPS dashboard
(e.g. `Wi-Fi`) with `pps-agent wifi "Wi-Fi"`.

PPS queries Npcap's `pcap_can_set_rfmon` on an inactive handle and releases that
handle afterwards. On supported adapters it opens the Scapy/Npcap capture socket
with `monitor=True`. Run PPS as Administrator if Npcap restricts access. Capture
start still verifies the socket uses 802.11/Radiotap, because driver claims alone
do not guarantee usable monitor capture.

Monitor capture can disconnect the selected adapter from its Wi-Fi network.
Use another connection for remote dashboard access. Stopping PPS closes its
capture handle; driver-specific mode recovery may require reconnecting Wi-Fi.
Unsupported drivers, WinPcap-only installations, and missing Npcap receive an
explicit error. Importing PCAP/PCAPNG remains available on unsupported hardware.

## Verification and limitations

Automated tests mock platform tools/drivers, exercise Windows and Linux start
paths, and round-trip captured bytes through the real PCAPNG recorder. Live RF
capture requires a compatible adapter and privileges and must be verified on the
target hardware; software tests cannot establish driver or reception support.
No channel hopping or automatic Linux interface switching is implemented.

References: [Linux iw](https://wireless.docs.kernel.org/en/latest/en/users/documentation/iw.html),
[Npcap raw 802.11 support](https://npcap.com/guide/npcap-devguide.html),
[Npcap monitor capability](https://npcap.com/guide/wpcap/pcap_can_set_rfmon.html),
[Scapy monitor sockets](https://scapy.readthedocs.io/en/latest/troubleshooting.html).

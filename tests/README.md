# OWD FullMAC tests

Run these commands from the `vwifi` checkout. The driver and the tests
in this directory are available under the [MIT license](../LICENSE).

## Building the module

The [CI matrix](../.github/workflows/main.yaml) builds and installs the
module with GCC and Clang on x86_64 for Linux 6.1.194, 6.6.164, 6.12.121,
6.18.67 and 7.3.8. The [standalone build](modules.nix) uses the same
kernel releases on the local build platform and needs only this checkout.

```sh
nix build --no-link -L -f tests/modules.nix --argstr series 7.3 --argstr cc gcc
nix build --no-link -L -f tests/modules.nix --argstr series 7.3 --argstr cc clang
```

The pinned distribution kernels use GCC. The Clang build prepares
compiler-specific headers from the matching source and configuration
and reuses the kernel's symbol table for modpost. It checks compilation
and installation only. The VM loads the module built with the kernel's
own toolchain.

## Running the VM

Check out `owd` and `ell` alongside `vwifi`. The [VM expression](owd.nix)
uses OWD's `.github/nix` package and kernel pins. The VM test needs a Linux
Nix builder with KVM. It runs the same FullMAC tests on all five pins.
No driver feature requires a kernel-specific skip.

```sh
# Build the driver and run the integration test in a NixOS VM.
nix build --no-link -L -f tests/owd.nix test

# Compile just the module against another OWD kernel series.
nix build --no-link -L -f tests/owd.nix module --argstr series 6.1

# Run the VM test on every kernel series pinned by OWD.
for series in 6.1 6.6 6.12 6.18 7.3; do
    nix build --no-link -L -f tests/owd.nix test --argstr series "$series" || break
done
```

[The test](owd.py) starts OWD's `iwd` on a station and two hostapd instances
in separate network namespaces using HT on channel 6 and VHT80 on
channel 36. WPA2-PSK exercises OWD's FullMAC `NL80211_CMD_CONNECT` path.
The daemons exchange EAPOL through packet sockets. The driver simulates key
installation and port authorization without encrypting data frames.

The test checks OWD's `Station.ConnectedAccessPoint` property alongside
the kernel's BSSID, frequency, port authorization and traffic before and
after a firmware roam. It also covers a stalled handshake, an AP kick,
AP shutdown, radio removal during a scan and hidden SSID discovery.

The [PSK offload test](psk.py) lets the station driver handle EAPOL with
the PMK supplied by OWD. It checks pairwise and group rekeys, a firmware
roam to another hostapd AP, port authorization events and traffic. Dropping
the station's EAPOL replies must cause a connection timeout on both APs.

The [802.1X offload test](eap.py) lets OWD run EAP and supply the PMK to
the station radio. Hostapd uses OWD's test certificates and user file.
An incorrect EAP-TTLS password must leave the port closed. Hostapd's
reauthentication timer repeats EAP-TTLS and the four-way handshake on
an established link. A second network uses EAP-TLS to connect, reconnect
and roam. Before reconnecting, the test waits for the link to go down,
then checks that hostapd only sends one EAP Request/Identity on the new
connection. On 802.1X firmware roams, the tests delay the new AP's first
EAP frames by 200 ms so OWD does not process them with the old connection's
state. The test checks every four-way handshake against hostapd's log,
port authorization at the station and working traffic. It also checks
that the link stays up if hostapd renews EAP alone.

The [FT-PSK test](ft.py) enables `features=fw_roam,psk_offload` on
the station and `features=ap_mlme` on both roaming APs. Hostapd handles
authentication and association and supplies the FT elements in each
response. The test drops a reassociation response, checks that the old
link still works, then roams to the target and back. It blocks EAPOL
during each transition and checks FT authentication, port authorization,
OWD's BSSID and traffic. After the return roam, the AP initiates a
pairwise rekey over EAPOL.

The test also covers initial FT-PSK association with a device AP SME.
In this mode hostapd must include the mobility domain and initial fast
transition elements in `assocresp_elements`. The R0KH-ID and R1KH-ID must
match the AP's `nas_identifier` and `r1_key_holder`. An FT roam to this
radio returns `EOPNOTSUPP` and keeps the current link because the static
template cannot carry a fresh MIC and wrapped keys.

A third AP requires management frame protection. OWD and hostapd negotiate it
and install management keys, which vwifi accepts without retaining them.
The test toggles the Hotspot 2.0 DGAF Disable bit in the beacon and checks
that it blocks broadcast ARP requests from the AP while allowing requests
from the station and unicast replies in both directions.
The AP switches channels while the station stays connected. The test
also stops the AP during a second channel switch countdown.
Three more APs each offer a single pairwise cipher. The test checks
connectivity after negotiating GCMP, GCMP-256 and CCMP-256 in turn.
An Extended Key ID connection starts in pairwise slot 1. The test
checks the slot number and data traffic after each of five rekeys.
The driver passes management frames between local radios through nl80211.
It does not encrypt data or generate or check management integrity codes.

The [scan tests](scans.py) check that a requested scan finds a saved
hidden network alongside a visible one. Support for scan address
randomization lets OWD probe for hidden networks on the first set of
channels it scans. OWD enrolls with the visible network using a WPS PIN,
then starts its own AP and scans for neighbors while the AP continues to run.

The [AP test](ap.py) runs OWD as the WPA2 access point. It checks that
wpa_supplicant completes the handshake, OWD authorizes the station and
the station can ping the AP from another network namespace.

The [interface tests](interfaces.py) replace the primary interface while
a P2P group stays up. They also run OWD without an interface filter so
it deletes the initial netdev and creates its own `wlanN`, where `N` is
the wiphy index. Restarting OWD after starting an AP should leave a
working station on the same radio. Other tests use `-i` to retain the
existing interface names.

The [DHCP test](dhcp.py) uses dnsmasq to broadcast an offer from a UDP
socket. OWD checks the checksum on its packet socket, installs the lease
and can then ping the AP in a separate network namespace.

The [management tests](mgmt.py) send a BSS Transition Management Request
from hostapd to OWD, then verify the reassociation. They also check
off-channel Action frame delivery, transmit status, remain-on-channel
expiry and cancellation. Each interface can listen on one temporary
channel for up to five seconds. A frame queued for another channel waits
until the current response wait or remain-on-channel ends. Management
frames stay within the creating namespace's group. The test counts TX
status events by cookie, checks reception during a broadcast frame's
response window and distinguishes a lost frame from a lost ACK.

The [home channel test](home_rx.py) compares two associated stations
during a response wait and an explicit remain-on-channel. Both ACK
frames on the temporary channel. Only the station with `home_rx` also
receives Action frames on the AP's channel.

The [neighboring AP test](obss.py) starts hostapd with userspace AP
management. A legacy AP on the same channel must trigger HT protection.

The [radio measurement tests](measurement.py) check an ANQP exchange
with a Hotspot 2.0 AP before association. Once connected to a second
AP, OWD answers a beacon request by scanning for the first AP on a
different channel and reporting its BSSID.

The [DPP test](dpp.py) drops the first Authentication Response, checks
OWD's retry, and verifies that provisioning by wpa_supplicant leads to a
connection to the configured WPA2 network.

The [OWE test](owe.py) connects to an AP that accepts only group 19.
OWD retries after the AP rejects group 20, then exchanges traffic with
the AP. Hostapd and OWD generate and process the Diffie-Hellman elements.

The [SAE test](sae.py) starts with no common group. OWD must report
the rejection before the driver's external authentication timeout.
The test then enables group 19 and retries with hash-to-element and
an anti-clogging token. The station joins after both peers report success.
OWD reconnects using its cached PMKSA, then retries SAE after hostapd
flushes the AP cache and vwifi reports an invalid PMKID. A station-only
flush also exercises a reconnect where only OWD and the AP have the key.
With clients that support `ReauthThreshold`, the test sets a 12-second
lifetime at 50%. It checks the shorter lifetime on reuse, waits for OWD
to delete the entry, and requires fresh SAE while hostapd still has the
PMKSA. Fourteen consecutive pings span both deadlines on an authorized
link. Older clients exercise installation and reuse without timing fields.

The [direct nl80211 test](pmksa.py) runs without OWD. It checks autonomous
expiry, two BSSIDs, a late delete after replacement, selective removal,
flush, interface isolation, MAC changes and teardown with a timer armed.
The [guest helper](pmksa_cmd.py) uses synthetic keys.

The [SAE offload test](sae_offload.py) starts the firmware helper and
connects with hunting and pecking after checking a group rejection and
a wrong password. The station reuses its PMKSA, repeats SAE after the
AP flushes its cache and roams to a hash-to-element AP that requests
an anti-clogging token. The test checks that OWD never starts external
authentication or EAPOL and that the driver reports each port authorization.

The [reassociation tests](reassoc.py) use a BSS Transition Management
Request to move OWD between two OWE or SAE APs on different channels.
OWD initiates a new connection with the previous BSSID. The second OWE
AP rejects group 20, so OWD must retry with group 19 after the old link
is released. The SAE case runs external authentication again. Both tests
check that OWD moves from roaming to connected, the old AP removes the
station and the new AP authorizes it and passes traffic.

For compatibility with OWD, vwifi reports an explicit reassociation
through `NL80211_CMD_CONNECT` so OWD processes the response elements.
It reserves `NL80211_CMD_ROAM` for firmware-initiated moves. Firmware
roaming stays disabled in these tests.

The [ad-hoc tests](adhoc.py) check that two OWD interfaces join the same
HT20 IBSS, report one another as connected peers, and notice a departure.
They run with both an open network and a passphrase.

The [P2P tests](p2p.py) create a management-only P2P Device alongside
the station and exercise a separate group client or group owner. They
check that a peer sees the masked scan address and its response reaches
the scanner at that address. OWD discovers a listening wpa_supplicant
through an active scan. The scan visits the requested channels within
a single 100 ms window.
The peers then negotiate a group with wpa_supplicant as its owner.
OWD receives credentials over WPS and rejoins as a P2P client. The
test uses dnsmasq on the group interface to give the client a lease.
It checks the peer's D-Bus properties, pings the owner over the client
interface and disconnects the peer before removing the radio.

When a station disconnects and immediately rejoins the same BSS,
the AP may still be removing the previous association. The driver
waits for that station deletion or until 100 ms after departure before
adding the station again. OWE and external SAE already wait for an AP
reply during setup.

The guest has no external network interface. It enables AF_ALG for OWD on
kernels that restrict it by default.

## Switching networks after a disconnect

The [reconnect test](reconnect.py) asks OWD to switch from a WPA network
to an open network 200 times. OWD handles each disconnect internally.
The test checks the connected network over D-Bus and waits for hostapd
to remove the old station before reusing that AP. Recovery attempts
after a failure do not count as successful switches.

```sh
nix build --no-link -L -f tests/owd.nix reconnect --argstr series 6.12
nix build --no-link -L -f tests/owd.nix reconnect --argstr series 7.3
```

This stress test runs separately because it can reproduce a race in OWD.
On Linux 6.12.121 and 7.3.8, vwifi calls `cfg80211_disconnected()` before
returning from the disconnect operation, as brcmfmac does. That call
queues an event. When OWD reconnects from the command reply callback,
cfg80211 may still have the old SSID. It rejects the new SSID with
`EALREADY` before calling the driver's connect operation. The P2P client
can also fail to rejoin after WPS.

Neither pinned kernel includes Linux commit `145e565664c7`, which drains
pending events before a connect or disconnect. Waiting for the MLME
disconnect notification in userspace also covers drivers that report
completion later from firmware.

## Controlling a test

Use a disposable guest with debugfs mounted at `/sys/kernel/debug`. For
non-virtio tests, load vwifi with `station=0` to create all radios on demand,
or use the initial `vw_phy0`, `vw_phy1`, … radios. Set `fw_roam=1` at module
load to advertise firmware roaming on those initial radios. Radios created
with `add` always start with optional features disabled unless the command
enables them. The current OWD skips automatic RSSI
threshold setup on FullMAC devices, so the test sets a threshold with `iw`.

As root, write one command at a time to `/sys/kernel/debug/vwifi/control`.
Use the wiphy name for each PHY argument. To find the current interface name,
match the wiphy index from `iw phy PHY info` with the corresponding `phy#N`
entry in `iw dev`. Interfaces start as `vwN`, but cfg80211 can rename them
to `wlanN` on a move if the original name is taken. After `unshare --net`,
the old sysfs mount can hide the new wiphy from name-based `iw` lookups.
Use `iw phy` and `iw dev` to list radios through netlink, or mount sysfs
for the new namespace in a private mount namespace.

### Network namespaces

The control file is global. Each write uses the writer's network namespace.
An `add` creates the wiphy and interface there. Each namespace has its own
simulated airspace, including the initial namespace, which owns the module's
`station=N` radios. Wiphy names must be globally unique. Different groups can
reuse the same SSIDs and MAC addresses. The legacy `vwifi-tool` denylist
only applies to radios created in the initial namespace.

Create all radios for one test in the same namespace, then move individual
wiphys before starting OWD. Its `-i` interface filter still allows it to
create a P2P device on each visible radio. Moving that radio later can
leave OWD tracking a device whose wiphy has disappeared.

A radio keeps its original group after a move. Issue
controls from that group's namespace, including for moved radios. Other
groups get `ENODEV` when naming them. Use `nsenter --net` to keep the
debugfs mount visible while switching network namespaces.

```sh
ip netns add suite
ip netns add suite-ap
nsenter --net=/run/netns/suite sh -c 'echo add suite0 02:00:00:00:00:01 > /sys/kernel/debug/vwifi/control'
nsenter --net=/run/netns/suite sh -c 'echo add suite1 02:00:00:00:00:02 > /sys/kernel/debug/vwifi/control'
ip netns exec suite iw phy suite0 set netns name suite-ap
nsenter --net=/run/netns/suite sh -c 'echo signal suite1 suite0 -45 > /sys/kernel/debug/vwifi/control'
```

When the creating namespace goes away, vwifi removes its radios wherever
they reside, along with their rules and queued frames. If only the destination
namespace goes away, cfg80211 returns visiting radios to the initial namespace.
The [namespace tests](namespaces.py) exercise both cases. They also launch
eight parallel workers that exit without explicitly deleting their radios
and check that every wiphy name becomes available again.

### Commands

| Command | Effect |
| --- | --- |
| `add PHY MAC [iftype_disable=LIST] [cipher_disable=LIST] [features=LIST]` | Create a radio with a unique name and permanent unicast MAC. |
| `del PHY` | Remove the radio and its signal and frame rules. |
| `signal STA_PHY AP_PHY DBM` | Set the signal for scans, station statistics and RSSI threshold events. Range is −127 through −1 dBm, default −50. |
| `filter SRC_PHY DST_PHY ETHERTYPE DELAY_MS` | Set one directional rule per radio hop. Use `0x888e` for EAPOL or `0` for all frames. Exact matches take precedence. Use `-1` to drop, `1`–`60000` to delay, or `0` to clear. |
| `mgmt_filter SRC_PHY DST_PHY SUBTYPE COUNT [[OFFSET] HEX] [freq=MHZ] [action=ACTION] [delay=MS] [status_delay=MS]` | Match management frames, including local connection exchanges. The default action is `drop` unless either delay is given. |
| `inject DST_PHY FREQ HEX [signal=DBM]` | Deliver one received 802.11 management or data frame to a radio listening on the given frequency in MHz. |
| `roam STA_PHY TARGET_BSSID [DELAY_MS]` | Move a connected station to another active AP with the same SSID and privacy setting. Requires firmware roaming on the station radio. |
| `disconnect STA_PHY REASON` | Simulate an AP disconnect with the given IEEE 802.11 reason code. |

The optional `add` arguments take comma-separated names. Unknown names
or repeated options cause the command to fail.

- `features=fw_roam` advertises firmware roaming and enables `roam` on
  this radio. Other radios in the same group keep their own settings.
- `features=psk_offload` advertises station four-way handshake offload.
  Use WPA2-PSK with CCMP and management frame protection disabled. The
  driver verifies the AP's EAPOL-Key messages, unwraps the group key and
  installs simulated pairwise and group keys. Data frames remain plaintext.
  Combine with `fw_roam` to repeat the handshake on a second AP.
- `features=1x_offload` lets OWD run EAP on a WPA2-Enterprise link.
  Use WPA-EAP with CCMP, management frame protection disabled and the
  default AP SME. The radio consumes EAPOL-Key frames and starts the
  four-way handshake when OWD supplies the PMK. With `fw_roam` it reports
  the new BSS to OWD and waits for EAP to supply a fresh PMK there.
- `features=sae_offload` uses the [SAE helper](../README.md#sae-helper)
  with group 19, CCMP, required management frame protection and the
  default AP SME. Both hunting and pecking and hash-to-element support
  anti-clogging tokens. The station caches one PMKSA for up to 12 hours.
  With `fw_roam` it repeats SAE on the new AP. Use a zero roam delay.
  The driver does not implement FT-SAE or negotiate another group.
- `features=ap_mlme` lets hostapd handle AP management frames. This
  mode accepts stations using PSK offload via FullMAC CONNECT.
  Hostapd can subscribe to neighboring beacons on its channel.
  For over-the-air FT use a single FT-PSK AKM, CCMP, no PMF,
  `ft_psk_generate_local=1` and `ft_over_ds=0` in the same mobility
  domain. Leave `assocresp_elements` unset. The optional `roam` delay
  is for device AP SME only.
- `features=unprot_mlme` reports unprotected Deauthentication and
  Disassociation frames dropped under management frame protection (MFP)
  to userspace. See [frame injection](#frame-injection).
- `features=pkt_loss` reports a run of at least 50 lost unicast data
  frames from the station to its AP. The one-second interval starts
  with the first loss. See [packet loss](#packet-loss).
- `features=home_rx` lets an associated station receive management
  frames on its AP's channel while it remains on another channel or
  waits there for a management TX response. By default the station
  listens only on the temporary channel. The option leaves TX channel
  selection unchanged.
- `iftype_disable` accepts `station`, `ap`, `adhoc`, `p2p_device`, `p2p_client`, `p2p_go`
  and `mesh_point`. Disabling an unsupported mode has no effect. The
  initial interface uses the first remaining mode in the order station,
  AP, ad hoc. At least one of these must remain enabled.
- `cipher_disable` accepts `wep40`, `wep104`, `tkip`, `ccmp`, `gcmp`,
  `gcmp_256`, `ccmp_256`, `bip_cmac`, `bip_gmac`, `bip_gmac_256` and
  `bip_cmac_256`. Disabling every BIP cipher also disables beacon
  protection key support.

```sh
echo 'add limited 02:00:00:00:01:01 iftype_disable=ap cipher_disable=ccmp,bip_cmac' > /sys/kernel/debug/vwifi/control
```

For example, with `vw_phy1` connected to the first AP, trigger a roam to a
second AP and disconnect during the handshake window.

```sh
ctl=/sys/kernel/debug/vwifi/control
echo 'roam vw_phy1 00:76:77:32:00:00 2000' > "$ctl"
echo 'disconnect vw_phy1 3' > "$ctl"
```

The delay controls when hostapd learns about the new station and starts
its handshake. Omit the delay or use `0` for immediate notification, or
use `-1` to suppress it entirely. Normally the roam event goes to the
station immediately. With PSK or SAE offload the driver waits for hostapd to
authorize the station before reporting a successful connection or roam.

An all-frame drop (`filter SRC_PHY DST_PHY 0 -1`) also affects discovery and
association. Dropping AP-to-station traffic hides new beacons and probe
responses. Dropping the reverse direction still lets the station hear
beacons, but it cannot probe for a hidden SSID. Earlier scan results may
remain cached. Association and roaming require both directions to work.
A blocked roam returns `ETIMEDOUT` and leaves the previous link intact.
EtherType-specific rules and positive delays only affect data frames.

Data and management frames share a delay queue of up to 128 frames per group.
Disconnecting a station discards its queued frames and preserves its rules.

### Frame injection

Give `inject` a complete MAC header and body in hex without separators,
radiotap header or FCS. Only the named radio in the writer's group can
receive the frame. A successful write can still lose a frame to a channel
or address mismatch or a filter. Invalid hex and short headers fail with
`EINVAL`. An unknown radio returns `ENODEV`.

For management frames, address 2 selects the transmitting interface in
the group. Its signal and filter rules apply. An unknown transmitter
defaults to −50 dBm and can match `mgmt_filter` rules with a wildcard
source. Use `signal=DBM` (−127 to −1) to override the signal for this
frame. Injection has no TX status, so ACK rules do not consume a match.
Registered listeners and the station SME receive frames through the
same path as traffic from another radio.

During a station scan, a broadcast Beacon or a Probe Response on a
requested frequency contributes a BSS to the scan results. The response
can be addressed to broadcast, the interface address or the temporary
scan address. Both frame types need the 12 fixed bytes after the MAC
header. vwifi passes the information elements unchanged to cfg80211.
Frames outside the scan or on another frequency are lost. The
[scan injection test](inject_scan.py) checks the BSSIDs and signal levels
with `iw dev vw1 scan dump`.

Deauthentication and Disassociation frames from the current AP disconnect
the station. A station requiring MFP drops unprotected disconnect frames.
With `unprot_mlme` enabled, vwifi also calls
`cfg80211_rx_unprot_mlme_mgmt()` so OWD can send an SA Query. The
[injection tests](inject.py) check both the request and the AP's reply.
vwifi does not run SA Query itself or verify management frame integrity.

Keys are not simulated. On a link where the station requires MFP, the
receiver's copy of a unicast robust management frame sent by either end
has the Protected bit set, as it would after decryption. hostapd drops
robust Action frames without it. Injected frames are delivered exactly
as given.

For data, use a plaintext From DS frame from the associated AP on its
channel. Address 1 is the station or a group address, address 2 is the
BSSID and address 3 becomes the Ethernet source. The driver removes
the 802.11 and LLC/SNAP headers and applies the usual data filters and
port authorization checks. It drops fragments and A-MSDUs.

An associated station accepts plaintext EAPOL before and after pairwise
key installation, even while the controlled port is closed. OWD receives
it through a packet socket unless handshake offload consumes it in the
driver. With 802.1X offload only EAPOL-Key frames are consumed.
The test checks the received Ethernet bytes after the handshake. Other
plaintext data requires authorization at both ends. Installing a key
does not add an encryption check to the simulated link.

#### Comparison with Linux drivers

Across the five pinned kernels, mac80211 reports unprotected disconnects
dropped under MFP through `cfg80211_rx_unprot_mlme_mgmt()`. No in-tree
FullMAC driver calls it. The direct calls in iwlwifi concern beacon
protection. This is why vwifi leaves `unprot_mlme` off by default.

brcmfmac sets the firmware's `mfp` option in `brcmf_set_key_mgmt()` and
receives link events. Infineon's [FMAC release notes, sections 2.3.3 and
2.3.7](https://www.infineon.com/assets/row/public/documents/30/44/infineon-infineon-linux-wi-fi-driver-fmac-v2024-1115-release-notes-usermanual-en.pdf#page=7)
document SA Query handling in CYW54591, CYW55571, CYW55572 and CYW55573
firmware.
qtnfmac and wilc1000 also pass MFP settings to firmware. Their Linux
sources do not establish which firmware versions run SA Query. The
staging rtl8723bs driver initiates the query itself in `rtw_recv.c`.

brcmfmac passes Ethernet frames from firmware to `netif_rx()` without
checking whether EAPOL was encrypted. Its source does not reveal what
the firmware filters out. In rtl8723bs, `portctrl()` allows EAPOL even
while the port is closed. In mac80211, `ieee80211_frame_allowed()` accepts
plaintext EAPOL addressed to the station or the PAE group even after key
installation.

### Packet loss

With `pkt_loss` enabled, a station counts unicast data frames dropped by
a `filter` rule or lost because the AP is unreachable. After 50 losses
and at least one second since the first loss, vwifi sends one CQM event
with the AP's address and the number of packets lost. If the burst ends
before the second expires, the station still reports it at the deadline.
A delivered unicast frame, including a delayed one, resets the count
and cancels any pending report. Leaving the AP also clears the count.
The [packet loss test](pkt_loss.py) checks the events with `iw event`.

Across the five pinned kernels, the only call to
`cfg80211_cqm_pktloss_notify()` under `drivers/` is in
`drivers/net/wireless/ath/wil6210/wmi.c`. With the AP SME disabled,
wil6210 reports link loss on an AP or P2P group owner with a count of
zero. No in-tree FullMAC station driver calls it, so `pkt_loss` is off
by default.

### Management frame rules

A management rule matches a directed delivery between two radios in one
group. Quote the command so the shell passes literal `*` wildcards for either
PHY or the subtype. The subtype is the first frame control byte in hex,
for example `d0` for Action. Optionally match up to 32 bytes written in hex
without separators. The decimal offset counts from the start of the frame
and defaults to 24, the first byte after the management header.

Use `-1` to keep matching indefinitely, a positive count to act on that many
matching deliveries, or `0` to remove the rule. The newest active matching
rule wins. The source, destination, subtype, offset, bytes and frequency
identify a rule. Writing it again replaces its action and count. Use
`action=pass` to count deliveries while letting the frame through.

Use `freq=2417` to match only transmissions on channel 2, including
injected frames. Simulated connection exchanges use the target AP's
frequency. Omit `freq` to match every channel. Rules for different
frequencies have independent counts. Include the same `freq` when
removing a rule. See the [frequency test](frequency.py).

For management transmissions with a TX status, `action=ack_only` prevents
reception but allows the normal unicast ACK. `action=drop_ack` delivers
the frame and suppresses the ACK. Each transmission still reports one
status. Internally generated frames and transmissions sent with
`NL80211_ATTR_DONT_WAIT_FOR_ACK` skip these rules without using up the
count. Broadcasts and frames sent without a listening peer never get an
ACK. A reverse-direction all-frame drop also suppresses the ACK.

Use `delay=1` through `delay=60000` to delay reception in milliseconds.
This implies `action=pass` and can also be combined with `action=drop_ack`.
Count each delivery when it enters the queue. By default the transmitter
gets its status immediately. Frames delayed by the same rule arrive
in order, provided the receiver is still listening on the channel. See
the [delay tests](delay.py) for examples, including an undelayed frame
overtaking two delayed ones.

Use `status_delay=1` through `status_delay=60000` to postpone the sender's
TX status in milliseconds. The frame is delivered as usual unless the
rule also requests a receive delay or a drop. Both delays start at
transmission. The report keeps the original cookie and ACK result.
When several receivers match a broadcast, the longest status delay
applies to its single no-ACK report. Frames without a TX status skip
these rules without consuming a match.

The response wait can expire or be canceled while the report is still
pending. The sender can then transmit on another channel. Stopping
the sender completes outstanding reports immediately. See the
[TX status test](status_delay.py).

An all-frame drop set with `filter` takes precedence. The local connection
and roaming paths check Authentication (`b0` in each direction), Association
Request and Response (`00` and `10`), and Reassociation Request and Response
(`20` and `30`). A loss ends that attempt without consuming rules for later
frames. Only the subtype byte is available for these simulated frames.
SAE authentication uses real frames and supports matching the body too.
Management rules do not suppress simulated scan results.

For a regular open or WPA2 connection with the device AP SME, vwifi
adds the delays for the simulated authentication and association frames
and defers connection completion. A directed AP deauthentication or
disassociation can also be delayed or counted. A station deletion that
flushes the whole AP always takes effect immediately. Simulated frames
in OWE, external SAE association and device AP SME firmware roaming
skip delay rules. Actual management frames, including SAE authentication
and over-the-air FT exchanges, use the delay queue.

To drop the first DPP Authentication Response in a worker's group, run

```sh
echo 'mgmt_filter * * d0 1 24 0409506f9a1a0101' > /sys/kernel/debug/vwifi/control
```

### Station PMKSAs

On a station without `sae_offload`, `SET_PMKSA` accepts a BSSID,
16-byte PMKID and 32-byte PMK. The BSSID suffices even when nl80211
omits the SSID. Each interface holds one entry per BSSID for up to
16 BSSIDs. A new BSSID at capacity returns `ENOSPC`. Disconnecting
keeps the cache. Bringing the interface down, changing its role or
removing it erases the entries before another identity can use them.

The driver measures both deadlines from the time of installation on
`CLOCK_BOOTTIME`. The reauthentication percentage applies to the
remaining lifetime in the request. For example, 100 seconds at 70%
and a reinstall 40 seconds later with 60 seconds at 50% give the same
deadlines. A reinstall of the same PMKID can shorten either deadline
but cannot extend it. An omitted lifetime sets no expiry on a new entry.

At the threshold the entry becomes ineligible for reuse. At expiry the
driver erases it, even if userspace never sends `DEL_PMKSA`. A delete
matches the BSSID and any supplied PMKID, so a late delete for a replaced
or expired entry succeeds harmlessly. `FLUSH_PMKSA` clears just that
station. These operations leave the current association and traffic
keys alone. The simulator does not initiate a roam or force a disconnect
at expiry.

OWD chooses the PMKID in `CONNECT` and runs EAPOL. The AP checks the
offered PMKID independently and can reject it with status 53. Each AP
keeps one identifier per peer for up to 16 peers, discarding the oldest
when full. Hostapd manages AP expiry. With `sae_offload`, the station
firmware manages a separate single-entry cache.

#### ARM64 validation

The Linux 7.3.8 guest used vwifi driver `f605d35`, tests `55e0dfb`,
OWD `45ea4fda` and ELL `712be054`. The first direct station SET failed
with `EOPNOTSUPP` on vwifi `af655e1`. The full guest passed all 101
subtests, including external-auth SAE and SAE offload. The OWD
cross-checks used a private copy of its CI expression with the local
vwifi source.

| Test | Configured lifetime and threshold | Observed at SET | Result |
| --- | --- | --- | --- |
| Direct nl80211 | 4 s at 25% | 4 s at 25% | Ineligible after 1 s, then one expiry and no DEL |
| External-auth SAE | 12 s at 50% | 11 s at 54%, then 10 s at 44% | Both deadlines held on reuse. Fresh SAE followed DEL. All 14 pings succeeded. |
| OWD `testPMKSA-SAE` | 8 s at 25% | 7 s at 28% | One DEL and fresh SAE on reconnect |
| OWD `testSAE-roam` | 20 s at 10% | 19 s at 10% for both APs | Two DELs and fresh SAE on return |
| OWD `master` at `df86d1d1` | Unspecified | Both attributes omitted | The station retained the entry and counted a hit on reconnect. |

OWD rounds the remaining lifetime down to whole seconds and recomputes
the percentage against those seconds. Observed values can vary with
handshake timing. One OWD cross-check reported a failed reconnect in
`test_pmksa_reauthentication`. Both FullMAC suites passed on rerun,
and the reauthentication case then passed five consecutive times. The
cause of the single failure remains unknown.

### Reading the control file

Read the same file from the creating namespace to see one line per radio,
signal override and rule, including radios moved to another namespace.
Each `radio PHY MAC` line uses the permanent MAC. Rule lines follow the
write syntax, with EtherTypes in hex, explicit offsets for byte patterns,
an explicit management action and any `freq`, `delay` and `status_delay`
options. Line order is unspecified.

After the first successful station install, the control file also shows
read-only counters and one line per retained entry. It omits both PMKs
and PMKIDs.

```text
pmksa_stats vw_phy1 sets=2 hits=1 deleted=0 expired=0 now_ms=126137
pmksa vw_phy1 00:76:77:30:00:00 lifetime=10 threshold=44 eligible=1 reauth_ms=130374 expires_ms=135434
```

`sets` counts successful installations including replacements. `hits`
counts eligible station PMKIDs offered in SAE reconnects, even if the AP
rejects them. `deleted` counts matching userspace deletes and `expired`
counts entries removed at hard expiry. Flushes increment neither.
`lifetime` and `threshold` show the last supplied seconds and percent.
The `_ms` fields give absolute milliseconds since boot, including suspend.
Zero denotes an unspecified timing value or deadline. Reading the file
does not retire entries.

For example, observe one Neighbor Report Response from an AP to a station.

```sh
ctl=/sys/kernel/debug/vwifi/control
echo 'mgmt_filter suite0 suite1 d0 1 0505 action=pass' > "$ctl"
cat "$ctl"
```

After delivery the line reads `mgmt_filter suite0 suite1 d0 0 24 0505 action=pass`.
The count is the number of matches left. Exhausted rules remain visible
but inactive. Clear this one with `mgmt_filter suite0 suite1 d0 0 0505`.
Unlimited rules always show `-1`. Reopen the file for each poll.

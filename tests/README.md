# OWD FullMAC tests

Run these commands from the `vwifi` checkout with `owd` and `ell` checked out
alongside it. The [Nix expression](owd.nix) uses OWD's `.github/nix` package
and kernel pins. The VM test needs a Linux Nix builder with KVM.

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

[The test](owd.py) runs OWD's `iwd` on a station and two hostapd instances
in separate network namespaces on channels 6 and 36. WPA2-PSK exercises OWD's FullMAC
`NL80211_CMD_CONNECT` path and exchanges EAPOL through packet sockets. The
daemons perform the handshake. The driver simulates key installation and
port authorization without encrypting data frames.

The test checks the chosen BSSID, frequency, port authorization and traffic
before and after a firmware roam. It also covers a stalled handshake,
an AP kick, AP shutdown, radio removal during a scan and hidden SSID discovery.
The guest has no external network interface. It enables AF_ALG for OWD on
kernels that restrict it by default.

## Controlling a test

Use a disposable guest with debugfs mounted at `/sys/kernel/debug`. For
non-virtio tests, load vwifi with `station=0` to create all radios on demand,
or use the initial `vw_phy0`, `vw_phy1`, … radios. Set `fw_roam=1` at module
load to advertise firmware roaming. By default the driver leaves the flag
clear and rejects the `roam` command. The current OWD skips automatic RSSI
threshold setup on FullMAC devices, so the test sets a threshold with `iw`.

As root, write one command at a time to `/sys/kernel/debug/vwifi/control`.
Use wiphy names from `iw dev` for the PHY arguments. Each radio has one
interface, which can be moved to another namespace with `iw phy`. The control
file and simulated airspace are shared across namespaces. Give parallel
tests unique radio names, MAC addresses and SSIDs.

| Command | Effect |
| --- | --- |
| `add PHY MAC` | Create a station radio with a unique name and permanent unicast MAC. |
| `del PHY` | Remove the radio and its signal and frame rules. |
| `signal STA_PHY AP_PHY DBM` | Set the signal for scans, station statistics and RSSI threshold events. Range is −127 through −1 dBm, default −50. |
| `filter SRC_PHY DST_PHY ETHERTYPE DELAY_MS` | Set one directional rule per radio hop. Use `0x888e` for EAPOL or `0` for all frames. Exact matches take precedence. Use `-1` to drop, `1`–`60000` to delay, or `0` to clear. |
| `roam STA_PHY TARGET_BSSID [DELAY_MS]` | Move a connected station to another active AP with the same SSID and privacy setting. Requires `fw_roam=1`. |
| `disconnect STA_PHY REASON` | Simulate an AP disconnect with the given IEEE 802.11 reason code. |

For example, with `vw_phy1` connected to the first AP, trigger a roam to a
second AP and disconnect during the handshake window.

```sh
ctl=/sys/kernel/debug/vwifi/control
echo 'roam vw_phy1 00:76:77:32:00:00 2000' > "$ctl"
echo 'disconnect vw_phy1 3' > "$ctl"
```

The roam event goes to the station immediately. The delay controls when
hostapd learns about the new station and starts its handshake. Omit the delay
or use `0` for immediate notification, or use `-1` to suppress it entirely.
Frame delay uses a separate queue of up to 128 frames across all radios.
Disconnecting a station discards its queued frames and preserves its rules.

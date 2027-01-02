from datetime import timedelta

ctl = "/sys/kernel/debug/vwifi/control"
timeout = timedelta(seconds=15)
sta_mac = "02:00:00:00:00:11"
ap0 = "00:76:77:30:00:00"
ap2 = "00:76:77:32:00:00"


def control(command: str) -> None:
    machine.succeed(f"echo '{command}' > {ctl}")


def frame_header(fc: str, receiver: str, sender: str, addr3: str) -> str:
    return f"{fc}0000{receiver}{sender}{addr3}0000".replace(":", "")


def wait(command: str) -> None:
    machine.wait_until_succeeds(command, timeout=timeout)


def start_ap(index: int, channel: int, *, ssid: str = "vwifi-test",
             ieee80211w: int = 0, pairwise: str = "CCMP",
             key_mgmt: str = "WPA-PSK", extra: str = "", prefix: str = "ap") -> None:
    name = f"{prefix}{index}"
    machine.succeed(f"""cat >/tmp/{name}.conf <<EOF
interface=vw{index}
driver=nl80211
ctrl_interface=/run/hostapd
hw_mode={"a" if channel > 14 else "g"}
channel={channel}
ssid={ssid}
ieee80211w={ieee80211w}
beacon_prot={int(bool(ieee80211w))}
wpa=2
wpa_passphrase=test-passphrase
wpa_key_mgmt={key_mgmt}
rsn_pairwise={pairwise}
{extra}
EOF""")
    machine.succeed(f"systemd-run --unit={name} ip netns exec {name} "
                    f"/run/current-system/sw/bin/hostapd /tmp/{name}.conf")
    wait(f"journalctl -u {name} | grep AP-ENABLED")
    machine.succeed(f"ip -n {name} addr add 192.0.2.{index + 1}/24 dev vw{index}")


def station_object_path() -> str:
    phy = machine.succeed("cat /sys/class/net/vw1/phy80211/index").strip()
    ifindex = machine.succeed("cat /sys/class/net/vw1/ifindex").strip()
    return f"/net/connman/iwd/{phy}/{ifindex}"


def connected(index: int, bssid: str, freq: int) -> None:
    # ConnectedBss comes from driver diagnostics. Also verify OWD's own
    # station object after each roam and reconnect.
    ap_path = bssid.replace(":", "")
    wait(f"busctl get-property net.connman.iwd {station_path} "
         f"net.connman.iwd.Station ConnectedAccessPoint | grep -F '/{ap_path}\"'")
    wait("iwctl station vw1 show | grep -E 'State +connected'")
    machine.succeed(f"iw dev vw1 link | grep 'Connected to {bssid}'")
    machine.succeed(f"iw dev vw1 link | grep 'freq: {freq}'")
    wait(f"hostapd_cli -p /run/hostapd -i vw{index} sta {sta_mac} | grep AUTHORIZED")
    machine.succeed(f"ping -I vw1 -c 1 -W 2 192.0.2.{index + 1}")


machine.start()
machine.wait_for_unit("multi-user.target")
machine.succeed("if test -e /proc/sys/crypto/af_alg_restrict; then sysctl -w crypto.af_alg_restrict=0; fi")
machine.succeed("modprobe cfg80211; insmod /etc/vwifi.ko station=8 fw_roam=1")
station_path = station_object_path()
machine.succeed("iw reg set US")
wait("iw reg get | grep 'country US:'")
try:
    with subtest("Set the station address and rank two BSSes"):
        machine.succeed(f"ip link set vw1 address {sta_mac}")
        machine.succeed("grep 00:76:77:31:00:00 /sys/class/ieee80211/vw_phy1/macaddress")
        # OWD creates a P2P device on every visible radio, even with -i vw1.
        # Move all AP radios before starting the station daemon.
        for i in (0, 2, 3, 4, 5, 6, 7):
            machine.succeed(f"ip netns add ap{i}", f"iw phy vw_phy{i} set netns name ap{i}")
        start_ap(0, 6, extra="ieee80211n=1")
        start_ap(2, 36, extra="""ieee80211n=1
ht_capab=[HT40+]
ieee80211ac=1
vht_oper_chwidth=1
vht_oper_centr_freq_seg0_idx=42""")
        control("signal vw_phy1 vw_phy0 -75")
        control("signal vw_phy1 vw_phy2 -35")
        machine.succeed("ip link set vw1 up")
        # OWD uses the advertised stream count to rank candidate APs.
        caps = machine.succeed("iw phy vw_phy1 info")
        assert caps.count("HT TX/RX MCS rate indexes supported: 0-15") == 2, caps
        assert caps.count("2 streams: MCS 0-9") == 2, caps
        assert caps.count("3 streams: not supported") == 2, caps
        ht = machine.succeed("iw dev vw1 scan freq 2437 flush")
        assert "HT capabilities:" in ht and "VHT capabilities:" not in ht, ht
        vht = machine.succeed("iw dev vw1 scan freq 5180 flush")
        assert "VHT capabilities:" in vht and "VHT operation:" in vht, vht

    with subtest("Connect with WPA2-PSK to the second AP"):
        machine.succeed("systemctl start owd")
        wait("iwctl station vw1 show")
        machine.succeed("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-test")
        machine.succeed("timeout 20 iwctl --passphrase test-passphrase station vw1 connect vwifi-test")
        machine.succeed("ip addr add 192.0.2.10/24 dev vw1")
        connected(2, ap2, 5180)
        machine.succeed("iw dev vw1 link | grep -- '-35 dBm'",
                        "iw dev vw1 link | grep 'MCS 15'")
        machine.succeed("iwctl known-networks vwifi-test set-property AutoConnect no")

    with subtest("Drop and delay only IPv4 from the station"):
        control("filter vw_phy1 vw_phy2 0x0800 -1")
        machine.fail("ping -I vw1 -c 1 -W 1 192.0.2.3")
        control("filter vw_phy1 vw_phy2 0x0800 150")
        machine.succeed("ping -I vw1 -c 1 -W 2 192.0.2.3 | "
                        "awk -F/ '/^rtt/ { ok = $5 >= 120 } END { exit !ok }'")
        control("filter vw_phy1 vw_phy2 0x0800 0")

    with subtest("Report low and high RSSI to cfg80211"):
        # OWD skips automatic CQM setup on FullMAC. Set the threshold explicitly.
        machine.succeed("iw dev vw1 cqm rssi -70 5")
        control("signal vw_phy1 vw_phy2 -85")
        wait("journalctl -u owd | grep 'above=0 signal=-85'")
        control("signal vw_phy1 vw_phy2 -38")
        wait("journalctl -u owd | grep 'above=1 signal=-38'")
        machine.succeed("iw dev vw1 cqm rssi off")

    with subtest("A one-way drop prevents roaming and preserves the old link"):
        for link in ("vw_phy0 vw_phy1", "vw_phy1 vw_phy0"):
            control(f"filter {link} 0 -1")
            error = machine.fail(f"bash -c 'echo roam vw_phy1 {ap0} > {ctl}' 2>&1")
            assert "Connection timed out" in error, error
            machine.fail(f"ip netns exec ap0 iw dev vw0 station get {sta_mac}")
            connected(2, ap2, 5180)
            control(f"filter {link} 0 0")

    with subtest("Lost reassociation frames leave the old link intact"):
        control("mgmt_filter vw_phy1 vw_phy0 20 1")
        control("mgmt_filter vw_phy0 vw_phy1 30 1")
        for _ in range(2):
            machine.fail(f"echo 'roam vw_phy1 {ap0}' > {ctl}")
            connected(2, ap2, 5180)

    with subtest("Firmware roam to the other band and reauthorize"):
        control(f"roam vw_phy1 {ap0} 250")
        wait("journalctl -u owd | grep 'new: fw-roaming'")
        connected(0, ap0, 2437)
        machine.fail(f"ip netns exec ap2 iw dev vw2 station get {sta_mac}")
        machine.succeed("journalctl -u owd | grep 'old: fw-roaming, new: connected'")

    with subtest("Disconnect during a roam without a new handshake"):
        control(f"roam vw_phy1 {ap2} -1")
        wait("iwctl station vw1 show | grep -E 'State +roaming'")
        control("disconnect vw_phy1 4")
        wait("iw dev vw1 link | grep 'Not connected'")
        wait("iwctl station vw1 show | grep -E 'State +disconnected'")
        machine.succeed("timeout 20 iwctl station vw1 connect vwifi-test")
        connected(2, ap2, 5180)

    with subtest("Kick a station and stop a connected AP"):
        # The previous test needed AutoConnect off during the stalled roam.
        # After an AP kick OWD scans again and selects the highest-ranked BSS.
        control("signal vw_phy1 vw_phy0 -35")
        control("signal vw_phy1 vw_phy2 -85")
        machine.succeed("iwctl known-networks vwifi-test set-property AutoConnect yes")
        machine.succeed(f"hostapd_cli -i vw2 deauthenticate {sta_mac} reason=4 | grep OK")
        connected(0, ap0, 2437)
        machine.succeed("iwctl known-networks vwifi-test set-property AutoConnect no")
        machine.fail(f"ip netns exec ap2 iw dev vw2 station get {sta_mac}")
        machine.succeed("systemctl stop ap2")
        assert ap2 not in machine.succeed("iw dev vw1 scan dump")
        assert ap0 in machine.succeed("iw dev vw1 scan dump")
        machine.succeed("ip -n ap0 link set vw0 down")
        wait("iw dev vw1 link | grep 'Not connected'")
        wait("iwctl station vw1 show | grep -E 'State +disconnected'")

    with subtest("Connect with WPA2-PSK and required management frame protection"):
        start_ap(3, 11, ssid="vwifi-pmf", ieee80211w=2, extra="ocv=1")
        machine.succeed("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-pmf")
        machine.succeed("timeout 20 iwctl --passphrase test-passphrase station vw1 connect vwifi-pmf")
        connected(3, "00:76:77:33:00:00", 2462)
        machine.succeed(f"hostapd_cli -i vw3 sta {sta_mac} | grep -F '[MFP]'")

    with subtest("Ignore an unprotected disassociation without host reporting"):
        ap3 = "00:76:77:33:00:00"
        control("mgmt_filter vw_phy3 vw_phy1 a0 1 0700 action=pass")
        control(f"inject vw_phy1 2462 {frame_header('a000', sta_mac, ap3, ap3)}0700")
        machine.succeed(f"grep -Fx 'mgmt_filter vw_phy3 vw_phy1 a0 0 24 0700 action=pass' {ctl}")
        connected(3, ap3, 2462)
        machine.fail("journalctl -u owd -I | grep 'unprotected disconnect event'")

    with subtest("Disable downstream group forwarding on a running AP"):
        # Toggle the DGAF bit in the Hotspot 2.0 Indication element.
        # ARP requests are broadcasts and the replies are unicast.
        cli = "hostapd_cli -i vw3"
        downstream = "ip netns exec ap3 arping -b -f -c 1 -w 1 -I vw3 192.0.2.10"
        machine.succeed(downstream,
                        f"{cli} set vendor_elements dd05506f9a1001 | grep -x OK",
                        f"{cli} update_beacon | grep -x OK")
        machine.fail(downstream)
        machine.succeed("arping -b -f -c 1 -w 1 -I vw1 192.0.2.4",
                        f"{cli} set vendor_elements dd05506f9a1000 | grep -x OK",
                        f"{cli} update_beacon | grep -x OK",
                        downstream)

    with subtest("Follow the AP to channel 2 without reassociating"):
        machine.succeed("hostapd_cli -i vw3 chan_switch 5 2417 | grep -x OK")
        wait("journalctl -u ap3 | grep 'AP-CSA-FINISHED freq=2417'")
        wait("journalctl -u owd | grep 'Channel switch event, frequency: 2417'")
        connected(3, "00:76:77:33:00:00", 2417)
        machine.succeed("ip netns exec ap3 iw dev vw3 info | grep 'channel 2 (2417 MHz)'")
        scan = machine.succeed("iw dev vw1 scan freq 2417 2462 flush")
        assert scan.count("BSS 00:76:77:33:00:00") == 1 and "freq: 2417" in scan, scan
        machine.fail("journalctl -u ap3 | grep AP-STA-DISCONNECTED")
        # Stop the AP during the next countdown.
        machine.succeed("hostapd_cli -i vw3 chan_switch 100 2437 | grep -x OK")
        machine.succeed("iwctl station vw1 disconnect", "systemctl stop ap3")

    for index, cipher in enumerate(("GCMP", "GCMP-256", "CCMP-256"), 4):
        with subtest(f"Negotiate WPA2 with {cipher} as the only pairwise cipher"):
            ssid = f"vwifi-{cipher}"
            start_ap(index, 11, ssid=ssid, pairwise=cipher)
            machine.succeed(f"hostapd_cli -i vw{index} get_config | grep -x 'rsn_pairwise_cipher={cipher}'")
            machine.succeed("iwctl station vw1 scan")
            wait(f"iwctl station vw1 get-networks | grep -w {ssid}")
            machine.succeed(f"timeout 20 iwctl --passphrase test-passphrase station vw1 connect {ssid}")
            connected(index, f"00:76:77:3{index}:00:00", 2462)
            machine.succeed("iwctl station vw1 disconnect", f"systemctl stop ap{index}")

    with subtest("Alternate both pairwise key slots with Extended Key ID"):
        start_ap(7, 6, ssid="vwifi-key-id", ieee80211w=2,
                 key_mgmt="WPA-PSK-SHA256", extra="extended_key_id=2")
        machine.succeed("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-key-id")
        machine.succeed("timeout 20 iwctl --passphrase test-passphrase station vw1 connect vwifi-key-id")
        connected(7, "00:76:77:37:00:00", 2437)
        wait("journalctl -u owd | grep 'using Extended key ID 1'")
        for n in range(1, 6):
            machine.succeed(f"hostapd_cli -i vw7 raw REKEY_PTK {sta_mac} | grep OK")
            wait(f"journalctl -u ap7 | grep -c 'EAPOL-4WAY-HS-COMPLETED {sta_mac}' | grep -x {n + 1}")
            wait(f"journalctl -u owd | grep 'using Extended key ID' | tail -1 | grep 'ID {(n + 1) % 2}'")
            connected(7, "00:76:77:37:00:00", 2437)
        machine.succeed("iwctl station vw1 disconnect", "systemctl stop ap7")

    with subtest("Remove and recreate a radio with a scan in progress"):
        machine.succeed("systemctl stop owd ap0", "rmmod vwifi")
        machine.succeed("insmod /etc/vwifi.ko station=0")
        control("add test-radio 02:00:00:00:00:21")
        machine.fail(f"echo 'add test-radio 02:00:00:00:00:22' > {ctl}")
        machine.succeed("ip link set vw0 up; iw dev vw0 scan trigger")
        control("del test-radio")
        control("add test-radio 02:00:00:00:00:21")

    with subtest("An IBSS peer is discovered only when its beacons arrive"):
        control("add ibss-peer 02:00:00:00:00:23")
        machine.succeed("ip link set vw0 up; iw dev vw1 set type ibss; ip link set vw1 up")
        machine.succeed("iw dev vw1 ibss join vwifi-ibss 2437")
        control("filter ibss-peer test-radio 0 -1")
        assert "02:00:00:00:00:23" not in machine.succeed("iw dev vw0 scan flush")
        control("filter ibss-peer test-radio 0 0")
        assert "02:00:00:00:00:23" in machine.succeed("iw dev vw0 scan flush")
        machine.succeed("iw dev vw1 ibss leave")
        control("del ibss-peer")

    with subtest("Report WPS Probe Response elements and live registrar updates"):
        control("add wps-ap 02:00:00:00:00:24")
        machine.succeed("""cat >/tmp/wps.conf <<EOF
interface=vw1
driver=nl80211
ctrl_interface=/run/hostapd
hw_mode=g
channel=1
ssid=vwifi-wps
wpa=2
wpa_passphrase=test-passphrase
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
eap_server=1
wps_state=2
config_methods=virtual_push_button
EOF""")
        machine.succeed("systemd-run --unit=wps hostapd /tmp/wps.conf")
        wait("journalctl -u wps | grep AP-ENABLED")
        scan = "iw dev vw0 scan freq 2412 flush"
        # cfg80211 prefers cached Probe Responses, so check beacons first.
        beacon = machine.succeed(f"{scan} passive")
        assert "WPS:" in beacon and "Response Type:" not in beacon, beacon
        control("filter test-radio wps-ap 0 -1")
        blocked = machine.succeed(scan)
        assert "WPS:" in blocked and "Response Type:" not in blocked, blocked
        control("filter test-radio wps-ap 0 0")
        probe = machine.succeed(scan)
        assert probe.count("WPS:") == 1 and "Response Type: 3 (AP)" in probe, probe
        assert "Selected Registrar: 0x1" not in probe, probe
        machine.succeed("hostapd_cli -i vw1 wps_pbc | grep OK")
        active = machine.succeed(scan)
        assert active.count("WPS:") == 1 and "Response Type: 3 (AP)" in active, active
        assert "Selected Registrar: 0x1" in active and "Device Password ID: 4 " in active, active
        machine.succeed("hostapd_cli -i vw1 wps_cancel | grep OK")
        cancelled = machine.succeed(scan)
        assert "Response Type: 3 (AP)" in cancelled and "Selected Registrar: 0x1" not in cancelled, cancelled
        machine.succeed("systemctl stop wps")
        control("del wps-ap")

    with subtest("Discover a hidden BSS only on its channel with a directed scan"):
        control("add test-ap 02:00:00:00:00:22")
        machine.succeed("""cat >/tmp/hidden.conf <<EOF
interface=vw1
driver=nl80211
hw_mode=g
channel=6
ssid=vwifi-hidden
ignore_broadcast_ssid=1
EOF""")
        machine.succeed("systemd-run --unit=hidden hostapd /tmp/hidden.conf")
        wait("journalctl -u hidden | grep AP-ENABLED")
        machine.succeed("ip link set vw0 up")
        assert "02:00:00:00:00:22" not in machine.succeed("iw dev vw0 scan freq 2412")
        control("filter test-ap test-radio 0 -1")
        probe = "iw dev vw0 scan freq 2437 flush ssid vwifi-hidden"
        assert "02:00:00:00:00:22" not in machine.succeed(probe)
        control("filter test-ap test-radio 0 0")
        # Only the downlink is needed for a beacon. Revealing the SSID
        # requires a probe request and a response.
        control("filter test-radio test-ap 0 -1")
        masked = machine.succeed(probe)
        assert "02:00:00:00:00:22" in masked and "vwifi-hidden" not in masked
        control("filter test-radio test-ap 0 0")
        masked = machine.succeed("iw dev vw0 scan freq 2437")
        assert "02:00:00:00:00:22" in masked and "vwifi-hidden" not in masked
        machine.succeed("iw dev vw0 scan freq 2437 ssid vwifi-hidden | grep 'SSID: vwifi-hidden'")

    with subtest("A cached BSS needs a two-way link for association"):
        for link in ("test-ap test-radio", "test-radio test-ap"):
            control(f"filter {link} 0 -1")
            machine.succeed("iw dev vw0 connect vwifi-hidden 2437 02:00:00:00:00:22")
            machine.fail("iw dev vw1 station get 02:00:00:00:00:21")
            machine.succeed("iw dev vw0 link | grep 'Not connected'")
            control(f"filter {link} 0 0")

    with subtest("Count each lost frame once during a local connection"):
        # The exchange stops at the first lost frame. No rule for a later
        # frame can be consumed until the next attempt reaches that step.
        for rule in ("test-radio test-ap b0", "test-ap test-radio b0",
                     "test-radio test-ap 00", "test-ap test-radio 10"):
            control(f"mgmt_filter {rule} 1")
        for _ in range(4):
            machine.succeed("iw dev vw0 connect vwifi-hidden 2437")
            machine.fail("iw dev vw1 station get 02:00:00:00:00:21")
            machine.succeed("iw dev vw0 link | grep 'Not connected'")
        # A body match requires a real frame. It must not block the retry.
        control("mgmt_filter test-radio test-ap b0 -1 0000")

    with subtest("An EtherType-specific drop allows association"):
        control("filter test-ap test-radio 0x0800 -1")
        # iw -w can subscribe too late to see an immediate CONNECT event.
        machine.succeed("iw dev vw0 connect vwifi-hidden 2437")
        wait("iw dev vw0 link | grep 'Connected to 02:00:00:00:00:22'")
        machine.fail(f"echo 'roam test-radio 02:00:00:00:00:22' > {ctl}")
        machine.succeed("iw dev vw0 disconnect")
        wait("iw dev vw0 link | grep 'Not connected'")
        machine.succeed("iw dev vw0 connect vwifi-hidden 2437")
        wait("iw dev vw0 link | grep 'Connected to 02:00:00:00:00:22'")
        control("del test-ap")
        machine.succeed("systemctl stop hidden")
        wait("iw dev vw0 link | grep 'Not connected'")
        assert "02:00:00:00:00:22" not in machine.succeed("iw dev vw0 scan")
        control("del test-radio")
        machine.succeed("rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
except Exception:
    print(machine.execute("journalctl -b -u owd -u ap0 -u ap2 -u ap3 -u wps -u hidden --no-pager; iw dev; dmesg | tail -60")[1])
    raise

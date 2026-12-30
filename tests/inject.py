def check_data_frame(source: str, protocol: str, payload: str) -> None:
    # A packet socket sees what a supplicant would receive. Use different
    # payloads so a lost frame cannot hide a failure to enforce a filter.
    header = frame_header("0802", sta_mac, ap0, source)
    frame = f"{header}aaaa03000000{protocol}{payload}"
    expected = sta_mac.replace(":", "") + source.replace(":", "") + protocol + payload
    machine.succeed(f"""/etc/p2p-python - <<'PY'
from pathlib import Path
import socket

control = Path("{ctl}")
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as rx:
    rx.bind(("vw1", 0x{protocol}))
    rx.settimeout(2)
    control.write_text("inject vw_phy1 2437 {frame}01")
    control.write_text("filter vw_phy0 vw_phy1 0x{protocol} -1")
    control.write_text("inject vw_phy1 2412 {frame}02")
    control.write_text("filter vw_phy0 vw_phy1 0x{protocol} 0")
    control.write_text("inject vw_phy1 2412 {frame}")
    received = rx.recv(2048).hex()
    assert received == "{expected}", received
PY""")


machine.succeed("insmod /etc/vwifi.ko station=0")
control(f"add vw_phy0 {ap0}")
control(f"add vw_phy1 {sta_mac} features=unprot_mlme")
station_path = station_object_path()
try:
    with subtest("Validate injected frames and signal levels"):
        action_frame = frame_header("d000", sta_mac, ap0, ap0) + "040902000001aabb"
        for invalid in ("d000", action_frame + "0", action_frame + "gg",
                        action_frame + " signal=0", action_frame + " signal=-128",
                        action_frame + " signal=-51 signal=-52", action_frame + " unknown=-30"):
            error = machine.fail(f"bash -c 'echo inject vw_phy1 2412 {invalid} > {ctl}' 2>&1")
            assert "Invalid argument" in error, error

    with subtest("Deliver a delayed Action frame to a registered receiver"):
        machine.succeed("ip link set vw1 up",
                        "systemd-run --unit=inject-rx iw dev vw1 mgmt dump "
                        "frame d0 04:09:02:00:00:01 count 1",
                        """cat >/tmp/inject-open.conf <<EOF
interface=vw0
driver=nl80211
hw_mode=g
channel=1
ssid=vwifi-plain
EOF""", "systemd-run --unit=inject-open hostapd /tmp/inject-open.conf")
        wait("journalctl -u inject-open | grep AP-ENABLED")
        machine.succeed("iw dev vw1 connect vwifi-plain 2412")
        wait(f"iw dev vw1 link | grep 'Connected to {ap0}'")
        control("mgmt_filter vw_phy0 vw_phy1 d0 1 040902000001 delay=100")
        control(f"inject vw_phy1 2412 {action_frame} signal=-63")
        wait("journalctl -u inject-rx | grep '04 09 02 00 00 01 aa bb'")
        machine.succeed("journalctl -u inject-rx | grep 'rssi -63 dBm'",
                        f"grep -Fx 'mgmt_filter vw_phy0 vw_phy1 d0 0 24 040902000001 action=pass delay=100' {ctl}")

    with subtest("Deliver the Ethernet source in address 3 on an open link"):
        check_data_frame("02:00:00:00:00:ab", "88b5", "01020304" * 64)

    with subtest("Receive disassociation and deauthentication on an open link"):
        for subtype, reason in (("a0", "0700"), ("c0", "0600")):
            disconnect_frame = frame_header(subtype + "00", sta_mac, ap0, ap0) + reason
            control(f"mgmt_filter vw_phy0 vw_phy1 {subtype} 1 {reason}")
            control(f"inject vw_phy1 2437 {disconnect_frame}")
            machine.succeed(f"grep -Fx 'mgmt_filter vw_phy0 vw_phy1 {subtype} 1 24 {reason} action=drop' {ctl}")
            control(f"inject vw_phy1 2412 {disconnect_frame}")
            machine.succeed(f"grep -Fx 'mgmt_filter vw_phy0 vw_phy1 {subtype} 0 24 {reason} action=drop' {ctl}",
                            f"iw dev vw1 link | grep 'Connected to {ap0}'")
            control(f"inject vw_phy1 2412 {disconnect_frame}")
            wait("iw dev vw1 link | grep 'Not connected'")
            if subtype == "a0":
                machine.succeed("iw dev vw1 connect vwifi-plain 2412")
                wait(f"iw dev vw1 link | grep 'Connected to {ap0}'")
        machine.succeed("systemctl stop inject-open")

    with subtest("Receive EAP-Failure after installing the pairwise key"):
        machine.succeed("ip netns add inject0", "iw phy vw_phy0 set netns name inject0")
        start_ap(0, 1, prefix="inject", ssid="vwifi-inject", ieee80211w=2,
                 key_mgmt="WPA-PSK-SHA256")
        machine.succeed("systemctl start owd")
        wait("iwctl station vw1 show")
        wait("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep -w vwifi-inject")
        machine.succeed("timeout 20 iwctl --passphrase test-passphrase station vw1 connect vwifi-inject",
                        "ip addr add 192.0.2.10/24 dev vw1")
        connected(0, ap0, 2412)
        machine.succeed(f"hostapd_cli -i vw0 sta {sta_mac} | grep -F '[MFP]'")
        check_data_frame(ap0, "888e", "0100000404000004")
        connected(0, ap0, 2412)

    with subtest("Report unprotected disconnects and complete both SA Queries"):
        for count, (subtype, reason) in enumerate((("a0", "0700"), ("c0", "0600")), 1):
            control("mgmt_filter vw_phy1 vw_phy0 d0 1 0800 action=pass")
            control("mgmt_filter vw_phy0 vw_phy1 d0 1 0801 action=pass")
            disconnect_frame = frame_header(subtype + "00", sta_mac, ap0, ap0) + reason
            control(f"inject vw_phy1 2412 {disconnect_frame}")
            wait(f"journalctl -u owd -I | grep -c 'SA Query response from connected BSS' | grep -x {count}")
            machine.succeed(f"grep -Fx 'mgmt_filter vw_phy1 vw_phy0 d0 0 24 0800 action=pass' {ctl}",
                            f"grep -Fx 'mgmt_filter vw_phy0 vw_phy1 d0 0 24 0801 action=pass' {ctl}")
            connected(0, ap0, 2412)
        machine.succeed("systemctl stop owd inject0", "ip netns del inject0", "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
except Exception:
    print(machine.execute("journalctl -b -u owd -u inject0 -u inject-rx -u inject-open; "
                          "iw dev; iw dev vw1 link; dmesg | tail -60")[1])
    raise

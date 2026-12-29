machine.succeed("insmod /etc/vwifi.ko station=2", "ip link set vw1 up")
try:
    with subtest("Delay Action frames without delaying or duplicating TX status"):
        machine.succeed("systemd-run --unit=delay-tx wpa_supplicant -d -Dnl80211 "
                        "-i vw0 -C /run/wpa_supplicant")
        wait("wpa_cli -i vw0 ping | grep PONG")
        machine.succeed("systemd-run --unit=delay-rx iw dev vw1 mgmt dump "
                        "frame d0 04:09:02:00:00:01 count 3")
        mac = machine.succeed("cat /sys/class/net/vw1/address").strip()
        action = (f"wpa_cli -i vw0 raw MGMT_TX {mac} ff:ff:ff:ff:ff:ff "
                  "freq=2412 wait_time=0 action=040902000001")
        control("mgmt_filter vw_phy0 vw_phy1 d0 2 24 040902000001 delay=1200")
        machine.succeed("iw dev vw1 roc start 2412 5000")
        for i in (1, 2, 3):
            machine.succeed(f"{action}{i:02x} | grep OK")
        wait("journalctl -u delay-rx | grep '04 09 02 00 00 01 02'")
        rx = machine.succeed("journalctl -u delay-rx -o cat")
        # The third frame overtakes both delayed frames. The first two
        # must still arrive in transmit order.
        order = [rx.index(f"04 09 02 00 00 01 {i:02x}") for i in (3, 1, 2)]
        assert order == sorted(order), rx
        check_tx_status(machine.succeed("journalctl -u delay-tx -o cat"), [1, 1, 1])
        control("mgmt_filter vw_phy0 vw_phy1 d0 1 delay=60000")
        machine.succeed(f"{action}04 | grep OK")
        wait("journalctl -u delay-tx | grep -c 'Frame TX status event' | grep -x 4")
        # The receiver goes away while a frame is still queued.
        control("del vw_phy1")
        machine.succeed("systemctl stop delay-tx", "rmmod vwifi")

    with subtest("Deauthenticate while an Association Request is delayed"):
        machine.succeed("insmod /etc/vwifi.ko station=2", "ip link set vw1 up",
                        """cat >/tmp/delay-ap.conf <<EOF
interface=vw0
driver=nl80211
ctrl_interface=/run/hostapd
hw_mode=g
channel=1
ssid=vwifi-delay
EOF""", "systemd-run --unit=delay-ap hostapd /tmp/delay-ap.conf")
        wait("journalctl -u delay-ap | grep AP-ENABLED")
        mac = machine.succeed("cat /sys/class/net/vw1/address").strip()
        connect = "iw dev vw1 connect vwifi-delay 2412"
        kick = f"iw dev vw0 station del {mac} subtype 12 reason-code 4"
        control("mgmt_filter vw_phy1 vw_phy0 00 2 delay=1000")
        machine.succeed(connect, "iw dev vw1 link | grep 'Not connected'", kick)
        machine.succeed(connect, "iw dev vw1 link | grep 'Not connected'")
        wait(f"iw dev vw1 link | grep 'Connected to {ap0}'")
        control("mgmt_filter vw_phy0 vw_phy1 c0 1 delay=1000")
        machine.succeed(kick, f"iw dev vw1 link | grep 'Connected to {ap0}'")
        wait("iw dev vw1 link | grep 'Not connected'")
        machine.succeed("systemctl stop delay-ap", "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
except Exception:
    print(machine.execute("journalctl -b -u delay-tx -u delay-rx -u delay-ap; "
                          "iw dev; dmesg | tail -60")[1])
    raise

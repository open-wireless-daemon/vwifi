with subtest("Receive home-channel Action frames while off channel"):
    machine.succeed("insmod /etc/vwifi.ko station=0")
    control(f"add vw_phy0 {ap0}")
    control(f"add vw_phy1 {sta_mac}")
    control(f"add vw_phy2 {ap2} features=home_rx")
    control("add vw_phy3 02:00:00:00:00:13")
    try:
        machine.succeed("""cat >/tmp/home-ap.conf <<EOF
interface=vw0
driver=nl80211
hw_mode=g
channel=1
ssid=vwifi-home
EOF""", "systemd-run --unit=home-ap hostapd /tmp/home-ap.conf",
                        """cat >/tmp/home-sta.conf <<EOF
ctrl_interface=/run/wpa_supplicant
p2p_disabled=1
network={
    ssid="vwifi-home"
    key_mgmt=NONE
    scan_freq=2412
}
EOF""")
        wait("journalctl -u home-ap | grep AP-ENABLED")
        for index in (1, 2):
            machine.succeed(f"systemd-run --unit=home-sta{index} wpa_supplicant -d "
                            f"-Dnl80211 -i vw{index} -c /tmp/home-sta.conf")
            wait(f"iw dev vw{index} link | grep 'Connected to {ap0}'")
        machine.succeed("systemd-run --unit=home-rx iw dev vw2 mgmt dump "
                        "frame d0 04:09:02:00:00:01 count 4",
                        "systemd-run --unit=home-tx wpa_supplicant -d -Dnl80211 "
                        "-i vw3 -C /run/wpa_supplicant")
        wait("wpa_cli -i vw3 ping | grep PONG")

        def home_frame(dst: str, freq: int) -> str:
            return (f"wpa_cli -i vw3 raw MGMT_TX {dst} ff:ff:ff:ff:ff:ff "
                    f"freq={freq} wait_time=0 action=04090200000101 | grep OK")

        # Probe the temporary channel last to catch premature expiry.
        burst = " && ".join([home_frame(sta_mac, 2412), home_frame(ap2, 2412),
                             home_frame(ap2, 2462), home_frame(sta_mac, 2437),
                             home_frame(ap2, 2437)])
        stations = "journalctl -u home-sta1 -u home-sta2"
        machine.succeed(" && ".join(
            f"wpa_cli -i vw{i} raw MGMT_TX ff:ff:ff:ff:ff:ff ff:ff:ff:ff:ff:ff "
            "freq=2437 wait_time=5000 action=04090200000200 | grep OK" for i in (1, 2)))
        wait(f"{stations} | grep -c 'MGMT-TX-STATUS freq=2437' | grep -x 2")
        machine.succeed(burst)
        wait(f"{stations} | grep -c 'TX frame wait expired for cookie' | grep -x 2")
        # The default station returns to the AP's channel between dwells.
        machine.succeed(home_frame(sta_mac, 2412))
        wait("journalctl -u home-tx | grep -c 'Frame TX status event' | grep -x 6")
        machine.succeed("iw dev vw1 roc start 2437 5000 && iw dev vw2 roc start 2437 5000 && " + burst)
        wait("journalctl -u home-tx | grep -c 'Frame TX status event' | grep -x 11")
        dwell_acks = [0, 1, 0, 1, 1]
        check_tx_status(machine.succeed("journalctl -u home-tx -o cat"), dwell_acks + [1] + dwell_acks)
        for freq in (2412, 2437):
            wait(f"journalctl -u home-rx | grep -c 'freq {freq} MHz' | grep -x 2")
        machine.succeed("systemctl stop home-tx home-sta1 home-sta2 home-ap", "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
    except Exception:
        print(machine.execute("journalctl -b -u home-tx -u home-rx -u home-sta1 -u home-sta2 "
                              "-u home-ap; iw dev; dmesg | tail -40")[1])
        raise

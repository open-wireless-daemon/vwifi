machine.succeed("insmod /etc/vwifi.ko station=3",
                f"ip link set vw1 address {sta_mac} up", "ip link set vw2 up")
try:
    with subtest("Filter the same Action frame separately on two frequencies"):
        for invalid in ("freq=", "freq=0", "freq=-1", "freq=65536",
                        "freq=2417 freq=2437"):
            error = machine.fail(f"bash -c 'echo mgmt_filter vw_phy0 vw_phy1 d0 1 "
                                 f"{invalid} > {ctl}' 2>&1")
            assert "Invalid argument" in error, error

        machine.succeed("systemd-run --unit=freq-tx wpa_supplicant -d -Dnl80211 "
                        "-i vw0 -C /run/wpa_supplicant")
        wait("wpa_cli -i vw0 ping | grep PONG")
        rule = "mgmt_filter * * d0"
        body = "040902000001"
        control(f"{rule} 1 {body}")
        control(f"{rule} 2 {body} freq=2417")
        control(f"{rule} 3 {body} action=pass freq=2437")
        # Both receivers are listening. The first frame must skip the
        # newer rule on the other frequency without consuming its count.
        tx = "wpa_cli -i vw0 raw MGMT_TX"
        machine.succeed("iw dev vw1 roc start 2417 5000",
                        "iw dev vw2 roc start 2437 5000",
                        f"{tx} {sta_mac} ff:ff:ff:ff:ff:ff freq=2417 wait_time=0 action={body}01 | grep OK",
                        f"{tx} {ap2} ff:ff:ff:ff:ff:ff freq=2437 wait_time=0 action={body}02 | grep OK")
        wait("journalctl -u freq-tx | grep -c 'Frame TX status event' | grep -x 2")
        check_tx_status(machine.succeed("journalctl -u freq-tx -o cat"), [0, 1])

        inject = f"inject vw_phy2 2437 {frame_header('d000', ap2, ap0, ap0)}{body}03"
        control(inject)
        dump = machine.succeed(f"cat {ctl}").splitlines()
        assert f"{rule} 1 24 {body} freq=2417 action=drop" in dump, dump
        assert f"{rule} 1 24 {body} freq=2437 action=pass" in dump, dump
        assert f"{rule} 1 24 {body} action=drop" in dump, dump

        # Removing one frequency exposes the older all-channel rule.
        control(f"{rule} 0 {body} freq=2437")
        control(inject)
        dump = machine.succeed(f"cat {ctl}")
        assert "freq=2437" not in dump, dump
        assert f"{rule} 1 24 {body} freq=2417 action=drop" in dump, dump
        assert f"{rule} 0 24 {body} action=drop" in dump, dump
        machine.succeed("systemctl stop freq-tx", "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
except Exception:
    print(machine.execute(f"cat {ctl}; journalctl -u freq-tx; iw dev; dmesg | tail -40")[1])
    raise

machine.succeed("insmod /etc/vwifi.ko station=3", "ip link set vw1 up", "ip link set vw2 up")
try:
    with subtest("Delay management TX status independently of reception and the response wait"):
        machine.succeed("systemd-run --unit=status-rx iw dev vw1 mgmt dump "
                        "frame d0 04:09:02:00:00:01 count 3",
                        "systemd-run --unit=status-tx wpa_supplicant -dd -Dnl80211 "
                        "-i vw0 -C /run/wpa_supplicant")
        wait("wpa_cli -i vw0 ping | grep PONG")
        mac = machine.succeed("cat /sys/class/net/vw1/address").strip()
        broadcast = "ff:ff:ff:ff:ff:ff"

        def send_status_frame(tag: int, dst: str, freq: int = 2412, dwell: int = 0) -> str:
            return (f"wpa_cli -i vw0 raw MGMT_TX {dst} {broadcast} "
                    f"freq={freq} wait_time={dwell} action=040902000001{tag:02x} | grep OK")

        control("mgmt_filter vw_phy0 vw_phy1 d0 1 30 01 status_delay=2400")
        # A broadcast has one TX status, even with two matching receivers.
        control("mgmt_filter vw_phy0 vw_phy1 d0 1 30 02 status_delay=1600")
        control("mgmt_filter vw_phy0 vw_phy2 d0 1 30 02 status_delay=100")
        control("mgmt_filter vw_phy0 vw_phy1 d0 1 30 03 delay=400 status_delay=900 action=drop_ack")
        control("mgmt_filter vw_phy0 vw_phy2 d0 1 30 06 status_delay=60000")
        machine.succeed("iw dev vw1 roc start 2412 5000", "iw dev vw2 roc start 2412 5000")
        # Injection has no TX status and must leave the first rule armed.
        header = frame_header("d000", mac, ap0, broadcast)
        control(f"inject vw_phy1 2412 {header}04090200000201")
        machine.succeed(f"grep -Fx 'mgmt_filter vw_phy0 vw_phy1 d0 1 30 01 action=pass status_delay=2400' {ctl}")

        # Only frame 3 has an RX delay. Frame 5 must be able to leave on
        # another channel as soon as the broadcast's 150 ms wait expires.
        machine.succeed(" && ".join([send_status_frame(1, mac),
                                    send_status_frame(2, broadcast, dwell=150),
                                    send_status_frame(3, mac), send_status_frame(4, mac),
                                    send_status_frame(5, mac, freq=2437),
                                    send_status_frame(6, ap2)]))
        wait("journalctl -u status-rx | grep '04 09 02 00 00 01 03'")
        rx = machine.succeed("journalctl -u status-rx -o cat")
        order = [rx.index(f"04 09 02 00 00 01 {tag:02x}") for tag in (1, 4, 3)]
        assert order == sorted(order), rx
        wait("journalctl -u status-tx | grep -c 'Frame TX status event' | grep -x 5")
        tx = machine.succeed("journalctl -u status-tx -o cat")
        check_tx_status(tx, [1, 0, 0, 0, 1])
        sent = re.findall(r"Frame TX command accepted; cookie (0x[0-9a-f]+)", tx)
        reported = re.findall(r"Frame TX status event .* cookie=(0x[0-9a-f]+)", tx)
        assert len(sent) == 6 and reported == [sent[i - 1] for i in (4, 5, 3, 2, 1)], tx
        # Remove the sender while the last status is still pending.
        machine.succeed(f"grep -Fx 'mgmt_filter vw_phy0 vw_phy2 d0 0 30 06 action=pass status_delay=60000' {ctl}",
                        "systemctl stop status-tx", "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
except Exception:
    print(machine.execute("journalctl -b -u status-tx -u status-rx; iw dev; dmesg | tail -40")[1])
    raise

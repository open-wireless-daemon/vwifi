import re


def check_tx_status(events: str, expected: list[int]) -> None:
    # Check raw events before wpa_supplicant filters out stale TX cookies.
    statuses = re.findall(r"Frame TX status event .* cookie=(0x[0-9a-f]+) ack=(\d)", events)
    assert [int(ack) for cookie, ack in statuses] == expected, events
    assert len({cookie for cookie, ack in statuses}) == len(expected), events


# Exercise the real userspace MLME clients with firmware roaming disabled.
machine.succeed("insmod /etc/vwifi.ko station=3", "systemd-run --unit=mgmt-events iw event")
try:
    with subtest("Hostapd directs OWD to another BSS over an Action frame"):
        for index, channel in [(0, 1), (2, 6)]:
            machine.succeed(f"""cat >/tmp/btm{index}.conf <<EOF
interface=vw{index}
driver=nl80211
ctrl_interface=/run/hostapd
hw_mode=g
channel={channel}
ssid=vwifi-btm
bss_transition=1
EOF""")
            machine.succeed(f"systemd-run --unit=btm{index} hostapd /tmp/btm{index}.conf")
            wait(f"journalctl -u btm{index} | grep AP-ENABLED")
        control("signal vw_phy1 vw_phy0 -35")
        control("signal vw_phy1 vw_phy2 -55")
        machine.succeed("systemctl start owd")
        wait("iwctl station vw1 show")
        machine.succeed("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-btm")
        machine.succeed("timeout 20 iwctl station vw1 connect vwifi-btm")
        wait(f"iw dev vw1 link | grep 'Connected to {ap0}'")
        client_mac = machine.succeed("cat /sys/class/net/vw1/address").strip()
        wait(f"hostapd_cli -i vw0 sta {client_mac} | grep AUTHORIZED")
        transition = (f"hostapd_cli -i vw0 bss_tm_req {client_mac} "
                      f"disassoc_imminent=1 pref=1 neighbor={ap2},143,81,6,6 | grep OK")
        # The WNM category and BSS Transition Management Request action
        # are the first two bytes after the management header.
        control("mgmt_filter vw_phy0 vw_phy1 d0 1 24 0a07")
        machine.succeed(transition)
        wait("journalctl -u mgmt-events | grep 'vw0 .*mgmt TX status .*: no ack'")
        machine.fail("journalctl -u owd -I | grep 'BSS transition received from AP'")
        machine.succeed(f"iw dev vw1 link | grep 'Connected to {ap0}'")
        machine.succeed(f"grep -Fx 'mgmt_filter vw_phy0 vw_phy1 d0 0 24 0a07 action=drop' {ctl}")
        control("mgmt_filter vw_phy0 vw_phy1 d0 2 0a07 action=pass")
        machine.succeed(transition)
        wait("journalctl -u mgmt-events | grep 'vw0 .*mgmt TX status .*: acked'")
        wait(f"journalctl -u owd -I | grep 'BSS transition received from AP: {ap0}'")
        machine.succeed(f"grep -Fx 'mgmt_filter vw_phy0 vw_phy1 d0 1 24 0a07 action=pass' {ctl}")
        wait(f"iw dev vw1 link | grep 'Connected to {ap2}'")
        wait("iwctl station vw1 show | grep -E 'State +connected'")
        wait(f"hostapd_cli -i vw2 sta {client_mac} | grep AUTHORIZED")
        machine.fail(f"iw dev vw0 station get {client_mac}")
        machine.succeed("systemctl stop owd btm0 btm2", "rmmod vwifi")

    with subtest("An idle station receives a Public Action frame only on its temporary channel"):
        machine.succeed("insmod /etc/vwifi.ko station=2", "ip link set vw1 up")
        # Force wpa_supplicant to request and cancel a separate stay on the
        # channel instead of using the driver's off-channel TX wait.
        machine.succeed("systemd-run --unit=mgmt-tx wpa_supplicant -d -Dnl80211 "
                        "-i vw0 -C /run/wpa_supplicant -p no_offchannel_tx=1")
        wait("wpa_cli -i vw0 ping | grep PONG")
        machine.succeed("systemd-run --unit=mgmt-rx iw dev vw1 mgmt dump "
                        "frame d0 04:09:02:00:00:01 count 1")
        machine.succeed("iw dev vw1 roc start 2437 150")
        wait("journalctl -u mgmt-events | grep 'vw1 .*remain on freq 2437 (150ms,'")
        wait("journalctl -u mgmt-events | grep 'vw1 .*done with remain on freq 2437'")
        rx_mac = machine.succeed("cat /sys/class/net/vw1/address").strip()
        send_action = f"wpa_cli -i vw0 raw MGMT_TX {rx_mac} ff:ff:ff:ff:ff:ff"
        machine.succeed("iw dev vw1 roc start 2412 5000",
                        f"{send_action} freq=2412 wait_time=5000 action=040902000001aabb | grep OK")
        wait("journalctl -u mgmt-tx | grep 'MGMT-TX-STATUS freq=2412 .*result=SUCCESS'")
        machine.succeed("wpa_cli -i vw0 raw MGMT_TX_DONE | grep OK")
        wait("journalctl -u mgmt-tx | grep 'Cancel remain-on-channel with cookie'")
        wait("journalctl -u mgmt-tx | grep 'Remain-on-channel event (cancel=1 freq=2412 .*match'")
        wait("journalctl -u mgmt-rx | grep 'freq 2412 MHz'")
        wait("journalctl -u mgmt-rx | grep '04 09 02 00 00 01 aa bb'")
        machine.succeed(f"{send_action} freq=2462 wait_time=150 action=040902000001ccdd | grep OK")
        wait("journalctl -u mgmt-tx | grep 'MGMT-TX-STATUS freq=2462 .*result=NO_ACK'")
        machine.succeed("systemctl stop mgmt-tx mgmt-events", "rmmod vwifi")

    with subtest("Queue an Action frame during a response wait on another channel"):
        machine.succeed("insmod /etc/vwifi.ko station=2", "ip link set vw1 up",
                        "systemd-run --unit=mgmt-queue wpa_supplicant -d -Dnl80211 "
                        "-i vw0 -C /run/wpa_supplicant")
        wait("wpa_cli -i vw0 ping | grep PONG")
        rx_mac = machine.succeed("cat /sys/class/net/vw1/address").strip()
        send_action = f"wpa_cli -i vw0 raw MGMT_TX {rx_mac} ff:ff:ff:ff:ff:ff"
        # As in P2P negotiation the peer only starts listening after the
        # second frame has been queued. Only the second frame can be ACKed.
        machine.succeed(f"{send_action} freq=2462 wait_time=1000 action=040902000001eeff | grep OK",
                        f"{send_action} freq=2437 wait_time=150 action=0409020000010011 | grep OK",
                        "iw dev vw1 roc start 2437 5000")
        wait("journalctl -u mgmt-queue | grep 'MGMT-TX-STATUS freq=2437 .*result=SUCCESS'")
        events = machine.succeed("journalctl -u mgmt-queue -o cat")
        check_tx_status(events, [0, 1])
        assert (events.index("Send action frame: freq=2437") <
                events.index("TX frame wait expired for cookie") <
                events.index("MGMT-TX-STATUS freq=2437")), events
        machine.succeed("systemctl stop mgmt-queue", "rmmod vwifi")

    with subtest("Filter an Action frame and its ACK independently"):
        machine.succeed("insmod /etc/vwifi.ko station=2", "ip link set vw1 up",
                        "systemd-run --unit=ack-rx iw dev vw1 mgmt dump "
                        "frame d0 04:09:02:00:00:01 count 2",
                        "systemd-run --unit=ack-tx wpa_supplicant -d -Dnl80211 "
                        "-i vw0 -C /run/wpa_supplicant")
        wait("wpa_cli -i vw0 ping | grep PONG")
        rx_mac = machine.succeed("cat /sys/class/net/vw1/address").strip()
        send = (f"wpa_cli -i vw0 raw MGMT_TX {rx_mac} ff:ff:ff:ff:ff:ff "
                "freq=2412 wait_time=0 action=040902000001")
        control("mgmt_filter vw_phy0 vw_phy1 d0 1 30 01 action=ack_only")
        control("mgmt_filter vw_phy0 vw_phy1 d0 1 30 02 action=drop_ack")
        machine.succeed("iw dev vw1 roc start 2412 5000",
                        f"{send}01 | grep OK", f"{send}02 | grep OK", f"{send}03 | grep OK")
        wait("journalctl -u ack-rx | grep '04 09 02 00 00 01 03'")
        machine.succeed("journalctl -u ack-rx | grep '04 09 02 00 00 01 02'")
        machine.fail("journalctl -u ack-rx | grep '04 09 02 00 00 01 01'")
        wait("journalctl -u ack-tx | grep -c 'Frame TX status event' | grep -x 3")
        check_tx_status(machine.succeed("journalctl -u ack-tx -o cat"), [1, 0, 1])
        for byte, action in (("01", "ack_only"), ("02", "drop_ack")):
            machine.succeed(f"grep -Fx 'mgmt_filter vw_phy0 vw_phy1 d0 0 30 {byte} action={action}' {ctl}")
        machine.succeed("systemctl stop ack-tx", "rmmod vwifi")

    with subtest("Receive replies during an off-channel Action frame wait"):
        machine.succeed("insmod /etc/vwifi.ko station=2")
        for index, unit in enumerate(["mgmt-wait", "mgmt-reply"]):
            machine.succeed(f"systemd-run --unit={unit} wpa_supplicant -d -Dnl80211 "
                            f"-i vw{index} -C /run/wpa_supplicant")
            wait(f"wpa_cli -i vw{index} ping | grep PONG")
        machine.succeed("systemd-run --unit=mgmt-listen iw dev vw0 mgmt dump "
                        "frame d0 04:09:02:00:00:01 count 2")
        rx_mac = machine.succeed("cat /sys/class/net/vw0/address").strip()

        def send_action_reply(number: int) -> None:
            machine.succeed(f"wpa_cli -i vw1 raw MGMT_TX {rx_mac} ff:ff:ff:ff:ff:ff "
                            f"freq=2417 wait_time=0 action=040902000001{number:02x} | grep OK")
            wait(f"journalctl -u mgmt-reply | grep -c 'Frame TX status event' | grep -x {number}")

        send_action_reply(1)
        # Like a DPP chirp, the broadcast is never ACKed. Its TX wait
        # keeps the station listening for replies without an explicit ROC.
        machine.succeed("wpa_cli -i vw0 raw MGMT_TX ff:ff:ff:ff:ff:ff ff:ff:ff:ff:ff:ff "
                        "freq=2417 wait_time=5000 action=04090200000100 | grep OK")
        wait("journalctl -u mgmt-wait | grep 'MGMT-TX-STATUS freq=2417 .*result=NO_ACK'")
        control("mgmt_filter vw_phy1 vw_phy0 d0 1 24 040902000001")
        send_action_reply(2)
        # Lose only the ACK. Both this frame and the retry must arrive.
        control("filter vw_phy0 vw_phy1 0 -1")
        send_action_reply(3)
        control("filter vw_phy0 vw_phy1 0 0")
        send_action_reply(4)
        wait("journalctl -u mgmt-listen | grep '04 09 02 00 00 01 03'")
        wait("journalctl -u mgmt-listen | grep '04 09 02 00 00 01 04'")
        wait("journalctl -u mgmt-wait | grep 'TX frame wait expired for cookie'")
        send_action_reply(5)
        check_tx_status(machine.succeed("journalctl -u mgmt-wait -o cat"), [0])
        check_tx_status(machine.succeed("journalctl -u mgmt-reply -o cat"), [0, 0, 0, 1, 0])
        machine.succeed("systemctl stop mgmt-wait mgmt-reply", "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
except Exception:
    print(machine.execute("journalctl -b -u owd -u btm0 -u btm2 -u mgmt-events "
                          "-u mgmt-tx -u mgmt-rx -u mgmt-queue -u mgmt-wait -u mgmt-reply "
                          "-u mgmt-listen -u ack-rx -u ack-tx --no-pager; iw dev; dmesg | tail -60")[1])
    raise

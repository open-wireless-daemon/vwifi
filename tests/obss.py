with subtest("Hostapd receives neighboring beacons with userspace AP MLME"):
    machine.succeed("insmod /etc/vwifi.ko station=0")
    control(f"add obss0 {ap0} features=ap_mlme")
    control(f"add obss1 {ap2}")
    try:
        for name in ("obss0", "obss1"):
            machine.succeed(f"ip netns add {name}", f"iw phy {name} set netns name {name}")
        start_ap(0, 1, prefix="obss", extra="ieee80211n=1")
        machine.succeed("hostapd_cli -i vw0 raw LOG_LEVEL DEBUG | grep OK")
        # A non-HT neighbor causes hostapd to enable protection on this BSS.
        start_ap(1, 1, prefix="obss")
        wait(f"journalctl -u obss0 | grep -F 'OLBC HT AP detected: {ap2} (channel 1)'")
        machine.succeed("systemctl stop obss0 obss1", "ip netns del obss0",
                        "ip netns del obss1", "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
    except Exception:
        print(machine.execute("journalctl -u obss0 -u obss1; dmesg | tail -40")[1])
        raise

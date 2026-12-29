machine.succeed("insmod /etc/vwifi.ko station=1")
try:
    with subtest("Recreate a primary interface alongside a P2P group"):
        driver = machine.succeed("readlink /sys/class/ieee80211/vw_phy0/device/driver")
        assert driver.strip().endswith("/vwifi"), driver
        add = "iw phy vw_phy0 interface add"
        machine.fail(f"{add} duplicate type managed")
        machine.succeed(f"{add} group0 type __p2pcl", "ip link set group0 up",
                        "iw dev vw0 del", "iw dev group0 info | grep 'type P2P-client'")
        for mode, kind in (("managed", "managed"), ("ibss", "IBSS"), ("__ap", "AP")):
            machine.succeed(f"{add} main0 type {mode}",
                            f"iw dev main0 info | grep 'type {kind}'",
                            f"iw dev main0 info | grep -F 'addr {ap0}'",
                            "iw dev main0 del")
        machine.succeed("iw dev group0 del", f"{add} main0 type managed addr {sta_mac}",
                        f"iw dev main0 info | grep -F 'addr {sta_mac}'")

    with subtest("OWD replaces an AP with a station on restart"):
        # With no -i filter OWD manages the interfaces itself. The station
        # it creates is named using the wiphy index, not the module index.
        index = machine.succeed("cat /sys/class/ieee80211/vw_phy0/index").strip()
        managed = f"wlan{index}"
        machine.succeed("systemctl start owd-managed")
        wait(f"iwctl station {managed} show")
        machine.fail("ip link show main0")
        machine.succeed(f"iwctl device {managed} set-property Mode ap")
        wait(f"iwctl ap {managed} show")
        machine.succeed(f"iwctl ap {managed} start vwifi-managed test-passphrase",
                        f"iw dev {managed} info | grep 'type AP'",
                        "systemctl stop owd-managed")
        wait(f"test ! -e /sys/class/net/{managed}")
        machine.succeed("systemctl start owd-managed")
        wait(f"iwctl station {managed} show")
        machine.succeed(f"iw dev {managed} info | grep 'type managed'",
                        f"iw dev {managed} info | grep -F 'addr {ap0}'",
                        "systemctl stop owd-managed")
        wait(f"test ! -e /sys/class/net/{managed}")
        control("del vw_phy0")
        machine.succeed("rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
except Exception:
    print(machine.execute("journalctl -b -u owd-managed; iw dev; dmesg | tail -60")[1])
    raise

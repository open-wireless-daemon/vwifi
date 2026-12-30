# Different channels expose scan leakage even though both groups use
# the same SSID, BSSID and station MAC address.
groups = [("red", 1, 2412, "192.0.2"), ("blue", 6, 2437, "198.51.100")]
group_bssid = "02:00:00:00:01:01"
group_sta = "02:00:00:00:01:02"


def ns_command(ns: str, command: str) -> str:
    # Enter only the network namespace so debugfs stays mounted.
    return f"nsenter --net=/run/netns/{ns} bash -c 'set -f; echo {command} > {ctl}'"


def name_interface(ns: str, name: str) -> None:
    # The kernel can rename a netdevice when it changes namespaces.
    dev = machine.succeed(f"ip netns exec {ns} iw dev | awk '/Interface/ {{print $2}}'")
    machine.succeed(f"ip -n {ns} link set dev {dev.strip()} name {name}")


machine.succeed("insmod /etc/vwifi.ko station=0 fw_roam=1")
with subtest("Restrict modes and ciphers on individual radios"):
    machine.succeed("ip netns add caps")
    add = "add limited 02:00:00:00:02:01"
    for invalid in ("iftype_disable=unknown", "iftype_disable=ap,station,adhoc",
                    "cipher_disable=", "cipher_disable=ccmp,",
                    "cipher_disable=bad", "cipher_disable=tkip cipher_disable=ccmp",
                    "features=", "features=unknown", "features=fw_roam,",
                    "features=fw_roam features=fw_roam"):
        error = machine.fail(ns_command("caps", f"{add} {invalid}") + " 2>&1")
        assert "Invalid argument" in error, error

    machine.succeed(ns_command("caps", f"{add} iftype_disable=ap,adhoc,p2p_go "
                               "cipher_disable=ccmp,bip_cmac,gcmp,gcmp_256,ccmp_256,"
                               "bip_gmac,bip_gmac_256,bip_cmac_256"))
    name_interface("caps", "client")
    machine.fail("ip netns exec caps iw dev client set type ibss")
    limited = machine.succeed("ip netns exec caps iw phy limited info")
    assert not any(line.strip() == "* AP" for line in limited.splitlines())
    assert "TKIP (00-0f-ac:2)" in limited
    assert "BEACON_PROTECTION" not in limited
    assert "AP_PMKSA_CACHING" not in limited
    assert "Device supports roaming" not in limited

    machine.succeed(ns_command("caps", "add full 02:00:00:00:02:02 features=fw_roam"))
    full = machine.succeed("ip netns exec caps iw phy full info")
    assert any(line.strip() == "* AP" for line in full.splitlines())
    assert "BEACON_PROTECTION" in full
    assert "AP_PMKSA_CACHING" in full
    assert "Device supports roaming" in full
    for radio, expected in (("limited", "Operation not supported"),
                            ("full", "Transport endpoint is not connected")):
        error = machine.fail(ns_command("caps", f"roam {radio} {group_bssid}") + " 2>&1")
        assert expected in error, error
    for suite in (4, 6, 8, 9, 10, 11, 12, 13):
        selector = f"(00-0f-ac:{suite})"
        assert selector in full and selector not in limited, selector
    machine.succeed(ns_command("caps", "add only-ap 02:00:00:00:02:03 "
                               "iftype_disable=station,adhoc"))
    machine.succeed("ip netns exec caps iw dev | grep 'type AP'")
    machine.succeed("ip netns del caps")

with subtest("Create identical radios in two independent namespaces"):
    for ns, channel, freq, subnet in groups:
        machine.succeed(f"ip netns add {ns}", f"ip netns add {ns}-ap")
        machine.succeed(ns_command(ns, f"add {ns}-ap {group_bssid}"))
        machine.succeed(f"ip netns exec {ns} iw phy {ns}-ap set netns name {ns}-ap")
        machine.succeed(ns_command(ns, f"add {ns}-sta {group_sta}"))
        name_interface(ns, "client")
        name_interface(f"{ns}-ap", "ap")
        machine.succeed(f"ip -n {ns} link set client up",
                        f"ip -n {ns} addr add {subnet}.2/24 dev client")
        machine.succeed(f"""cat >/tmp/{ns}.conf <<EOF
interface=ap
driver=nl80211
hw_mode=g
channel={channel}
ssid=shared
EOF""")
        machine.succeed(f"systemd-run --unit={ns}-ap ip netns exec {ns}-ap "
                        f"/run/current-system/sw/bin/hostapd /tmp/{ns}.conf")
        wait(f"journalctl -u {ns}-ap | grep AP-ENABLED")
        machine.succeed(f"ip -n {ns}-ap addr add {subnet}.1/24 dev ap")
        machine.succeed(ns_command(ns, f"signal {ns}-sta {ns}-ap -42"))
    machine.fail(ns_command("red", f"add duplicate {group_sta}"))
    machine.fail(ns_command("blue", "add red-sta 02:00:00:00:01:03"))
    assert not machine.succeed("iw dev").strip()

with subtest("Scan and associate only within the creating namespace"):
    # The device SME exchanges authentication frames without a TX
    # status. Skip both ACK rules and count the exchange instead.
    machine.succeed(ns_command("red", "mgmt_filter * * b0 2 action=pass"),
                    ns_command("red", "mgmt_filter red-sta red-ap b0 1 action=ack_only"),
                    ns_command("red", "mgmt_filter red-ap red-sta b0 1 action=drop_ack"))
    for ns, channel, freq, subnet in groups:
        iw = f"ip netns exec {ns} iw dev client"
        scan = machine.succeed(f"{iw} scan")
        assert scan.count(f"BSS {group_bssid}") == 1 and f"freq: {freq}" in scan
        machine.succeed(f"{iw} connect shared {group_bssid}")
        wait(f"{iw} link | grep 'freq: {freq}'")
        wait(f"ip netns exec {ns}-ap iw dev ap station get {group_sta}")
    dump = machine.succeed(f"nsenter --net=/run/netns/red cat {ctl}").splitlines()
    assert "mgmt_filter * * b0 0 action=pass" in dump, dump
    assert "mgmt_filter red-sta red-ap b0 1 action=ack_only" in dump, dump
    assert "mgmt_filter red-ap red-sta b0 1 action=drop_ack" in dump, dump
    machine.succeed(ns_command("red", "mgmt_filter * * b0 0"),
                    ns_command("red", "mgmt_filter red-sta red-ap b0 0"),
                    ns_command("red", "mgmt_filter red-ap red-sta b0 0"))

with subtest("Scope management rules to the group's radios and validate selectors"):
    for invalid in ("08 -1", "d0 -2", "d0 1 24 abc", "d0 1 24 zz",
                    "d0 1 action=", "d0 1 action=unknown", "d0 1 action=pass action=drop",
                    "d0 1 delay=-1", "d0 1 delay=0", "d0 1 delay=60001",
                    "d0 1 delay=10 delay=20", "d0 1 action=drop delay=10",
                    "d0 1 delay=10 action=ack_only",
                    "d0 1 status_delay=", "d0 1 status_delay=-1",
                    "d0 1 status_delay=0", "d0 1 status_delay=60001",
                    "d0 1 status_delay=1 status_delay=2",
                    "d0 1 65535 04", "d0 -1 " + "00" * 33):
        rule = f"mgmt_filter red-sta red-ap {invalid}"
        error = machine.fail(ns_command("red", rule) + " 2>&1")
        assert "Invalid argument" in error, error
    machine.succeed(ns_command("red", "mgmt_filter * * d0 1 24 0409506f9a1a0101"),
                    ns_command("red", "mgmt_filter * * d0 0 0409506f9a1a0101"),
                    ns_command("red", "mgmt_filter red-sta red-ap * -1"),
                    ns_command("red", "mgmt_filter red-sta red-ap * 0"))
    # Leave a group-wide rule without radio references for namespace exit.
    machine.succeed(ns_command("red", "mgmt_filter * * d0 -1 0409506f9a1a0108"))

with subtest("Read radio and rule state from the creating namespace"):
    machine.succeed(ns_command("red", "filter red-sta red-ap 0x888e 50"),
                    ns_command("red", "mgmt_filter red-ap red-sta d0 1 status_delay=120 "
                                      "delay=80 action=drop_ack freq=2437"),
                    ns_command("red", "mgmt_filter red-sta * * 2 0505 action=pass"))
    dump = machine.succeed(f"nsenter --net=/run/netns/red cat {ctl}").splitlines()
    assert sorted(dump) == sorted([
        f"radio red-sta {group_sta}", f"radio red-ap {group_bssid}",
        "signal red-sta red-ap -42", "filter red-sta red-ap 0x888e 50",
        "mgmt_filter * * d0 -1 24 0409506f9a1a0108 action=drop",
        "mgmt_filter red-ap red-sta d0 1 freq=2437 action=drop_ack delay=80 status_delay=120",
        "mgmt_filter red-sta * * 2 24 0505 action=pass",
    ]), dump
    for prefix in ("", "nsenter --net=/run/netns/red-ap "):
        assert not machine.succeed(f"{prefix}cat {ctl}").strip()
    machine.succeed(ns_command("red", "filter red-sta red-ap 0x888e 0"),
                    ns_command("red", "mgmt_filter red-ap red-sta d0 0 freq=2437"),
                    ns_command("red", "mgmt_filter red-sta * * 0 24 0505"))
    dump = machine.succeed(f"nsenter --net=/run/netns/red cat {ctl}")
    assert "0x888e" not in dump and "0505" not in dump and "delay=" not in dump

with subtest("Reject controls from outside the creator group with ENODEV"):
    for cmd in ["signal red-sta blue-ap -99", "filter blue-ap blue-sta 0 -1",
                "mgmt_filter red-sta blue-ap d0 -1",
                f"inject blue-sta 2437 {frame_header('a000', group_sta, group_bssid, group_bssid)}0700",
                f"roam blue-sta {group_bssid}", "disconnect blue-sta 3", "del blue-ap"]:
        assert "No such device" in machine.fail(ns_command("red", cmd) + " 2>&1")
    machine.succeed("ip netns exec blue iw dev client link | grep -- '-42 dBm'")
    machine.succeed("ip netns exec blue ping -c 2 -W 2 198.51.100.1 & other=$!; "
                    "ip netns exec red ping -c 2 -W 2 192.0.2.1 && wait $other")

with subtest("A radio survives the loss of a temporary namespace"):
    machine.succeed("ip netns add temporary",
                    ns_command("red", "add moved 02:00:00:00:01:03"),
                    "ip netns exec red iw phy moved set netns name temporary",
                    "ip netns del temporary")
    wait("iw phy moved info")
    assert "No such device" in machine.fail(f"bash -c 'echo del moved > {ctl}' 2>&1")
    # The interface now lives in init_net but its IBSS is still in red.
    dev = machine.succeed("iw dev | awk '/Interface/ {print $2}'").strip()
    machine.succeed(f"iw dev {dev} set type ibss", f"ip link set {dev} up",
                    f"iw dev {dev} ibss join visiting 2437")
    for ns in ("red", "blue"):
        scan = machine.succeed(f"ip netns exec {ns} iw dev client scan flush")
        assert ("02:00:00:00:01:03" in scan) == (ns == "red")
    machine.succeed(ns_command("red", "del moved"))

with subtest("Remove a group during a scan with delayed traffic queued"):
    machine.succeed(ns_command("red", "filter red-sta red-ap 0x0800 30000"))
    machine.fail("ip netns exec red ping -c 1 -W 1 192.0.2.1")
    machine.succeed("ip netns exec red iw dev client scan trigger && ip netns del red")
    # Namespace cleanup is asynchronous. Reusing both globally unique
    # names proves that even the radio moved to red-ap was unregistered.
    for phy, mac in [("red-sta", group_sta), ("red-ap", group_bssid)]:
        wait(f"echo 'add {phy} {mac}' > {ctl}")
        control(f"del {phy}")
    assert not machine.succeed("ip netns exec red-ap iw dev").strip()
    assert not machine.succeed("iw dev").strip()
    machine.succeed("ip netns exec blue ping -c 1 -W 2 198.51.100.1")
    machine.succeed("if systemctl is-active --quiet red-ap; then systemctl stop red-ap; fi",
                    "systemctl stop blue-ap", ns_command("blue", "del blue-ap"),
                    ns_command("blue", "del blue-sta"), "ip netns del blue",
                    "ip netns del blue-ap", "ip netns del red-ap")

with subtest("Clean up eight parallel workers when their last processes exit"):
    # These workers keep the original sysfs mount. Use a netlink dump so
    # iw does not look up the wiphy index by name in the old namespace.
    machine.succeed(f"""
        pids=()
        for i in {{1..8}}; do
            unshare --net bash -ec '
                echo add worker-$1 {group_sta} > {ctl}
                iw dev | grep -F "addr {group_sta}"
                iw phy | grep -Fx "Wiphy worker-$1"
            ' worker "$i" &
            pids+=($!)
        done
        for pid in "${{pids[@]}}"; do wait "$pid" || exit 1; done
    """)
    for worker in range(1, 9):
        wait(f"echo 'add worker-{worker} {group_sta}' > {ctl}")
        control(f"del worker-{worker}")
    machine.succeed("rmmod vwifi")
    machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")

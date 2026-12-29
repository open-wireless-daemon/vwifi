with subtest("OWD retries OWE after an unsupported group and completes the handshake"):
    machine.succeed("insmod /etc/vwifi.ko station=2", "ip netns add owe",
                    "iw phy vw_phy0 set netns name owe")
    # OWD proposes group 20 first. The AP must reject it with status 77,
    # then supply its own RSN and DH elements for the group 19 retry.
    machine.succeed("""cat >/tmp/owe.conf <<EOF
interface=vw0
driver=nl80211
ctrl_interface=/run/owe
hw_mode=g
channel=1
ssid=vwifi-owe
wpa=2
wpa_key_mgmt=OWE
rsn_pairwise=CCMP
owe_groups=19
EOF""")
    machine.succeed("systemd-run --unit=owe-ap ip netns exec owe "
                    "/run/current-system/sw/bin/hostapd -d /tmp/owe.conf")
    try:
        wait("journalctl -u owe-ap | grep AP-ENABLED")
        machine.succeed("ip -n owe addr add 192.0.2.1/24 dev vw0", "systemctl start owd")
        wait("iwctl station vw1 show")
        machine.succeed("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-owe")
        machine.succeed("timeout 20 iwctl station vw1 connect vwifi-owe")
        wait("journalctl -u owe-ap | grep 'OWE: Update status 77, ie len 0'")
        wait("journalctl -u owe-ap | grep -E 'OWE: Update status 0, ie len [1-9]'")
        wait("iwctl station vw1 show | grep -E 'State +connected'")
        client_mac = machine.succeed("cat /sys/class/net/vw1/address").strip()
        wait(f"hostapd_cli -p /run/owe -i vw0 sta {client_mac} | grep AUTHORIZED")
        machine.succeed("ip addr add 192.0.2.10/24 dev vw1",
                        "ping -I vw1 -c 1 -W 2 192.0.2.1", "iwctl station vw1 disconnect")
    except Exception:
        print(machine.execute("journalctl -b -u owd -u owe-ap; iw dev; dmesg | tail -40")[1])
        raise
    machine.succeed("systemctl stop owd owe-ap", "ip netns del owe", "rmmod vwifi")
    machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")

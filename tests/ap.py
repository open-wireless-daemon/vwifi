with subtest("OWD authorizes a WPA2 station on a FullMAC AP"):
    machine.succeed("insmod /etc/vwifi.ko station=2", "ip netns add ap-client",
                    "iw phy vw_phy0 set netns name ap-client", "systemctl start owd")
    try:
        wait("iwctl station vw1 show")
        machine.succeed("iwctl device vw1 set-property Mode ap")
        wait("iwctl ap vw1 show")
        machine.succeed("iwctl ap vw1 start vwifi-ap test-passphrase",
                        "ip addr add 192.0.2.1/24 dev vw1")
        machine.succeed("""cat >/tmp/ap-client.conf <<EOF
ctrl_interface=/run/ap-client
p2p_disabled=1
network={
    ssid="vwifi-ap"
    proto=RSN
    key_mgmt=WPA-PSK
    pairwise=CCMP
    psk="test-passphrase"
}
EOF""")
        machine.succeed("systemd-run --unit=ap-client ip netns exec ap-client "
                        "/run/current-system/sw/bin/wpa_supplicant -Dnl80211 "
                        "-i vw0 -c /tmp/ap-client.conf -d")
        # OWD queries the group key sequence before the four-way handshake.
        # Association alone succeeds even if that query fails.
        status = "wpa_cli -p /run/ap-client -i vw0 status"
        wait(f"{status} | grep -x wpa_state=COMPLETED")
        machine.succeed(f"{status} | grep -x key_mgmt=WPA2-PSK")
        wait(f"iw dev vw1 station get {ap0} | grep -E 'authorized:[[:space:]]+yes'")
        machine.succeed("ip -n ap-client addr add 192.0.2.2/24 dev vw0",
                        "ip netns exec ap-client ping -I vw0 -c 1 -W 2 192.0.2.1")
        machine.succeed("systemctl stop ap-client", "iwctl ap vw1 stop",
                        "systemctl stop owd", "rmmod vwifi", "ip netns del ap-client")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
    except Exception:
        print(machine.execute("journalctl -b -u owd -u ap-client --no-pager; "
                              "iw dev; ip netns exec ap-client iw dev; dmesg | tail -40")[1])
        raise

with subtest("OWD accepts a broadcast DHCP offer from the AP"):
    machine.succeed("insmod /etc/vwifi.ko station=2", "ip netns add dhcp",
                    "iw phy vw_phy0 set netns name dhcp")
    machine.succeed("""mkdir -p /etc/iwd
cat >/etc/iwd/main.conf <<EOF
[General]
EnableNetworkConfiguration=true
[Network]
NameResolvingService=none
EOF
cat >/tmp/dhcp-ap.conf <<EOF
interface=vw0
driver=nl80211
hw_mode=g
channel=6
ssid=vwifi-dhcp
EOF""")
    try:
        machine.succeed("systemd-run --unit=dhcp-ap ip netns exec dhcp "
                        "/run/current-system/sw/bin/hostapd /tmp/dhcp-ap.conf")
        wait("journalctl -u dhcp-ap | grep AP-ENABLED")
        # dnsmasq sends through a UDP socket. ELL checks the UDP checksum
        # itself on the packet socket used before the client has an address.
        machine.succeed("ip -n dhcp addr add 192.0.2.1/24 dev vw0",
                        "systemd-run --unit=dhcp-server ip netns exec dhcp "
                        "/run/current-system/sw/bin/dnsmasq --no-daemon --port=0 "
                        "--interface=vw0 --dhcp-leasefile=/tmp/leases --dhcp-broadcast "
                        "--no-ping --dhcp-range=192.0.2.30,192.0.2.30,255.255.255.0,1h")
        wait("journalctl -u dhcp-server | grep 'DHCP, IP range'")
        machine.succeed("systemctl start owd")
        wait("iwctl station vw1 show")
        machine.succeed("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-dhcp")
        machine.succeed("timeout 20 iwctl station vw1 connect vwifi-dhcp")
        wait("ip -4 addr show vw1 | grep 'inet 192.0.2.30/24'")
        machine.succeed("ping -I vw1 -c 1 -W 2 192.0.2.1", "iwctl station vw1 disconnect")
        machine.succeed("systemctl stop owd dhcp-server dhcp-ap", "ip netns del dhcp", "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
    except Exception:
        print(machine.execute("journalctl -b -u owd -u dhcp-server -u dhcp-ap; "
                              "ip addr; dmesg | tail -40")[1])
        raise

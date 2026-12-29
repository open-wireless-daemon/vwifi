import shlex

machine.succeed("insmod /etc/vwifi.ko station=2", "ip netns add peer",
                "iw phy vw_phy0 set netns name peer")
try:
    with subtest("Enable a P2P device on each radio"):
        machine.succeed("mkdir -p /etc/iwd",
                        "printf '[General]\\nEnableNetworkConfiguration=true\\n' >/etc/iwd/main.conf",
                        "systemd-run --unit=p2p-wpas ip netns exec peer "
                        "/run/current-system/sw/bin/wpa_supplicant "
                        "-Dnl80211 -i vw0 -c /etc/p2p.conf -dd",
                        "systemctl start owd")
        wpas = "wpa_cli -p /tmp/rad1-p2p-wpas -i p2p-dev-vw0"
        wait(f"{wpas} ping | grep PONG")
        phy = machine.succeed("iw dev vw1 info | awk '$1 == \"wiphy\" {print $2}'").strip()
        adapter = f"/net/connman/iwd/{phy}"
        prop = f"net.connman.iwd {adapter} net.connman.iwd.p2p.Device Enabled"
        wait(f"busctl get-property {prop}")
        machine.succeed(f"busctl set-property {prop} b true",
                        "iw dev | grep 'type P2P-device'",
                        "ip netns exec peer iw dev | grep 'type P2P-device'")

    with subtest("Create a group interface alongside the P2P device and station"):
        for mode, kind in (("__p2pcl", "P2P-client"), ("__p2pgo", "P2P-GO")):
            mac = "02:00:00:00:03:01"
            machine.succeed(f"iw phy vw_phy1 interface add group0 type {mode} addr {mac}")
            info = machine.succeed("iw dev group0 info")
            assert f"type {kind}" in info and f"addr {mac}" in info, info
            machine.succeed("ip link set group0 up", "iw dev group0 del")
            machine.fail("ip link show group0")
        machine.succeed("iw dev vw1 info | grep 'type managed'")

    with subtest("Receive a Probe Response at a temporary scan address"):
        machine.succeed(f"{wpas} p2p_listen 30 | grep -x OK")
        wdev = machine.succeed("iw dev | awk '$1 == \"wdev\" {id=$2} "
                               "$2 == \"P2P-device\" {print id}'").strip()
        # Include a P2P Capability attribute so the listening peer replies.
        wait(f"iw wdev {wdev} scan freq 2462 flush "
             "randomise=02:00:00:00:17:00/ff:ff:ff:ff:ff:00 "
             "ies dd:09:50:6f:9a:09:02:02:00:00:00 ssid DIRECT- | grep 'SSID: DIRECT-'")
        wait("journalctl -u p2p-wpas | grep 'RX frame .* sa=02:00:00:00:17:.. .*stype=4 '")
        # Keep the following discovery independent of these scan results.
        scan = machine.succeed(f"iw wdev {wdev} scan freq 2462 flush passive")
        assert "SSID: DIRECT-" not in scan, scan

    with subtest("Discover a listening supplicant through P2P probe responses"):
        # A listening peer sends no probes of its own. OWD can only learn
        # its identity from a Probe Response in the active scan results.
        # OWD releases discovery when the requesting bus client exits.
        peer_path = machine.succeed(f"""/etc/p2p-python - {adapter} <<'PY'
import sys
import time
import dbus

bus = dbus.SystemBus()
device = dbus.Interface(bus.get_object("net.connman.iwd", sys.argv[1]),
                        "net.connman.iwd.p2p.Device")
device.RequestDiscovery()
try:
    deadline = time.monotonic() + 20
    while not (peers := device.GetPeers()):
        assert time.monotonic() < deadline, "P2P discovery timed out"
        time.sleep(0.1)
    ((path, rssi),) = peers
    peer = bus.get_object("net.connman.iwd", path)
    props = peer.GetAll("net.connman.iwd.p2p.Peer",
                        dbus_interface="org.freedesktop.DBus.Properties")
    assert props["Name"] == "testdev2", props
    assert props["DeviceCategory"] == "display", props
    assert props["DeviceSubcategory"] == "monitor", props
    print(path)
finally:
    device.ReleaseDiscovery()
PY""").strip()

    with subtest("Negotiate a P2P group and provision OWD as its client"):
        client_mac = machine.succeed("cat /sys/class/net/vw1/address").strip()
        machine.succeed(f"{wpas} p2p_connect {client_mac} pbc go_intent=10 auth | grep -x OK")
        # PushButton waits for IP configuration. Start the DHCP server
        # once the group interface is available.
        machine.succeed(f"busctl --expect-reply=no call net.connman.iwd {peer_path} "
                        "net.connman.iwd.SimpleConfiguration PushButton")
        wait("journalctl -u p2p-wpas | grep 'P2P-GO-NEG-SUCCESS role=GO'")
        wait("ip netns exec peer iw dev | grep 'type P2P-GO'")
        owner = machine.succeed("ip netns exec peer iw dev | "
                                "awk '/Interface/ {dev=$2} /type P2P-GO/ {print dev}'").strip()
        machine.succeed(f"ip -n peer addr add 192.0.2.1/24 dev {owner}",
                        "systemd-run --unit=p2p-dhcp ip netns exec peer "
                        "/run/current-system/sw/bin/dnsmasq --no-daemon --port=0 "
                        f"--interface={owner} --dhcp-leasefile=/tmp/p2p-leases "
                        "--dhcp-broadcast --no-ping --dhcp-range=192.0.2.30,192.0.2.30,1h")
        wait("journalctl -u p2p-wpas | grep WPS-SUCCESS")
        wait("journalctl -u owd -I | grep 'p2p_peer_provision_done() err=0 n_creds=1'")

    with subtest("Rejoin the P2P group and obtain a lease from its owner"):
        peer = f"net.connman.iwd {peer_path} net.connman.iwd.p2p.Peer"
        wait(f"busctl get-property {peer} Connected | grep -x 'b true'")
        address = machine.succeed(f"busctl get-property {peer} ConnectedIP")
        assert shlex.split(address) == ["s", "192.0.2.1"], address
        client = shlex.split(machine.succeed(f"busctl get-property {peer} ConnectedInterface"))[1]
        wait(f"ip -4 addr show {client} | grep 'inet 192.0.2.30/24'")
        machine.succeed(f"ping -I {client} -c 1 -W 2 192.0.2.1",
                        f"busctl call {peer} Disconnect")
        wait("! iw dev | grep -q 'type P2P-client'")
        machine.succeed("systemctl stop p2p-dhcp p2p-wpas")

    with subtest("Remove a radio with a P2P device and a group on a temporary channel"):
        machine.succeed("iw phy vw_phy1 interface add group0 type __p2pcl",
                        "ip link set group0 up", "iw dev group0 roc start 2462 5000")
        control("del vw_phy1")
        machine.fail("ip link show group0", "ip link show vw1")
        machine.succeed("systemctl stop owd", "rm /etc/iwd/main.conf",
                        "ip netns del peer", "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
except Exception:
    print(machine.execute("journalctl -b -u owd -u p2p-wpas -u p2p-dhcp --no-pager; "
                          "iw dev; ip addr; ip netns exec peer iw dev; dmesg | tail -60")[1])
    raise

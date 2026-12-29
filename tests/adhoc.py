machine.succeed("insmod /etc/vwifi.ko station=2", "systemctl start owd-adhoc")
try:
    paths = []
    addrs = []
    for dev in ("vw0", "vw1"):
        wait(f"iwctl station {dev} show")
        phy = machine.succeed(f"iw dev {dev} info | awk '$1 == \"wiphy\" {{print $2}}'").strip()
        index_str = machine.succeed(f"cat /sys/class/net/{dev}/ifindex").strip()
        paths.append(f"/net/connman/iwd/{phy}/{index_str}")
        machine.succeed(f"iwctl device {dev} set-property Mode ad-hoc")
        wait(f"busctl get-property net.connman.iwd {paths[-1]} net.connman.iwd.AdHoc Started")
        addrs.append(machine.succeed(f"cat /sys/class/net/{dev}/address").strip())

    for start in ("start_open vwifi-open", "start vwifi-psk test-passphrase"):
        with subtest(f"OWD ad-hoc peers on HT20 with {start.split()[1]}"):
            machine.succeed(f"iwctl ad-hoc vw0 {start}")
            wait(f"iw dev vw0 link | grep 'Joined IBSS {addrs[0]}'")
            scan_result = machine.succeed("iw dev vw1 scan freq 2437 flush passive")
            assert addrs[0] in scan_result and start.split()[1] in scan_result, scan_result
            machine.succeed(f"iwctl ad-hoc vw1 {start}")
            wait(f"iw dev vw1 link | grep 'Joined IBSS {addrs[0]}'")
            for i in range(2):
                wait(f"busctl get-property net.connman.iwd {paths[i]} "
                     f"net.connman.iwd.AdHoc ConnectedPeers | grep -i '{addrs[1-i]}'")
                wait(f"grep -x up /sys/class/net/vw{i}/operstate")
                machine.succeed(f"iw dev vw{i} station get {addrs[1-i]} | grep -E 'authorized:[[:space:]]+yes'")
            machine.succeed("iwctl ad-hoc vw1 stop")
            wait(f"busctl get-property net.connman.iwd {paths[0]} "
                 "net.connman.iwd.AdHoc ConnectedPeers | grep -x 'as 0'")
            assert not machine.succeed("iw dev vw0 station dump").strip()
            machine.succeed("iwctl ad-hoc vw0 stop")
    machine.succeed("systemctl stop owd-adhoc", "rmmod vwifi")
    machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
except Exception:
    print(machine.execute("journalctl -b -u owd-adhoc --no-pager; iw dev; dmesg | tail -60")[1])
    raise

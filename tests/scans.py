machine.succeed("insmod /etc/vwifi.ko station=3")
try:
    for i, name in ((0, "visible"), (2, "hidden")):
        machine.succeed(f"""cat >/tmp/scan{i}.conf <<EOF
interface=vw{i}
driver=nl80211
hw_mode=g
channel={1 + 5 * i}
ssid=vwifi-{name}
ignore_broadcast_ssid={int(i == 2)}
EOF""")
        machine.succeed(f"systemd-run --unit=scan{i} hostapd /tmp/scan{i}.conf")
        wait(f"journalctl -u scan{i} | grep AP-ENABLED")

    with subtest("A requested scan finds visible and saved hidden networks together"):
        machine.succeed("""mkdir -p /var/lib/iwd
cat >/var/lib/iwd/vwifi-hidden.open <<EOF
[Settings]
AutoConnect=false
Hidden=true
EOF""")
        machine.succeed("systemctl start owd")
        wait("iwctl station vw1 show")
        machine.succeed("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-hidden")
        machine.succeed("iwctl station vw1 get-networks | grep vwifi-visible")

    with subtest("OWD scans for neighboring networks while hosting an AP"):
        machine.succeed("systemctl stop scan2", "iwctl device vw1 set-property Mode ap")
        wait("iwctl ap vw1 show")
        machine.succeed("iwctl ap vw1 start vwifi-local test-passphrase", "iwctl ap vw1 scan")
        wait("iwctl ap vw1 get-networks | grep vwifi-visible")
        machine.fail("iwctl ap vw1 get-networks | grep vwifi-local")
        machine.succeed("iwctl ap vw1 show | grep -E 'Started +yes'", "iwctl ap vw1 stop")
    machine.succeed("systemctl stop owd scan0", "rmmod vwifi")
    machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
except Exception:
    print(machine.execute("journalctl -b -u owd -u scan0 -u scan2 --no-pager; "
                          "iw dev; iw dev vw1 scan dump; dmesg | tail -60")[1])
    raise

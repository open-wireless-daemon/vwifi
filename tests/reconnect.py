machine.start()
machine.wait_for_unit("multi-user.target")
machine.succeed("if test -e /proc/sys/crypto/af_alg_restrict; then sysctl -w crypto.af_alg_restrict=0; fi",
                "modprobe cfg80211", "insmod /etc/vwifi.ko station=3")
with subtest("Switch from a WPA network to an open network 200 times"):
    for i, ssid in ((0, "ssidTKIP"), (2, "ssidOpen")):
        security = "wpa=1\nwpa_pairwise=TKIP\nwpa_passphrase=secret123" if i == 0 else ""
        machine.succeed(f"ip netns add ap{i}", f"iw phy vw_phy{i} set netns name ap{i}",
                        f"""cat >/tmp/ap{i}.conf <<EOF
interface=vw{i}
driver=nl80211
ctrl_interface=/run/hostapd
hw_mode=g
channel=1
ssid={ssid}
{security}
EOF""",
                        f"systemd-run --unit=ap{i} ip netns exec ap{i} "
                        f"/run/current-system/sw/bin/hostapd /tmp/ap{i}.conf")
        machine.wait_until_succeeds(f"journalctl -u ap{i} | grep AP-ENABLED")
    machine.succeed("mkdir -p /var/lib/iwd",
                    "printf '[Security]\\nPassphrase=secret123\\n[Settings]\\nAutoConnect=false\\n' "
                    ">/var/lib/iwd/ssidTKIP.psk",
                    "printf '[Settings]\\nAutoConnect=false\\n' >/var/lib/iwd/ssidOpen.open",
                    "systemctl start owd")
    machine.wait_until_succeeds("iwctl station vw1 scan")
    machine.wait_until_succeeds("iwctl station vw1 get-networks | grep ssidOpen")
    machine.wait_until_succeeds("iwctl station vw1 get-networks | grep ssidTKIP")

    # Network.Connect on a different network makes OWD disconnect and
    # reconnect from its own callback. Never disconnect from the test.
    rc, loop_output = machine.execute("""/etc/p2p-python - <<'PY'
import dbus
import subprocess
import time
from pathlib import Path

bus = dbus.SystemBus()
service = "net.connman.iwd"
station = service + ".Station"
network = service + ".Network"
manager = dbus.Interface(bus.get_object(service, "/"),
                         "org.freedesktop.DBus.ObjectManager")
objects = manager.GetManagedObjects()
device, = [path for path, ifaces in objects.items() if station in ifaces]
props = dbus.Interface(bus.get_object(service, device), "org.freedesktop.DBus.Properties")
paths = {ifaces[network]["Name"]: path for path, ifaces in objects.items() if network in ifaces}
failures = {"ssidTKIP": 0, "ssidOpen": 0}
address = Path("/sys/class/net/vw1/address").read_text().strip()

def connect(name):
    path = paths[name]
    dbus.Interface(bus.get_object(service, path), network).Connect(timeout=10)
    verify(name)

def verify(name):
    state = props.Get(station, "State")
    assert state == "connected", state
    current = props.Get(station, "ConnectedNetwork")
    assert current == paths[name], current

def wait_for_departure(name):
    # Do not reuse an AP while it is still removing the old station.
    previous = "vw2" if name == "ssidTKIP" else "vw0"
    deadline = time.monotonic() + 5
    while True:
        status = subprocess.check_output(["hostapd_cli", "-i", previous, "sta", address])
        if status.strip() == b"FAIL":
            return
        assert time.monotonic() < deadline, status
        time.sleep(0.01)

for i in range(200):
    for name in failures:
        try:
            connect(name)
        except (dbus.DBusException, AssertionError) as exc:
            print(f"Attempt {i + 1} to {name}: {exc}")
            failures[name] += 1
            # A failed handshake may make OWD ask for the password again.
            # Restore the starting state for the next measured switch.
            for retry in range(5):
                time.sleep(0.2)
                subprocess.run(["iwctl", "--passphrase", "secret123", "station",
                                "vw1", "connect", name], timeout=10)
                try:
                    verify(name)
                    break
                except (dbus.DBusException, AssertionError):
                    if retry == 4:
                        raise
        wait_for_departure(name)
print("Failed connections out of 200 per network:", failures)
assert not any(failures.values())
PY""")
    print(loop_output)
    machine.succeed("systemctl stop owd ap0 ap2", "ip netns del ap0",
                    "ip netns del ap2", "rmmod vwifi")
    machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
    machine.fail("journalctl -u owd | grep -E 'Aborting .signal|Failed with result|No disconnect event'")
    assert rc == 0, loop_output

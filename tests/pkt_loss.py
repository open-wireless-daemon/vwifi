with subtest("Report consecutive unicast packet losses to the current AP"):
    machine.succeed("insmod /etc/vwifi.ko station=0")
    control(f"add vw_phy0 {ap0}")
    control(f"add vw_phy1 {sta_mac} features=pkt_loss")
    control(f"add vw_phy2 {ap2}")
    try:
        machine.succeed("systemd-run --unit=loss-events iw event",
                        """cat >/tmp/loss-ap.conf <<EOF
interface=vw0
driver=nl80211
hw_mode=g
channel=1
ssid=vwifi-loss
EOF""", "systemd-run --unit=loss-ap hostapd /tmp/loss-ap.conf")
        wait("journalctl -u loss-ap | grep AP-ENABLED")
        for dev in ("vw1", "vw2"):
            machine.succeed(f"ip link set {dev} up", f"iw dev {dev} connect vwifi-loss 2412")
            wait(f"iw dev {dev} link | grep 'Connected to {ap0}'")
        wait("journalctl -u loss-events | grep 'vw2 .*connected to '")
        control("filter vw_phy1 vw_phy0 0x88b5 -1")
        control("filter vw_phy2 vw_phy0 0x88b5 -1")
        machine.succeed(f"""/etc/p2p-python - <<'PY'
from pathlib import Path
import socket
import time

ap = bytes.fromhex("{ap0.replace(':', '')}")
control = Path("{ctl}")

def send(dev, count, dst=ap):
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as tx:
        tx.bind((dev, 0x88b5))
        frame = dst + tx.getsockname()[4] + bytes.fromhex("88b5") + bytes(46)
        for _ in range(count):
            tx.send(frame)
        return frame

def deliver():
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as rx:
        rx.bind(("vw0", 0x88b5))
        rx.settimeout(2)
        control.write_text("filter vw_phy1 vw_phy0 0x88b5 50")
        frame = send("vw1", 1)
        assert rx.recv(2048) == frame
        control.write_text("filter vw_phy1 vw_phy0 0x88b5 -1")

# Neither broadcasts nor losses from a default radio count.
send("vw1", 49)
send("vw1", 60, bytes.fromhex("ffffffffffff"))
send("vw2", 60)
time.sleep(1.2)
send("vw1", 1)
send("vw1", 100)
deliver()

# Cancel a pending report with a delayed delivery. A fresh burst
# must produce its own report, even if no further frames follow.
send("vw1", 75)
deliver()
send("vw1", 100)
PY""")
        loss_events = "journalctl -u loss-events -o cat"
        for count in (50, 100):
            wait(f"{loss_events} | grep -F \"peer {ap0} didn't ACK {count} packets\"")
        machine.succeed(f"{loss_events} | grep -c \"didn't ACK\" | grep -x 2",
                        "systemctl stop loss-events loss-ap", "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
    except Exception:
        print(machine.execute("journalctl -b -u loss-events -u loss-ap; iw dev; dmesg | tail -40")[1])
        raise

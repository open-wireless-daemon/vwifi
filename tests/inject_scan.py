def scan_frame(fc: str, dest: str, index: int) -> str:
    bssid = f"02:00:00:00:13:{index:02x}"
    # Timestamp, beacon interval, ESS capability and an SSID.
    return (frame_header(fc, dest, bssid, bssid) + "00" * 8 +
            "640001000005" + b"vwifi".hex())


machine.succeed("insmod /etc/vwifi.ko station=2",
                f"ip link set vw1 address {sta_mac} up")
try:
    with subtest("Receive injected Beacons and Probe Responses during a station scan"):
        broadcast = "ff:ff:ff:ff:ff:ff"
        scan_mac = "02:00:00:00:13:ff"
        # Keep the writes in one guest command within the 100 ms scan.
        # Use a different BSSID for each case so a hit cannot hide a miss.
        machine.succeed(f"""set -e
echo inject vw_phy1 2412 {scan_frame("8000", broadcast, 5)} > {ctl}
iw dev vw1 scan trigger freq 2412 randomise={scan_mac}/{broadcast}
echo inject vw_phy1 2412 {scan_frame("8000", broadcast, 1)} signal=-61 > {ctl}
echo inject vw_phy1 2412 {scan_frame("5000", broadcast, 2)} signal=-62 > {ctl}
echo inject vw_phy1 2412 {scan_frame("5000", sta_mac, 3)} signal=-63 > {ctl}
echo inject vw_phy1 2412 {scan_frame("5000", scan_mac, 4)} signal=-64 > {ctl}
echo inject vw_phy1 2437 {scan_frame("8000", broadcast, 6)} > {ctl}
echo inject vw_phy1 2412 {scan_frame("8000", sta_mac, 7)} > {ctl}
echo inject vw_phy1 2412 {scan_frame("5000", ap0, 8)} > {ctl}
sleep 0.3
""")
        scan_dump = machine.succeed("iw dev vw1 scan dump")
        entries = scan_dump.split("BSS ")[1:]
        assert len(entries) == 4, scan_dump
        for index in range(1, 5):
            assert any(entry.startswith(f"02:00:00:00:13:0{index}") and
                       "freq: 2412" in entry and "SSID: vwifi" in entry and
                       f"signal: -6{index}.00 dBm" in entry for entry in entries), scan_dump

    with subtest("Reject Beacons and Probe Responses missing a fixed field"):
        for fc in ("8000", "5000"):
            short = frame_header(fc, broadcast, ap0, ap0) + "00" * 11
            error = machine.fail(f"bash -c 'echo inject vw_phy1 2412 {short} > {ctl}' 2>&1")
            assert "Invalid argument" in error, error
    machine.succeed("rmmod vwifi")
    machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
except Exception:
    print(machine.execute("iw dev; iw dev vw1 scan dump; dmesg | tail -40")[1])
    raise

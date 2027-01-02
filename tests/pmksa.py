def pmksa_state(index: int = 1) -> tuple[dict[str, int], dict[str, dict[str, int]]]:
    stats: dict[str, int] = {}
    entries: dict[str, dict[str, int]] = {}
    for line in machine.succeed(f"cat {ctl}").splitlines():
        kind, phy, *fields = line.split()
        if phy != f"vw_phy{index}" or kind not in ("pmksa", "pmksa_stats"):
            continue
        print(line)
        values = stats if kind == "pmksa_stats" else entries.setdefault(fields.pop(0), {})
        for field in fields:
            key, value = field.split("=")
            values[key] = int(value)
    return stats, entries


with subtest("Manage station PMKSAs directly over nl80211 without OWD"):
    machine.succeed("insmod /etc/vwifi.ko station=2", "ip link set vw0 up", "ip link set vw1 up")
    pmksa_cmd = "/etc/pmksa vw1"
    machine.succeed(f"{pmksa_cmd} set {ap0} 1 1 100",
                    f"{pmksa_cmd} set {ap0} 2", f"{pmksa_cmd} del {ap0} 1",
                    f"/etc/pmksa vw0 set {ap0} 2", f"{pmksa_cmd} set {ap2} 3 4 25")
    stats, entries = pmksa_state()
    assert stats["sets"] == 3 and stats["deleted"] == 0
    assert set(entries) == {ap0, ap2}
    assert entries[ap0]["eligible"] and entries[ap0]["expires_ms"] == 0
    assert entries[ap2]["eligible"] and entries[ap2]["lifetime"] == 4
    assert entries[ap2]["expires_ms"] - entries[ap2]["reauth_ms"] == 3000

    with subtest("Stop reuse at the threshold and expire without DEL"):
        wait(f"grep '^pmksa vw_phy1 {ap2} .*eligible=0' {ctl}")
        stats, entries = pmksa_state()
        assert entries[ap2]["reauth_ms"] <= stats["now_ms"] < entries[ap2]["expires_ms"]
        assert entries[ap0]["eligible"] and stats["expired"] == 0
        wait(f"grep '^pmksa_stats vw_phy1 .*expired=1 ' {ctl}")
        stats, entries = pmksa_state()
        assert set(entries) == {ap0} and stats["deleted"] == 0
        machine.succeed(f"{pmksa_cmd} del {ap2} 3")

    with subtest("Keep the earlier deadlines on a hit, even after a longer SET"):
        machine.succeed(f"{pmksa_cmd} set {ap2} 4 100 70")
        before = pmksa_state()[1][ap2]
        machine.succeed(f"{pmksa_cmd} set {ap2} 4 100 100")
        entry = pmksa_state()[1][ap2]
        assert entry["reauth_ms"] == before["reauth_ms"]
        assert entry["expires_ms"] == before["expires_ms"]
        machine.succeed(f"{pmksa_cmd} set {ap2} 4 60 50")
        stats, entries = pmksa_state()
        assert entries[ap2]["expires_ms"] - entries[ap2]["reauth_ms"] == 30000
        assert 59000 < entries[ap2]["expires_ms"] - stats["now_ms"] <= 60000

    with subtest("Delete while disconnected and flush only one station"):
        machine.succeed(f"{pmksa_cmd} del {ap0} 2")
        stats, entries = pmksa_state()
        assert set(entries) == {ap2} and stats["deleted"] == 1
        machine.succeed(f"{pmksa_cmd} set {ap0} 5 4294967295 99")
        entry = pmksa_state()[1][ap0]
        assert entry["expires_ms"] - entry["reauth_ms"] == 42949672950
        machine.succeed(f"{pmksa_cmd} flush", f"{pmksa_cmd} flush")
        assert not pmksa_state()[1] and set(pmksa_state(0)[1]) == {ap0}
        machine.succeed("ip link set vw0 down", f"ip link set vw0 address {sta_mac}",
                        "ip link set vw0 up")
        assert not pmksa_state(0)[1]
        # Remove the device with an armed timer and retained key material.
        machine.succeed(f"{pmksa_cmd} set {ap2} 6 10 50")
    machine.succeed("rmmod vwifi")
    machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")

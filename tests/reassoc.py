for akm in ("OWE", "SAE"):
    with subtest(f"OWD reassociates to another {akm} AP on a different channel"):
        prefix = f"reassoc-{akm}-"
        ssid = f"vwifi-reassoc-{akm}"
        machine.succeed("insmod /etc/vwifi.ko station=3", f"ip link set vw1 address {sta_mac}")
        station_path = station_object_path()
        try:
            for index, channel in ((0, 1), (2, 6)):
                name = f"{prefix}{index}"
                machine.succeed(f"ip netns add {name}",
                                f"iw phy vw_phy{index} set netns name {name}")
                if akm == "OWE":
                    # Make the second AP reject the first attempt. OWD
                    # retries group 19 without a previous BSSID.
                    settings = "owe_groups=20" if index == 0 else "owe_groups=19"
                else:
                    settings = "sae_pwe=1\nsae_groups=19"
                start_ap(index, channel, prefix=prefix, ssid=ssid, key_mgmt=akm,
                         ieee80211w=2 if akm == "SAE" else 0,
                         extra=f"bss_transition=1\n{settings}")
            control("signal vw_phy1 vw_phy0 -35")
            control("signal vw_phy1 vw_phy2 -65")
            machine.succeed("systemctl start owd")
            wait("iwctl station vw1 show")
            machine.succeed("iwctl station vw1 scan")
            wait(f"iwctl station vw1 get-networks | grep {ssid}")
            password = "--passphrase test-passphrase" if akm == "SAE" else ""
            machine.succeed(f"timeout 20 iwctl {password} station vw1 connect {ssid}",
                            "ip addr add 192.0.2.10/24 dev vw1")
            connected(0, ap0, 2412)
            machine.succeed(f"hostapd_cli -i vw0 bss_tm_req {sta_mac} "
                            f"disassoc_imminent=1 pref=1 neighbor={ap2},143,81,6,6 | grep OK")
            connected(2, ap2, 2437)
            if akm == "OWE":
                machine.succeed("journalctl -u owd -I | grep 'Forcing default group for vwifi-reassoc-OWE'")
            machine.fail(f"ip netns exec {prefix}0 iw dev vw0 station get {sta_mac}")
            machine.succeed("journalctl -u owd -I | grep 'old: roaming, new: connected'",
                            "iwctl station vw1 disconnect",
                            f"systemctl stop owd {prefix}0 {prefix}2",
                            f"ip netns del {prefix}0", f"ip netns del {prefix}2", "rmmod vwifi")
            machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
        except Exception:
            print(machine.execute(f"journalctl -b -u owd -u {prefix}0 -u {prefix}2; "
                                  "iw dev; iw dev vw1 link; dmesg | tail -40")[1])
            raise

with subtest("Offload SAE and the four-way handshake to the station radio"):
    machine.succeed("insmod /etc/vwifi.ko station=0",
                    "systemd-run --unit=vwifi-sae /run/current-system/sw/bin/vwifi-sae")
    control(f"add vw_phy0 {ap0}")
    control(f"add vw_phy1 {sta_mac} features=fw_roam,sae_offload")
    control(f"add vw_phy2 {ap2}")
    station_path = station_object_path()
    try:
        machine.succeed("iw phy vw_phy1 info | grep -w SAE_OFFLOAD")
        machine.fail("iw phy vw_phy0 info | grep -w SAE_OFFLOAD")
        for index, channel in ((0, 1), (2, 6)):
            name = f"sae-ap{index}"
            machine.succeed(f"ip netns add {name}",
                            f"iw phy vw_phy{index} set netns name {name}")
            # The first AP requires hunting and pecking, the other H2E.
            settings = "sae_pwe=0" if index == 0 else "sae_pwe=1\nsae_anti_clogging_threshold=0"
            start_ap(index, channel, prefix="sae-ap", ssid="vwifi-sae-offload",
                     ieee80211w=2, key_mgmt="SAE", extra=f"sae_groups=19\n{settings}")
        control("filter vw_phy2 vw_phy1 0 -1")
        machine.succeed("systemd-run --unit=sae-events iw event", "systemctl start owd")
        wait("iwctl station vw1 show")
        wait("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-sae-offload")
        sae_connect = "station vw1 connect vwifi-sae-offload"
        sae_cli = "hostapd_cli -i vw0"
        sta_info = f"{sae_cli} sta {sta_mac}"

        def sae_failure(password: str) -> None:
            result, output = machine.execute(f"timeout 20 iwctl --passphrase {password} {sae_connect}")
            assert result == 1, (result, output)
            wait("iwctl station vw1 show | grep -E 'State +disconnected'")
            machine.succeed("iw dev vw1 link | grep -F 'Not connected'")
            machine.fail(f"{sta_info} | grep AUTHORIZED")
            machine.fail("journalctl -u sae-events | grep 'vw1 .*port_authorized'")

        with subtest("Pass the group rejection to OWD"):
            machine.succeed(f"{sae_cli} set sae_groups 20 | grep -x OK")
            sae_failure("test-passphrase")
            wait("journalctl -u owd -I | grep 'connect-failed, status: 77'")
            machine.succeed(f"{sae_cli} set sae_groups 19 | grep -x OK")

        with subtest("Fail after sending Confirm with a wrong password"):
            control("mgmt_filter vw_phy1 vw_phy0 b0 1 030002000000 action=pass")
            sae_failure("wrong-password")
            machine.succeed(f"grep -Fx 'mgmt_filter vw_phy1 vw_phy0 b0 0 24 030002000000 action=pass' {ctl}")

        machine.succeed(f"timeout 20 iwctl --passphrase test-passphrase {sae_connect}",
                        "ip addr add 192.0.2.10/24 dev vw1")
        connected(0, ap0, 2412)
        machine.succeed(f"{sta_info} | grep -x 'sae_group=19'",
                        f"{sta_info} | grep -x 'AKMSuiteSelector=00-0f-ac-8'",
                        f"{sta_info} | grep -F '[MFP]'")

        with subtest("Reuse the firmware PMKSA and repeat SAE after an AP cache flush"):
            for flush in (False, True):
                machine.succeed("iwctl station vw1 disconnect")
                wait(f"{sta_info} | grep -x FAIL")
                if flush:
                    machine.succeed(f"{sae_cli} pmksa_flush | grep -x OK")
                machine.succeed(f"timeout 20 iwctl {sae_connect}")
                connected(0, ap0, 2412)
                if flush:
                    machine.succeed(f"{sta_info} | grep -x 'sae_group=19'")
                else:
                    machine.fail(f"{sta_info} | grep '^sae_group='")

        with subtest("Roam to an H2E AP requiring an anti-clogging token"):
            control("filter vw_phy2 vw_phy1 0 0")
            control("mgmt_filter vw_phy2 vw_phy1 b0 1 030001004c00 action=pass")
            control(f"roam vw_phy1 {ap2}")
            connected(2, ap2, 2437)
            machine.succeed(f"grep -Fx 'mgmt_filter vw_phy2 vw_phy1 b0 0 24 030001004c00 action=pass' {ctl}",
                            f"hostapd_cli -i vw2 sta {sta_mac} | grep -x 'sae_group=19'",
                            f"journalctl -u sae-ap2 | grep 'EAPOL-4WAY-HS-COMPLETED {sta_mac}'")
            wait("journalctl -u sae-events | grep -c 'vw1 .*port_authorized' | grep -x 4")
            wait("journalctl -u owd -I | grep 'old: fw-roaming, new: connected'")
            machine.fail("journalctl -u owd -I | grep -E 'netdev_external_auth_sae|eapol_start[(]'")

        machine.succeed("iwctl station vw1 disconnect",
                        "systemctl stop owd sae-ap0 sae-ap2 sae-events vwifi-sae",
                        "ip netns del sae-ap0", "ip netns del sae-ap2", "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
    except Exception:
        print(machine.execute("journalctl -b -u owd -u sae-ap0 -u sae-ap2 -u sae-events "
                              "-u vwifi-sae; iw dev; iw dev vw1 link; dmesg | tail -40")[1])
        raise

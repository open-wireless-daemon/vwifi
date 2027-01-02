with subtest("Authenticate with OWD and hostapd over FullMAC SAE"):
    machine.succeed("insmod /etc/vwifi.ko station=2",
                    "ip netns add sae", "iw phy vw_phy0 set netns name sae")
    machine.succeed("""cat >/tmp/sae.conf <<EOF
interface=vw0
driver=nl80211
ctrl_interface=/run/hostapd
hw_mode=g
channel=1
ssid=vwifi-sae
wpa=2
wpa_key_mgmt=SAE
rsn_pairwise=CCMP
ieee80211w=2
sae_password=test-passphrase
sae_groups=19
sae_pwe=1
sae_anti_clogging_threshold=0
EOF""")
    machine.succeed("systemd-run --unit=sae ip netns exec sae "
                    "/run/current-system/sw/bin/hostapd -d /tmp/sae.conf")
    try:
        wait("journalctl -u sae | grep AP-ENABLED")
        machine.succeed("ip -n sae addr add 192.0.2.1/24 dev vw0",
                        "mkdir -p /etc/iwd",
                        "printf '[PMKSA]\\nLifetime=12\\nReauthThreshold=50\\n' >/etc/iwd/main.conf",
                        "systemctl start owd")
        wait("iwctl station vw1 show")
        machine.succeed("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-sae")
        connect_sae = "iwctl --passphrase test-passphrase station vw1 connect vwifi-sae"
        sae_ap = "hostapd_cli -p /run/hostapd -i vw0"
        with subtest("Retry after the AP rejects all SAE groups"):
            # Group 21 leaves no group in common with OWD.
            machine.succeed(f"{sae_ap} set sae_groups 21 | grep -x OK")
            # The station must report failure before the driver times out at 5 s.
            status, output = machine.execute(f"timeout 4 {connect_sae}")
            assert status == 1, (status, output)
            wait("journalctl -u sae | grep 'Proposed group .* not enabled'")
            wait("journalctl -u owd -I | grep 'connect-failed, status: 1'")
            wait("iwctl station vw1 show | grep -E 'State +disconnected'")
            machine.succeed("iw dev vw1 link | grep -F 'Not connected'",
                            f"{sae_ap} set sae_groups 19 | grep -x OK")
        machine.succeed(f"timeout 20 {connect_sae}")
        wait("iwctl station vw1 show | grep -E 'State +connected'")
        machine.succeed(f"iw dev vw1 link | grep 'Connected to {ap0}'",
                        "journalctl -u owd | grep netdev_external_auth_sae_tx_associate")
        wait("journalctl -u sae | grep 'Request anti-clogging token'")
        client_mac = machine.succeed("cat /sys/class/net/vw1/address").strip()
        sta_info = f"{sae_ap} sta {client_mac}"
        wait(f"{sta_info} | grep AUTHORIZED")
        details = machine.succeed(sta_info)
        assert "AKMSuiteSelector=00-0f-ac-8" in details and "[MFP]" in details, details
        assert "sae_group=19" in details, details
        sae_ping = "ping -I vw1 -c 1 -W 2 192.0.2.1"
        invalid_id = "journalctl -u owd -I | grep 'connect-failed, status: 53'"
        machine.succeed("ip addr add 192.0.2.2/24 dev vw1",
                        sae_ping)

        def sae_disconnect() -> None:
            machine.succeed("iwctl station vw1 disconnect")
            wait(f"{sta_info} | grep -x FAIL")

        def sae_reconnect(fresh: bool) -> None:
            machine.succeed("timeout 20 iwctl station vw1 connect vwifi-sae")
            wait(f"{sta_info} | grep AUTHORIZED")
            if fresh:
                machine.succeed(f"{sta_info} | grep -x 'sae_group=19'")
            else:
                machine.fail(f"{sta_info} | grep '^sae_group='")
            machine.succeed(sae_ping)

        with subtest("Reinstall the station PMKSA with only its remaining lifetime"):
            wait(f"grep '^pmksa vw_phy1 {ap0} ' {ctl}")
            stats, entries = pmksa_state()
            first = entries[ap0]
            assert stats["sets"] == 1 and first["eligible"]
            if pmksa_timing:
                # OWD rounds seconds down, then takes a whole percentage
                # of the transmitted lifetime. Allow for both roundings.
                assert first["lifetime"] in (11, 12) and 49 <= first["threshold"] <= 54
                machine.succeed("sleep 1.2")
            else:
                assert first["lifetime"] == first["threshold"] == 0
            sae_disconnect()
            assert pmksa_state()[1][ap0] == first
            sae_reconnect(fresh=False)
            wait("journalctl -u owd -I | grep 'Skipping SAE by using PMKSA cache'")
            stats, entries = pmksa_state()
            reused = entries[ap0]
            assert stats["sets"] == 2 and stats["hits"] == 1 and reused["eligible"]
            if pmksa_timing:
                assert 0 < reused["lifetime"] < first["lifetime"]
                assert 0 < reused["threshold"] < first["threshold"]
                assert 0 <= first["expires_ms"] - reused["expires_ms"] <= 1000
                assert 0 <= first["reauth_ms"] - reused["reauth_ms"] <= 150

        if pmksa_timing:
            with subtest("OWD retires the station entry before expiry with the AP cache intact"):
                wait(f"grep '^pmksa_stats vw_phy1 .*deleted=1 ' {ctl}")
                stats, entries = pmksa_state()
                assert not entries and stats["expired"] == 0
                assert reused["reauth_ms"] <= stats["now_ms"] < reused["expires_ms"]
                machine.succeed(sae_ping, f"{sae_ap} pmksa | grep -i {client_mac}")
                sae_disconnect()
                sae_reconnect(fresh=True)
                machine.fail(invalid_id)
                stats, entries = pmksa_state()
                assert stats["sets"] == 3 and entries[ap0]["eligible"]

        with subtest("An explicit CONNECT works after a station-only FLUSH"):
            machine.succeed("/etc/pmksa vw1 flush", sae_ping)
            assert not pmksa_state()[1]
            sae_disconnect()
            sae_reconnect(fresh=False)
            machine.fail(invalid_id)
            assert pmksa_state()[0]["hits"] == 1

        with subtest("Retry SAE after the AP rejects an otherwise eligible PMKID"):
            sae_disconnect()
            assert pmksa_state()[1][ap0]["eligible"]
            machine.succeed(f"{sae_ap} pmksa_flush | grep -x OK")
            sae_reconnect(fresh=True)
            wait(invalid_id)

        if pmksa_timing:
            with subtest("Keep the authorized link through reauthentication and hard expiry"):
                stats, entries = pmksa_state()
                assert entries[ap0]["eligible"]
                machine.succeed("ping -I vw1 -c 14 -W 1 192.0.2.1 | grep '14 received, 0% packet loss'",
                                f"{sta_info} | grep AUTHORIZED")
                later, remaining = pmksa_state()
                assert later["now_ms"] > entries[ap0]["expires_ms"] and not remaining
                assert later["deleted"] == stats["deleted"] + 1 and later["expired"] == 0
                assert later["sets"] == stats["sets"]
        machine.fail("journalctl -u owd -I | grep 'SET_PMKSA failed'")
    except Exception:
        print(machine.execute("journalctl -b -u owd -u sae; iw dev; dmesg | tail -40")[1])
        raise
    machine.succeed("systemctl stop owd sae", "rm /etc/iwd/main.conf",
                    "rmmod vwifi", "ip netns del sae")
    machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")

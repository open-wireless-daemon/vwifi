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
        machine.succeed("ip addr add 192.0.2.2/24 dev vw1",
                        "ping -I vw1 -c 1 -W 2 192.0.2.1")

        with subtest("Reuse the SAE PMKSA and retry after the AP flushes it"):
            for flush in (False, True):
                machine.succeed("iwctl station vw1 disconnect")
                wait(f"{sta_info} | grep -x FAIL")
                if flush:
                    machine.succeed(f"{sae_ap} pmksa_flush | grep -x OK")
                machine.succeed("timeout 20 iwctl station vw1 connect vwifi-sae")
                wait(f"{sta_info} | grep AUTHORIZED")
                if flush:
                    wait("journalctl -u owd -I | grep 'connect-failed, status: 53'")
                    machine.succeed(f"{sta_info} | grep '^sae_group='")
                else:
                    wait("journalctl -u owd -I | grep 'Skipping SAE by using PMKSA cache'")
                    machine.fail(f"{sta_info} | grep '^sae_group='")
                machine.succeed("ping -I vw1 -c 1 -W 2 192.0.2.1")
    except Exception:
        print(machine.execute("journalctl -b -u owd -u sae; iw dev; dmesg | tail -40")[1])
        raise
    machine.succeed("systemctl stop owd sae", "rmmod vwifi", "ip netns del sae")
    machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")

with subtest("OWD retries OWE after an unsupported group and completes the handshake"):
    machine.succeed("insmod /etc/vwifi.ko station=2", "ip netns add owe",
                    "iw phy vw_phy0 set netns name owe")
    # OWD proposes group 20 first. The AP must reject it with status 77,
    # then supply its own RSN and DH elements for the group 19 retry.
    machine.succeed("""cat >/tmp/owe.conf <<EOF
interface=vw0
driver=nl80211
ctrl_interface=/run/owe
hw_mode=g
channel=1
ssid=vwifi-owe
wpa=2
wpa_key_mgmt=OWE
rsn_pairwise=CCMP
owe_groups=19
EOF""")
    machine.succeed("systemd-run --unit=owe-ap ip netns exec owe "
                    "/run/current-system/sw/bin/hostapd -d /tmp/owe.conf")
    try:
        wait("journalctl -u owe-ap | grep AP-ENABLED")
        machine.succeed("ip -n owe addr add 192.0.2.1/24 dev vw0", "systemctl start owd")
        wait("iwctl station vw1 show")
        machine.succeed("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-owe")
        with subtest("Lost Authentication and Association Requests stop OWE before hostapd"):
            for subtype in ("b0", "00"):
                control(f"mgmt_filter vw_phy1 vw_phy0 {subtype} 1")
                status, output = machine.execute("timeout 10 iwctl station vw1 connect vwifi-owe")
                assert status == 1, (status, output)
                wait("iwctl station vw1 show | grep -E 'State +disconnected'")
                machine.fail("journalctl -u owe-ap | grep 'nl80211: DH event - peer'")
        with subtest("Lose the OWE rejection before it reaches the station"):
            control("mgmt_filter vw_phy0 vw_phy1 10 1")
            status, output = machine.execute("timeout 10 iwctl station vw1 connect vwifi-owe")
            assert status == 1, (status, output)
            wait("journalctl -u owe-ap | grep 'OWE: Update status 77, ie len 0'")
            wait("iwctl station vw1 show | grep -E 'State +disconnected'")
        machine.succeed("timeout 20 iwctl station vw1 connect vwifi-owe")
        wait("journalctl -u owe-ap | grep 'OWE: Update status 77, ie len 0'")
        wait("journalctl -u owe-ap | grep -E 'OWE: Update status 0, ie len [1-9]'")
        wait("iwctl station vw1 show | grep -E 'State +connected'")
        client_mac = machine.succeed("cat /sys/class/net/vw1/address").strip()
        wait(f"hostapd_cli -p /run/owe -i vw0 sta {client_mac} | grep AUTHORIZED")
        machine.succeed("ip addr add 192.0.2.10/24 dev vw1",
                        "ping -I vw1 -c 1 -W 2 192.0.2.1", "iwctl station vw1 disconnect")
        with subtest("Stopping the AP cancels an unanswered OWE request"):
            wait("iwctl station vw1 show | grep -E 'State +disconnected'")
            ap_pid = machine.succeed("systemctl show --value -p MainPID owe-ap").strip()
            machine.succeed("systemctl kill -s SIGSTOP owe-ap")
            try:
                wait(f"grep -E '^State:.*T' /proc/{ap_pid}/status")
                machine.succeed("systemd-run --unit=owe-pending "
                                "/run/current-system/sw/bin/iwctl station vw1 connect vwifi-owe")
                wait("iwctl station vw1 show | grep -E 'State +connecting'")
                machine.succeed("ip -n owe link set vw0 down")
                # AP shutdown should fail the request before the 5 s driver timeout.
                machine.wait_until_succeeds("systemctl is-failed --quiet owe-pending",
                                            timeout=timedelta(seconds=2))
                wait("iwctl station vw1 show | grep -E 'State +disconnected'")
                machine.succeed("iw dev vw1 link | grep 'Not connected'")
            finally:
                machine.succeed("systemctl kill -s SIGCONT owe-ap")
            # The fourth DH request was queued while hostapd was stopped.
            wait("test $(journalctl -u owe-ap | grep -c 'nl80211: DH event - peer') -ge 4")
            machine.succeed("systemctl reset-failed owe-pending")
    except Exception:
        print(machine.execute("journalctl -b -u owd -u owe-ap -u owe-pending; iw dev; dmesg | tail -40")[1])
        raise
    machine.succeed("systemctl stop owd owe-ap", "ip netns del owe", "rmmod vwifi")
    machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")

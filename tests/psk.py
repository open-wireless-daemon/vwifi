with subtest("Offload the WPA2-PSK handshake to the station radio"):
    machine.succeed("insmod /etc/vwifi.ko station=0")
    control(f"add vw_phy0 {ap0}")
    control(f"add vw_phy1 {sta_mac} features=fw_roam,psk_offload")
    control(f"add vw_phy2 {ap2}")
    station_path = station_object_path()
    try:
        machine.succeed("iw phy vw_phy1 info | grep 4WAY_HANDSHAKE_STA_PSK")
        machine.fail("iw phy vw_phy0 info | grep 4WAY_HANDSHAKE_STA_PSK")
        for index, channel in ((0, 1), (2, 6)):
            machine.succeed(f"ip netns add psk{index}",
                            f"iw phy vw_phy{index} set netns name psk{index}")
            start_ap(index, channel, prefix="psk", ssid="vwifi-offload")
        # Both APs can have the same scan rank even with different RSSI.
        control("filter vw_phy2 vw_phy1 0 -1")
        machine.succeed("systemd-run --unit=psk-events iw event", "systemctl start owd")
        wait("iwctl station vw1 show")
        wait("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-offload")
        machine.succeed("timeout 20 iwctl --passphrase test-passphrase station vw1 connect vwifi-offload",
                        "ip addr add 192.0.2.10/24 dev vw1")
        connected(0, ap0, 2412)
        wait("journalctl -u psk-events | grep 'vw1 .*port_authorized'")
        machine.succeed("iwctl known-networks vwifi-offload set-property AutoConnect no")
        machine.succeed(f"hostapd_cli -i vw0 raw REKEY_PTK {sta_mac} | grep OK")
        wait(f"journalctl -u psk0 | grep -c 'EAPOL-4WAY-HS-COMPLETED {sta_mac}' | grep -x 2")
        machine.succeed("hostapd_cli -i vw0 raw REKEY_GTK | grep OK")
        wait("journalctl -u psk0 | grep 'group key handshake completed'")
        connected(0, ap0, 2412)
        control("filter vw_phy2 vw_phy1 0 0")
        control(f"roam vw_phy1 {ap2} 2000")
        machine.succeed("hostapd_cli -i vw2 chan_switch 3 2417 | grep -x OK")
        wait("journalctl -u psk2 | grep 'AP-CSA-FINISHED freq=2417'")
        connected(2, ap2, 2417)
        wait("journalctl -u psk-events | grep -c 'vw1 .*port_authorized' | grep -x 2")
        machine.succeed("iwctl station vw1 disconnect")

        # A dropped M2 must not leave either side authorized or result
        # in a successful CONNECT, even temporarily.
        for index in (0, 2):
            control(f"filter vw_phy1 vw_phy{index} 0x888e -1")
        result, output = machine.execute("timeout 20 iwctl station vw1 connect vwifi-offload")
        assert result not in (0, 124), output
        wait("journalctl -u psk-events | grep 'vw1 .*timed out to '")
        wait("iw dev vw1 link | grep 'Not connected'")
        machine.succeed("journalctl -u psk-events | grep -c 'vw1 .*port_authorized' | grep -x 2",
                        "journalctl -u psk-events | grep -c 'vw1 .*connected to ' | grep -x 1")
        for index in (0, 2):
            machine.fail(f"hostapd_cli -i vw{index} sta {sta_mac} | grep AUTHORIZED")
            control(f"filter vw_phy1 vw_phy{index} 0x888e 0")
        machine.succeed("systemctl stop owd psk0 psk2 psk-events",
                        "ip netns del psk0", "ip netns del psk2", "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
        machine.fail("dmesg | grep 'vwifi_pending_timeout .*deprecated workqueue'")
    except Exception:
        print(machine.execute("journalctl -b -u owd -u psk0 -u psk2 -u psk-events; "
                              "iw dev; iw dev vw1 link; dmesg | tail -40")[1])
        raise

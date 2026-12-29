def start_ft_ap(index: int, channel: int, *, ap_mlme: bool = False) -> None:
    nas = f"ft-nas-{index}".encode()
    r1kh = bytes.fromhex(f"0210203040{index:02x}")
    settings = f"""mobility_domain=1234
nas_identifier={nas.decode()}
r1_key_holder={r1kh.hex()}
ft_over_ds=0
ft_psk_generate_local=1"""

    # With device AP SME hostapd passes only its extra association response
    # IEs to the driver. Provide the initial MDIE and FTIE with the same key
    # holder IDs used by the authenticator. Neither ID is the BSSID.
    if not ap_mlme:
        mde = bytes.fromhex("3603123400")
        fixed = bytes(2 + 16 + 32 + 32)  # MIC control, MIC and two nonces
        body = fixed + b"\x01\x06" + r1kh + bytes([3, len(nas)]) + nas
        fte = bytes([55, len(body)]) + body
        settings += f"\nassocresp_elements={(mde + fte).hex()}"
    start_ap(index, channel, prefix="ft-ap", ssid="vwifi-ft", key_mgmt="FT-PSK",
             extra=settings)


with subtest("Offload the initial FT-PSK handshake and an over-the-air FT roam"):
    machine.succeed("insmod /etc/vwifi.ko station=0")
    control(f"add ft-ap0 {ap0}")
    control(f"add ft-sta {sta_mac} features=fw_roam,psk_offload")
    control(f"add ft-ap2 {ap2} features=ap_mlme")
    ft_target = "00:76:77:33:00:00"
    control(f"add ft-ap3 {ft_target} features=ap_mlme")
    station_path = station_object_path()
    try:
        for index, channel in ((0, 1), (2, 6)):
            name = f"ft-ap{index}"
            machine.succeed(f"ip netns add {name}",
                            f"iw phy {name} set netns name {name}")
            start_ft_ap(index, channel, ap_mlme=index == 2)
        machine.succeed("ip netns add ft-ap3", "iw phy ft-ap3 set netns name ft-ap3",
                        "systemd-run --unit=ft-events iw event")
        control("filter ft-ap2 ft-sta 0 -1")
        machine.succeed("systemctl start owd")
        wait("iwctl station vw1 show")
        wait("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-ft")
        machine.succeed("timeout 20 iwctl --passphrase test-passphrase station vw1 connect vwifi-ft",
                        "ip addr add 192.0.2.10/24 dev vw1")
        connected(0, ap0, 2412)
        machine.succeed(f"hostapd_cli -i vw0 sta {sta_mac} | grep 'AKMSuiteSelector=00-0f-ac-4'",
                        "journalctl -u ft-ap0 | grep 'pairwise key handshake completed'")

        # Get the initial association response from hostapd directly.
        machine.succeed("iwctl station vw1 disconnect")
        wait("iwctl station vw1 show | grep -E 'State +disconnected'")
        control("filter ft-ap0 ft-sta 0 -1")
        control("filter ft-ap2 ft-sta 0 0")
        wait("iwctl station vw1 scan")
        wait("iwctl station vw1 show | grep -E 'Scanning +no'")
        machine.succeed("timeout 20 iwctl station vw1 connect vwifi-ft")
        connected(2, ap2, 2437)
        machine.succeed(f"hostapd_cli -i vw2 sta {sta_mac} | grep 'AKMSuiteSelector=00-0f-ac-4'",
                        "journalctl -u ft-ap2 | grep 'pairwise key handshake completed'")
        # A device AP SME cannot return the authenticated response.
        control("filter ft-ap0 ft-sta 0 0")
        error = machine.fail(f"bash -c 'echo roam ft-sta {ap0} > {ctl}' 2>&1")
        assert "Operation not supported" in error, error
        machine.fail(f"ip netns exec ft-ap0 iw dev vw0 station get {sta_mac}")
        connected(2, ap2, 2437)
        # The target runs hostapd's MLME. Require FT authentication and
        # reassociation to succeed without another EAPOL exchange.
        start_ft_ap(3, 11, ap_mlme=True)
        control("filter ft-sta ft-ap3 0x888e -1")
        control("filter ft-ap3 ft-sta 0x888e -1")
        # A lost Reassociation Response must leave the old AP in use.
        machine.succeed("hostapd_cli -i vw3 raw LOG_LEVEL DEBUG | grep OK")
        control("mgmt_filter ft-ap3 ft-sta 30 1")
        control(f"roam ft-sta {ft_target}")
        wait("journalctl -u ft-ap3 | grep 'Frame TX status event .*stype=3 .*ack=0'")
        wait("journalctl -u ft-ap3 | grep 'DEL_STATION vw3 .*0 (Success)'")
        connected(2, ap2, 2437)
        machine.fail(f"hostapd_cli -i vw3 sta {sta_mac} | grep AUTHORIZED")
        machine.fail("journalctl -u ft-events | grep 'vw1 .*roamed to '")
        machine.succeed("hostapd_cli -i vw3 raw LOG_LEVEL INFO | grep OK")
        control(f"roam ft-sta {ft_target}")
        connected(3, ft_target, 2462)
        machine.succeed(f"hostapd_cli -i vw3 sta {sta_mac} | grep -x 'auth_alg=2'",
                        f"hostapd_cli -i vw3 sta {sta_mac} | grep 'AKMSuiteSelector=00-0f-ac-4'")
        wait(f"journalctl -u ft-events | grep 'vw1 .*roamed to {ft_target}'")
        wait("journalctl -u owd -I | grep 'old: fw-roaming, new: connected'")
        machine.fail(f"ip netns exec ft-ap2 iw dev vw2 station get {sta_mac}")
        wait(f"hostapd_cli -i vw2 sta {sta_mac} | grep -x FAIL")
        control("filter ft-sta ft-ap2 0x888e -1")
        control("filter ft-ap2 ft-sta 0x888e -1")
        control(f"roam ft-sta {ap2}")
        connected(2, ap2, 2437)
        machine.succeed(f"hostapd_cli -i vw2 sta {sta_mac} | grep -x 'auth_alg=2'")
        wait(f"journalctl -u ft-events | grep 'vw1 .*roamed to {ap2}'")
        wait("journalctl -u ft-events | grep -c 'vw1 .*port_authorized' | grep -x 4")
        wait(f"hostapd_cli -i vw3 sta {sta_mac} | grep -x FAIL")
        control("filter ft-sta ft-ap2 0x888e 0")
        control("filter ft-ap2 ft-sta 0x888e 0")
        machine.succeed(f"hostapd_cli -i vw2 raw REKEY_PTK {sta_mac} | grep OK")
        wait(f"journalctl -u ft-ap2 | grep -c 'EAPOL-4WAY-HS-COMPLETED {sta_mac}' | grep -x 2")
        connected(2, ap2, 2437)
        machine.succeed("iwctl station vw1 disconnect", "systemctl stop owd ft-ap0 ft-ap2 ft-ap3 ft-events",
                        "ip netns del ft-ap0", "ip netns del ft-ap2", "ip netns del ft-ap3",
                        "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
    except Exception:
        print(machine.execute("journalctl -b -u owd -u ft-ap0 -u ft-ap2 -u ft-ap3 -u ft-events; "
                              "iw dev; iw dev vw1 link; dmesg | tail -40")[1])
        raise

def start_ft_ap(index: int, channel: int) -> None:
    # With device AP SME hostapd passes only its extra association response
    # IEs to the driver. Provide the initial MDIE and FTIE with the same key
    # holder IDs used by the authenticator. Neither ID is the BSSID.
    nas = f"ft-nas-{index}".encode()
    r1kh = bytes.fromhex(f"0210203040{index:02x}")
    mde = bytes.fromhex("3603123400")
    fixed = bytes(2 + 16 + 32 + 32)  # MIC control, MIC and two nonces
    body = fixed + b"\x01\x06" + r1kh + bytes([3, len(nas)]) + nas
    fte = bytes([55, len(body)]) + body
    start_ap(index, channel, prefix="ft-ap", ssid="vwifi-ft", key_mgmt="FT-PSK",
             extra=f"""mobility_domain=1234
nas_identifier={nas.decode()}
r1_key_holder={r1kh.hex()}
ft_over_ds=0
ft_psk_generate_local=1
assocresp_elements={(mde + fte).hex()}""")


with subtest("Offload the initial FT-PSK four-way handshake"):
    machine.succeed("insmod /etc/vwifi.ko station=0")
    control(f"add ft-ap0 {ap0}")
    control(f"add ft-sta {sta_mac} features=fw_roam,psk_offload")
    control(f"add ft-ap2 {ap2}")
    station_path = station_object_path()
    try:
        for index, channel in ((0, 1), (2, 6)):
            name = f"ft-ap{index}"
            machine.succeed(f"ip netns add {name}",
                            f"iw phy {name} set netns name {name}")
            start_ft_ap(index, channel)
        control("signal ft-sta ft-ap0 -35")
        control("signal ft-sta ft-ap2 -65")
        machine.succeed("systemctl start owd")
        wait("iwctl station vw1 show")
        machine.succeed("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-ft")
        machine.succeed("timeout 20 iwctl --passphrase test-passphrase station vw1 connect vwifi-ft",
                        "ip addr add 192.0.2.10/24 dev vw1")
        connected(0, ap0, 2412)
        machine.succeed(f"hostapd_cli -i vw0 sta {sta_mac} | grep 'AKMSuiteSelector=00-0f-ac-4'",
                        "journalctl -u ft-ap0 | grep 'pairwise key handshake completed'")

        # Firmware cannot yet complete FT reassociation with AP SME. It
        # must neither notify a successful roam nor tear down the old link.
        error = machine.fail(f"bash -c 'echo roam ft-sta {ap2} > {ctl}' 2>&1")
        assert "Operation not supported" in error, error
        machine.fail(f"ip netns exec ft-ap2 iw dev vw2 station get {sta_mac}")
        connected(0, ap0, 2412)
        # A fresh association to the other AP uses its own key holder IDs.
        machine.succeed("iwctl station vw1 disconnect", "systemctl stop ft-ap0")
        wait("iwctl station vw1 show | grep -E 'State +disconnected'")
        control("signal ft-sta ft-ap2 -30")
        machine.succeed("iwctl station vw1 scan")
        wait("iwctl station vw1 show | grep -E 'Scanning +no'")
        machine.succeed("timeout 20 iwctl station vw1 connect vwifi-ft")
        connected(2, ap2, 2437)
        machine.succeed(f"hostapd_cli -i vw2 sta {sta_mac} | grep 'AKMSuiteSelector=00-0f-ac-4'",
                        "journalctl -u ft-ap2 | grep 'pairwise key handshake completed'")
        machine.succeed("iwctl station vw1 disconnect", "systemctl stop owd ft-ap2",
                        "ip netns del ft-ap0", "ip netns del ft-ap2", "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
    except Exception:
        print(machine.execute("journalctl -b -u owd -u ft-ap0 -u ft-ap2; "
                              "iw dev; iw dev vw1 link; dmesg | tail -40")[1])
        raise

with subtest("Offload the 802.1X four-way handshake after EAP"):
    machine.succeed("insmod /etc/vwifi.ko station=0")
    control(f"add vw_phy0 {ap0}")
    control(f"add vw_phy1 {sta_mac} features=fw_roam,1x_offload")
    control(f"add vw_phy2 {ap2}")
    ttls_ap = "00:76:77:33:00:00"
    control(f"add vw_phy3 {ttls_ap}")
    station_path = station_object_path()
    try:
        machine.succeed("iw phy vw_phy1 info | grep 4WAY_HANDSHAKE_STA_1X")
        machine.fail("iw phy vw_phy0 info | grep 4WAY_HANDSHAKE_STA_1X")
        for index, channel in ((0, 1), (2, 6), (3, 11)):
            machine.succeed(f"ip netns add eap{index}",
                            f"iw phy vw_phy{index} set netns name eap{index}")
            settings = """ieee8021x=1
eap_server=1
eap_user_file=/etc/eap/users
ca_cert=/etc/eap/certs/cert-ca.pem
server_cert=/etc/eap/certs/cert-server.pem
private_key=/etc/eap/certs/cert-server-key.pem"""
            if index == 3:
                # The timer also asks hostapd to start another four-way
                # handshake. EAPOL_REAUTH alone only repeats EAP.
                settings += "\neap_reauth_period=3"
            start_ap(index, channel, prefix="eap",
                     ssid="TTLSOffload" if index == 3 else "TLSOffload",
                     key_mgmt="WPA-EAP", extra=settings)
        control("filter vw_phy2 vw_phy1 0 -1")
        machine.succeed("systemd-run --unit=eap-events iw event", "mkdir -p /var/lib/iwd")

        def eap_start(ssid: str, settings: str) -> str:
            machine.succeed(f"""cat >/var/lib/iwd/{ssid}.8021x <<EOF
[Security]
{settings}

[Settings]
AutoConnect=False
EOF""", "systemctl start owd")
            wait("iwctl station vw1 show")
            wait("iwctl station vw1 scan")
            wait(f"iwctl station vw1 get-networks | grep {ssid}")
            return f"timeout 20 iwctl station vw1 connect {ssid}"

        port_events = "journalctl -u eap-events | grep -c 'vw1 .*port_authorized'"

        def eap_handshake(index: int, count: int, ports: int) -> None:
            # OWD can report success on SET_PMK before hostapd accepts M4.
            # The TTLS timer keeps running while we poll a busy guest.
            op = "-ge" if index == 3 else "-eq"
            for event in ("CTRL-EVENT-EAP-SUCCESS", "EAPOL-4WAY-HS-COMPLETED"):
                events = f"journalctl -u eap{index} | grep -c '{event} {sta_mac}'"
                wait(f"test $({events}) {op} {count}")
            wait(f"test $({port_events}) {op} {ports}")
            address, freq = {0: (ap0, 2412), 2: (ap2, 2437), 3: (ttls_ap, 2462)}[index]
            connected(index, address, freq)

        ttls = """EAP-Method=TTLS
EAP-Identity=ttls@example.com
EAP-TTLS-CACert=/etc/eap/certs/cert-ca.pem
EAP-TTLS-Phase2-Method=Tunneled-PAP
EAP-TTLS-Phase2-Identity=ttls-pap-phase2@example.com
EAP-TTLS-Phase2-Password="""
        with subtest("Reject an incorrect EAP-TTLS password"):
            eap_connect = eap_start("TTLSOffload", ttls + "IncorrectPassword")
            result, output = machine.execute(eap_connect)
            assert result == 1, (result, output)
            wait(f"journalctl -u eap3 | grep 'CTRL-EVENT-EAP-FAILURE {sta_mac}'")
            wait("iwctl station vw1 show | grep -E 'State +disconnected'")
            wait("iw dev vw1 link | grep 'Not connected'")
            machine.fail("journalctl -u eap-events | grep 'vw1 .*port_authorized'",
                         f"hostapd_cli -i vw3 sta {sta_mac} | grep AUTHORIZED")
            machine.succeed("systemctl stop owd")

        with subtest("Repeat EAP-TTLS and the four-way handshake on a live link"):
            eap_connect = eap_start("TTLSOffload", ttls + "Password")
            machine.succeed(eap_connect, "ip addr replace 192.0.2.10/24 dev vw1")
            eap_handshake(3, 1, 1)
            eap_handshake(3, 2, 2)
            # Both EAP exchanges belong to one association.
            machine.succeed(f"journalctl -u eap-events | grep -c 'connected to {ttls_ap}' | grep -x 2")
            machine.succeed("iwctl station vw1 disconnect", "systemctl stop owd")
            ttls_ports = int(machine.succeed(port_events))

        with subtest("Reconnect with EAP-TLS and authenticate again on a firmware roam"):
            eap_connect = eap_start("TLSOffload", """EAP-Method=TLS
EAP-Identity=tls@example.com
EAP-TLS-CACert=/etc/eap/certs/cert-ca.pem
EAP-TLS-ClientCert=/etc/eap/certs/cert-client.pem
EAP-TLS-ClientKey=/etc/eap/certs/cert-client-key-pkcs8.pem""")
            machine.succeed(eap_connect, "ip addr replace 192.0.2.10/24 dev vw1")
            eap_handshake(0, 1, ttls_ports + 1)
            machine.succeed("iwctl station vw1 disconnect")
            wait(f"hostapd_cli -i vw0 sta {sta_mac} | grep -x FAIL")
            # Let linkwatch deactivate the TX queue before reconnecting.
            # A lost first reply would make hostapd repeat Request/Identity.
            wait("grep -x down /sys/class/net/vw1/operstate")
            machine.succeed(eap_connect)
            eap_handshake(0, 2, ttls_ports + 2)
            machine.succeed(f"hostapd_cli -i vw0 sta {sta_mac} | "
                            "grep -x dot1xAuthEapolReqIdFramesTx=1")
            control("filter vw_phy2 vw_phy1 0 0")
            control(f"roam vw_phy1 {ap2} 200")
            eap_handshake(2, 1, ttls_ports + 3)
            machine.fail(f"hostapd_cli -i vw0 sta {sta_mac} | grep AUTHORIZED")

        with subtest("Keep the link if hostapd renews EAP alone"):
            machine.succeed(f"hostapd_cli -i vw2 raw EAPOL_REAUTH {sta_mac} | grep -x OK")
            wait(f"journalctl -u eap2 | grep -c 'CTRL-EVENT-EAP-SUCCESS {sta_mac}' | grep -x 2")
            # Keep traffic flowing past the five-second handshake timeout.
            machine.succeed("ping -I vw1 -c 7 -W 2 192.0.2.3",
                            f"journalctl -u eap2 | grep -c 'EAPOL-4WAY-HS-COMPLETED {sta_mac}' | grep -x 1",
                            f"{port_events} | grep -x {ttls_ports + 3}")
            connected(2, ap2, 2437)
            machine.succeed("iwctl station vw1 disconnect")

        machine.succeed("systemctl stop owd eap0 eap2 eap3 eap-events",
                        "ip netns del eap0", "ip netns del eap2", "ip netns del eap3",
                        "rmmod vwifi")
        machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
    except Exception:
        print(machine.execute("journalctl -b -u owd -u eap0 -u eap2 -u eap3 -u eap-events; "
                              "iw dev; iw dev vw1 link; dmesg | tail -40")[1])
        raise

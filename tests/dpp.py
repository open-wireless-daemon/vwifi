import shlex

with subtest("Provision OWD over DPP after losing the first Authentication Response"):
    machine.succeed("insmod /etc/vwifi.ko station=3")
    machine.succeed("""cat >/tmp/dpp-ap.conf <<EOF
interface=vw2
driver=nl80211
hw_mode=g
channel=6
ssid=vwifi-dpp
wpa=2
wpa_passphrase=test-passphrase
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
EOF
cat >/tmp/dpp.conf <<EOF
ctrl_interface=/run/dpp
p2p_disabled=1
pmf=2
dpp_config_processing=2
EOF""")
    machine.succeed("systemd-run --unit=dpp-ap hostapd /tmp/dpp-ap.conf",
                    "systemd-run --unit=configurator wpa_supplicant -Dnl80211 -i vw0 -c /tmp/dpp.conf",
                    "systemctl start owd")
    cli = "wpa_cli -p /run/dpp -i vw0"
    wait(f"{cli} ping | grep PONG")
    wait("journalctl -u dpp-ap | grep AP-ENABLED")
    wait("iwctl station vw1 show")
    # Let DPP initiate the connection. Otherwise OWD also queues an
    # autoconnect scan that can run after association, when cfg80211
    # rejects a randomized source address.
    machine.succeed("iwctl station vw1 disconnect")
    path = station_object_path()
    try:
        control("mgmt_filter vw_phy1 vw_phy0 d0 1 24 0409506f9a1a0101")
        reply = machine.succeed(f"busctl call net.connman.iwd {path} "
                                "net.connman.iwd.DeviceProvisioning StartEnrollee")
        uri = shlex.split(reply)[1]
        machine.succeed(f"{cli} raw DPP_CONFIGURATOR_ADD | grep -E '^[0-9]+$'")
        peer_id = machine.succeed(f"{cli} raw DPP_QR_CODE {shlex.quote(uri)}").strip()
        assert peer_id.isdecimal(), peer_id
        machine.succeed(f"{cli} raw DPP_AUTH_INIT peer={peer_id} conf=sta-psk "
                        f"ssid={'vwifi-dpp'.encode().hex()} pass={'test-passphrase'.encode().hex()} | grep OK")
        wait("journalctl -u owd | grep 'dpp_mlme_notify() No ACK from peer'")
        wait("journalctl -u configurator | grep DPP-AUTH-SUCCESS")
        wait("journalctl -u configurator | grep DPP-CONF-SENT")
        wait(f"iw dev vw1 link | grep 'Connected to {ap2}'")
        wait("iwctl station vw1 show | grep -E 'State +connected'")
    except Exception:
        print(machine.execute("journalctl -b -u owd -u configurator -u dpp-ap; iw dev; dmesg | tail -40")[1])
        raise
    machine.succeed("systemctl stop owd configurator dpp-ap", "rmmod vwifi")
    machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")

machine.succeed("insmod /etc/vwifi.ko station=3")
try:
    with subtest("OWD queries a Hotspot 2.0 AP over GAS before associating"):
        machine.succeed("""mkdir -p /etc/iwd
cat >/etc/iwd/main.conf <<EOF
[General]
DisableANQP=false
EOF
cat >/tmp/hotspot.conf <<EOF
interface=vw2
driver=nl80211
ctrl_interface=/run/hostapd
hw_mode=g
channel=11
ssid=vwifi-hotspot
wpa=2
rsn_pairwise=CCMP
wpa_key_mgmt=WPA-EAP
ieee80211w=1
ieee8021x=1
eap_server=1
interworking=1
access_network_type=14
internet=1
nai_realm=1,example.com,13[5:6],21[2:4][5:7]
hs20=1
EOF""")
        machine.succeed("systemd-run --unit=hotspot hostapd /tmp/hotspot.conf")
        wait("journalctl -u hotspot | grep AP-ENABLED")
        machine.succeed("systemctl start owd")
        wait("iwctl station vw1 show")
        machine.succeed("iwctl station vw1 scan")
        wait(f"journalctl -u owd | grep 'ANQP response received from {ap2}'")
        machine.succeed("iw dev vw1 link | grep 'Not connected'")

    with subtest("A hostapd beacon request triggers a report from OWD"):
        machine.succeed("""cat >/tmp/rrm.conf <<EOF
interface=vw0
driver=nl80211
ctrl_interface=/run/hostapd
hw_mode=a
channel=36
ssid=vwifi-rrm
wpa=2
rsn_pairwise=CCMP
wpa_passphrase=test-passphrase
wpa_key_mgmt=WPA-PSK
ieee80211n=1
ht_capab=[HT40+]
rrm_beacon_report=1
EOF""")
        machine.succeed("systemd-run --unit=rrm hostapd /tmp/rrm.conf")
        wait("journalctl -u rrm | grep AP-ENABLED")
        machine.succeed("iwctl station vw1 scan")
        wait("iwctl station vw1 get-networks | grep vwifi-rrm")
        machine.succeed("timeout 20 iwctl --passphrase test-passphrase station vw1 connect vwifi-rrm")
        client_mac = machine.succeed("cat /sys/class/net/vw1/address").strip()
        wait(f"hostapd_cli -i vw0 sta {client_mac} | grep AUTHORIZED")
        # Ask for an active measurement on channel 11, where vw2 is operating.
        machine.succeed(f"hostapd_cli -i vw0 req_beacon {client_mac} 510b0000000001ffffffffffff020100")
        wait(f"journalctl -u rrm | grep 'BEACON-RESP-RX {client_mac} .* 00 .*007677320000'")
    machine.succeed("systemctl stop owd rrm hotspot", "rmmod vwifi")
    machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")
except Exception:
    print(machine.execute("journalctl -b -u owd -u rrm -u hotspot --no-pager; "
                          "iw dev; iw dev vw1 scan dump; dmesg | tail -60")[1])
    raise

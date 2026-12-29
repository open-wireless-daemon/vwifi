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
        machine.succeed("timeout 20 iwctl --passphrase test-passphrase station vw1 connect vwifi-sae")
        wait("iwctl station vw1 show | grep -E 'State +connected'")
        machine.succeed(f"iw dev vw1 link | grep 'Connected to {ap0}'",
                        "journalctl -u owd | grep netdev_external_auth_sae_tx_associate")
        wait("journalctl -u sae | grep 'Request anti-clogging token'")
        client_mac = machine.succeed("cat /sys/class/net/vw1/address").strip()
        sta_info = f"hostapd_cli -p /run/hostapd -i vw0 sta {client_mac}"
        wait(f"{sta_info} | grep AUTHORIZED")
        details = machine.succeed(sta_info)
        assert "AKMSuiteSelector=00-0f-ac-8" in details and "[MFP]" in details, details
        machine.succeed("ip addr add 192.0.2.2/24 dev vw1",
                        "ping -I vw1 -c 1 -W 2 192.0.2.1")
    except Exception:
        print(machine.execute("journalctl -b -u owd -u sae; iw dev; dmesg | tail -40")[1])
        raise
    machine.succeed("systemctl stop owd sae", "rmmod vwifi", "ip netns del sae")
    machine.fail("dmesg | grep -E 'BUG:|WARNING:|Oops:|Call trace:'")

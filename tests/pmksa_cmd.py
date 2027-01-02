"""Issue station PMKSA commands in the guest without a supplicant."""
import socket
import struct
import sys

from pyroute2.netlink import NLM_F_ACK, NLM_F_REQUEST
from pyroute2.netlink.nl80211 import NL80211, NL80211_NAMES, nl80211cmd

dev, command, *args = sys.argv[1:]
msg = nl80211cmd()
msg["cmd"] = NL80211_NAMES[f"NL80211_CMD_{command.upper()}_PMKSA"]
attrs = [("NL80211_ATTR_IFINDEX", socket.if_nametoindex(dev))]
if args:
    attrs.append(("NL80211_ATTR_MAC", args[0]))
if len(args) >= 2:
    # Change only the last byte to exercise the full identifier comparison.
    attrs.append(("NL80211_ATTR_PMKID", int(args[1]).to_bytes(16, "big")))
if command == "set":
    attrs.append(("NL80211_ATTR_PMK", bytes(32)))
    if len(args) == 4:
        attrs.append(("NL80211_ATTR_PMK_LIFETIME", struct.pack("=I", int(args[2]))))
        attrs.append(("NL80211_ATTR_PMK_REAUTH_THRESHOLD", bytes([int(args[3])])))
msg["attrs"] = attrs
with NL80211() as nl:
    nl.bind()
    tuple(nl.nlm_request(msg, nl.prid, NLM_F_REQUEST | NLM_F_ACK))

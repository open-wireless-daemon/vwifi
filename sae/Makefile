# Use the same SAE implementation as the test peer, without its driver
# interface or event loop. HOSTAP names the root of the hostap checkout.
src = $(HOSTAP)/src
sources = common/sae.c common/wpa_common.c common/dragonfly.c \
          crypto/crypto_openssl.c crypto/sha256-prf.c crypto/sha256-kdf.c \
          crypto/dh_groups.c utils/wpabuf.c utils/os_unix.c utils/common.c
CPPFLAGS += -I$(src) -I$(src)/utils -DCONFIG_SAE -DCONFIG_ECC -DCONFIG_SHA256 \
            -DCONFIG_NO_RANDOM_POOL -DCONFIG_NO_STDOUT_DEBUG \
            -DOPENSSL_SUPPRESS_DEPRECATED
CFLAGS += -O2 -ffunction-sections -fdata-sections
LDLIBS += -lcrypto

vwifi-sae: firmware.c protocol.h $(addprefix $(src)/,$(sources))
	$(CC) $(CPPFLAGS) $(CFLAGS) $(filter %.c,$^) $(LDFLAGS) \
		-Wl,--gc-sections $(LDLIBS) -o $@

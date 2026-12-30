/* One open of debugfs/vwifi/sae serves one authentication. All fields
 * except the contents of an Authentication frame are in host byte order.
 */
#ifndef VWIFI_SAE_PROTOCOL_H
#define VWIFI_SAE_PROTOCOL_H

enum vwifi_sae_op {
    VWIFI_SAE_BEGIN,
    VWIFI_SAE_COMMIT = 1,
    VWIFI_SAE_CONFIRM = 2,
    VWIFI_SAE_ACCEPT,
};

struct vwifi_sae_request {
    u8 sta[6], ap[6];
    u8 h2e, ssid_len, password_len;
    u8 ssid[32], password[128];
};

struct vwifi_sae_msg {
    u16 op, status, len;
    union {
        struct vwifi_sae_request request;
        u8 data[512];
        struct {
            u8 pmk[32], pmkid[16];
        } keys;
    };
};

#endif

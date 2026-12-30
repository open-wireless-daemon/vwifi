/* SAE for a vwifi station. Hostap provides the group operations, password
 * element derivation, Commit and Confirm. Only the driver talks to the AP.
 */
#include <fcntl.h>

#include "utils/includes.h"

#include "utils/common.h"

#include "common/ieee802_11_defs.h"
#include "common/sae.h"
#include "common/wpa_common.h"
#include "protocol.h"

static int prepare(struct sae_data *sae, const struct vwifi_sae_request *r)
{
    int groups[] = {19, 0};
    struct sae_pt *pt;
    int err;

    if (sae_set_group(sae, groups[0]) < 0)
        return -1;
    sae->akmp = WPA_KEY_MGMT_SAE;
    if (!r->h2e)
        return sae_prepare_commit(r->sta, r->ap, r->password, r->password_len,
                                  sae);

    pt = sae_derive_pt(groups, r->ssid, r->ssid_len, r->password,
                       r->password_len, NULL, 0);
    if (!pt)
        return -1;
    err = sae_prepare_commit_pt(sae, pt, r->sta, r->ap, NULL, NULL);
    sae_deinit_pt(pt);
    return err;
}

static struct wpabuf *challenge(const struct vwifi_sae_msg *msg, bool h2e)
{
    const u8 *token = msg->data + 2;
    size_t len;

    if (msg->len <= 2 || WPA_GET_LE16(msg->data) != 19)
        return NULL;
    len = msg->len - 2;
    if (h2e) {
        if (len < 4 || token[0] != WLAN_EID_EXTENSION || token[1] != len - 2 ||
            token[2] != WLAN_EID_EXT_ANTI_CLOGGING_TOKEN)
            return NULL;
        token += 3;
        len -= 3;
    }
    return len <= 254 ? wpabuf_alloc_copy(token, len) : NULL;
}

static int exchange(int fd, struct sae_data *sae, struct vwifi_sae_msg *msg)
{
    int groups[] = {19, 0};
    struct wpabuf *token = NULL;
    int status =
        sae->h2e ? WLAN_STATUS_SAE_HASH_TO_ELEMENT : WLAN_STATUS_SUCCESS;

    for (;;) {
        struct wpabuf *buf = wpabuf_alloc(SAE_COMMIT_MAX_LEN);
        int err;

        if (sae->state == SAE_CONFIRMED) {
            msg->op = VWIFI_SAE_CONFIRM;
            msg->status = WLAN_STATUS_SUCCESS;
            err = buf ? sae_write_confirm(sae, buf) : -1;
        } else {
            msg->op = VWIFI_SAE_COMMIT;
            msg->status = status;
            err = buf ? sae_write_commit(sae, buf, token, NULL, 0) : -1;
            wpabuf_free(token);
            token = NULL;
            sae->state = SAE_COMMITTED;
        }
        if (err || wpabuf_len(buf) > sizeof(msg->data)) {
            wpabuf_free(buf);
            return -1;
        }
        msg->len = wpabuf_len(buf);
        memcpy(msg->data, wpabuf_head(buf), msg->len);
        wpabuf_free(buf);
        if (write(fd, msg, sizeof(*msg)) != sizeof(*msg) ||
            read(fd, msg, sizeof(*msg)) != sizeof(*msg))
            return -1;
        if (sae->state == SAE_CONFIRMED) {
            if (msg->op != VWIFI_SAE_CONFIRM || msg->status ||
                sae_check_confirm(sae, msg->data, msg->len, NULL) ||
                sae->pmk_len != sizeof(msg->keys.pmk))
                return -1;
            msg->op = VWIFI_SAE_ACCEPT;
            memcpy(msg->keys.pmk, sae->pmk, sizeof(msg->keys.pmk));
            memcpy(msg->keys.pmkid, sae->pmkid, sizeof(msg->keys.pmkid));
            return write(fd, msg, sizeof(*msg)) == sizeof(*msg) ? 0 : -1;
        }
        if (msg->op != VWIFI_SAE_COMMIT)
            return -1;
        if (msg->status == WLAN_STATUS_ANTI_CLOGGING_TOKEN_REQ) {
            token = challenge(msg, sae->h2e);
            if (!token)
                return -1;
            continue;
        }
        if (msg->status != status ||
            sae_parse_commit(sae, msg->data, msg->len, NULL, NULL, groups,
                             sae->h2e, NULL) ||
            sae_process_commit(sae))
            return -1;
        sae->state = SAE_CONFIRMED;
    }
}

int main(void)
{
    for (;;) {
        struct vwifi_sae_msg msg;
        struct sae_data sae = {};
        int fd = open("/sys/kernel/debug/vwifi/sae", O_RDWR | O_CLOEXEC);

        if (fd < 0) {
            perror("vwifi-sae");
            return 1;
        }
        if (read(fd, &msg, sizeof(msg)) != sizeof(msg) ||
            msg.op != VWIFI_SAE_BEGIN) {
            perror("vwifi-sae: read");
            close(fd);
            return 1;
        }
        if (!prepare(&sae, &msg.request)) {
            forced_memzero(&msg, sizeof(msg));
            exchange(fd, &sae, &msg);
        }
        forced_memzero(&msg, sizeof(msg));
        sae_clear_data(&sae);
        /* Closing without an accepted Confirm rejects this connection. */
        close(fd);
    }
}

#include <crypto/aes.h>
#include <crypto/algapi.h>
#include <crypto/hash.h>
#include <crypto/sha1.h>
#include <crypto/sha2.h>
#include <linux/debugfs.h>
#include <linux/etherdevice.h>
#include <linux/hashtable.h>
#if __has_include(<linux/hex.h>)
#include <linux/hex.h>
#endif
#include <linux/hrtimer.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/nsproxy.h>
#include <linux/platform_device.h>
#include <linux/random.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/timer.h>
#if __has_include(<linux/unaligned.h>)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif
#include <linux/version.h>
#include <linux/virtio.h>
#include <linux/virtio_config.h>
#include <linux/virtio_ids.h>
#include <linux/workqueue.h>
#include <net/cfg80211.h>
#include <net/netns/generic.h>
#include <net/sch_generic.h>
#include <uapi/linux/virtio_net.h>

#include <linux/netlink.h>
#include <net/sock.h>

#include "sae/protocol.h"

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("National Cheng Kung University, Taiwan");
MODULE_DESCRIPTION("virtual cfg80211 driver");

#define NAME_PREFIX "vw"
#define NDEV_NAME NAME_PREFIX "%d"

#define VWIFI_WIPHY_NAME_LEN (NL80211_WIPHY_NAME_MAXLEN + 1)
#define VWIFI_WIPHY_PREFIX "vw_phy"

#define DOT11_MGMT_HDR_LEN 24      /* d11 management header len */
#define DOT11_BCN_PRB_FIXED_LEN 12 /* beacon/probe fixed length */

#define MAX_PROBED_SSIDS 69
#define IE_MAX_LEN 512

#define VWIFI_MAX_PMKIDS 16
#define VWIFI_STATUS_INVALID_PMKID 53

#define VWIFI_HS20_INDICATION 0x10
#define VWIFI_HS20_DGAF_DISABLED BIT(0)

#define SCAN_TIMEOUT_MS 100 /*< millisecond */
#define VWIFI_REJOIN_MS 100

/* Names match OWD's hw.conf and tools/hwsim.c. */
static const char *const vwifi_iftype_names[] = {
    [NL80211_IFTYPE_STATION] = "station",
    [NL80211_IFTYPE_AP] = "ap",
    [NL80211_IFTYPE_ADHOC] = "adhoc",
    [NL80211_IFTYPE_P2P_DEVICE] = "p2p_device",
    [NL80211_IFTYPE_P2P_CLIENT] = "p2p_client",
    [NL80211_IFTYPE_P2P_GO] = "p2p_go",
    [NL80211_IFTYPE_MESH_POINT] = "mesh_point",
};

static const struct {
    const char *name;
    u32 suite;
    bool management;
} vwifi_ciphers[] = {
    {"wep40", WLAN_CIPHER_SUITE_WEP40},
    {"wep104", WLAN_CIPHER_SUITE_WEP104},
    {"tkip", WLAN_CIPHER_SUITE_TKIP},
    {"ccmp", WLAN_CIPHER_SUITE_CCMP},
    {"gcmp", WLAN_CIPHER_SUITE_GCMP},
    {"gcmp_256", WLAN_CIPHER_SUITE_GCMP_256},
    {"ccmp_256", WLAN_CIPHER_SUITE_CCMP_256},
    {"bip_cmac", WLAN_CIPHER_SUITE_AES_CMAC, true},
    {"bip_gmac", WLAN_CIPHER_SUITE_BIP_GMAC_128, true},
    {"bip_gmac_256", WLAN_CIPHER_SUITE_BIP_GMAC_256, true},
    {"bip_cmac_256", WLAN_CIPHER_SUITE_BIP_CMAC_256, true},
};

/* The creating namespace owns the radios in a group for their entire
 * lifetime, including when a wiphy moves to a different namespace.
 */
struct vwifi_group {
    wait_queue_head_t sae_wait;
    struct list_head mgmt;
    struct list_head ap_list;
    struct list_head ibss_list;
    struct list_head signals;
    struct list_head filters;
    struct list_head mgmt_filters;
    struct list_head frames;
    struct timer_list delivery_timer;
    unsigned int pending;
};

static unsigned int vwifi_net_id;

static struct vwifi_group *vwifi_group(struct net *net)
{
    return net_generic(net, vwifi_net_id);
}

/* Only wiphy names and the virtio transport need a global radio list.
 * vif_list_lock also protects group lists and association state in softirq.
 */
static LIST_HEAD(vwifi_radios);
static DEFINE_SPINLOCK(vif_list_lock);

/* Frame registrations and off-channel requests are per wdev.
 * All endpoint state and the group's endpoint list use vif_list_lock.
 */
struct vwifi_mgmt {
    struct list_head list;
    struct vwifi_vif *vif;
    struct wireless_dev *wdev;
    u32 rx_stypes, mcast_stypes;
    const struct cfg80211_scan_request *scan;
    bool running;

    struct timer_list timer;
    struct ieee80211_channel *roc_chan;
    u64 roc_cookie;
    unsigned int roc_duration;
    unsigned long roc_due;
    struct list_head tx_queue;
    unsigned int pending;

    struct sk_buff_head unprot_queue;
    struct work_struct unprot_work;
};

/* SME stands for "station management entity" */
enum sme_state { SME_DISCONNECTED, SME_CONNECTING, SME_CONNECTED };

enum vwifi_sae_state {
    VWIFI_SAE_NONE,
    VWIFI_SAE_START,
    VWIFI_SAE_WAIT,
    VWIFI_SAE_STA_OK,
    VWIFI_SAE_AP_OK,
};

struct vwifi_pmkid {
    u8 peer[ETH_ALEN] __aligned(2);
    u8 id[WLAN_PMKID_LEN];
};

/* Userspace supplies these entries through SET_PMKSA. Neither the AP
 * SME nor the SAE offload helper owns this copy of the station keys.
 */
struct vwifi_pmksa {
    u8 bssid[ETH_ALEN], pmkid[WLAN_PMKID_LEN], pmk[WLAN_PMK_LEN];
    u32 lifetime;
    u8 threshold;
    ktime_t reauth, expires;
};

struct vwifi_pmksa_cache {
    struct hrtimer timer;
    struct vwifi_pmksa entries[VWIFI_MAX_PMKIDS];
    unsigned int count, sets, hits, deleted, expired;
};

/* Include both addresses, SSID, password and PWE method in the lookup,
 * even if the BSSID hasn't changed. Keep a digest of the request so
 * the cache does not retain the password after disconnect.
 */
struct vwifi_sae_cache {
    u8 binding[SHA256_DIGEST_SIZE];
    u8 bssid[ETH_ALEN], ssid_len, ssid[IEEE80211_MAX_SSID_LEN];
    u8 pmk[WLAN_PMK_LEN], pmkid[WLAN_PMKID_LEN];
    unsigned long expires;
};

struct vwifi_sae {
    struct vwifi_sae_request request;
    u8 binding[SHA256_DIGEST_SIZE];
    u8 pmkid[WLAN_PMKID_LEN];
    u8 pwe;
    size_t ie_len;
    u8 ies[];
};

/* A descriptor belongs to at most one authentication. Detach both ends
 * under vif_list_lock on disconnect, timeout, completion or close.
 */
struct vwifi_sae_file {
    struct net *net;
    struct vwifi_vif *sta;
    bool claimed;
    struct sk_buff_head rx;
};

#define VWIFI_R0KH_MAX_LEN 48

/* The initial BSS establishes these values for the mobility domain.
 * Only the PMK-R1 and PTK change on an over-the-air transition.
 */
struct vwifi_ft_domain {
    u8 pmk_r0[WLAN_PMK_LEN], pmk_r0_name[WLAN_PMKID_LEN];
    u8 mdid[2], r0kh_len, r0kh[VWIFI_R0KH_MAX_LEN];
};

enum vwifi_1x_state {
    VWIFI_1X_NONE,
    VWIFI_1X_WAIT_PMK,
    VWIFI_1X_WAIT_M1,
    VWIFI_1X_WAIT_AP,
    VWIFI_1X_AUTHORIZED,
};

/* The PMK and synchronous transforms belong to one connection. A roam
 * starts a fresh exchange, without carrying keys over to the next AP.
 */
struct vwifi_psk {
    struct crypto_shash *prf, *mic;
    struct vwifi_sae *sae;
    struct vwifi_ft_domain domain;
    u8 r1kh[ETH_ALEN];
    u8 pmk[WLAN_PMK_LEN];
    u32 akm;
    u8 *resp_ie;
    size_t resp_ie_len;
    struct cfg80211_bss *bss;
    enum vwifi_1x_state eap;
    struct sk_buff *early_m1;
    bool roaming, had_link, transitioned;
    struct_group(exchange, u8 snonce[32], anonce[32]; u8 ptk[48];
                 u8 pmk_r1_name[WLAN_PMKID_LEN];
                 u8 tk[WLAN_KEY_LEN_CCMP], gtk[WLAN_KEY_LEN_CCMP];
                 u8 gtk_index;
                 u64 replay;
                 bool started, installed, waiting_m3;);
};

/* An AP with userspace MLME accepts clients through management frames.
 * During reassociation the previous link keeps its own keys.
 */
struct vwifi_ft {
    struct vwifi_psk *psk;
    u8 *req_ie, *resp_ie;
    size_t req_ie_len, resp_ie_len;
    bool added, authorized;
};

struct vwifi_beacon {
    u16 capability;
    bool dgaf_disabled;
    size_t assocresp_ies_len;
    u8 assocresp_ies[IEEE80211_MAX_DATA_LEN];
    u32 len;
    size_t head_len;
    struct_group(frame, u8 header[DOT11_MGMT_HDR_LEN + DOT11_BCN_PRB_FIXED_LEN];
                 u8 ies[IE_MAX_LEN];);
    bool probe_template;
    size_t probe_extra_len, probe_ie_len;
    u8 probe_extra[IE_MAX_LEN];
    u8 probe_ie[2 * IE_MAX_LEN + 2 + IEEE80211_MAX_SSID_LEN];
};

struct vwifi_csa {
    struct work_struct work;
    struct cfg80211_chan_def chandef;
    struct vwifi_beacon *after;
    u8 count;
    bool block_tx, starting, finishing;
};

/* The radio and its rules outlive even the last interface. The wiphy
 * owns this state. RTNL serializes interface changes, vif_list_lock
 * protects primary against debugfs commands and packet delivery.
 */
struct vwifi_radio {
    struct list_head list;
    struct vwifi_group *group;
    struct wiphy *wiphy;
    struct vwifi_vif *primary;
    bool ready, unprot_mlme, pkt_loss, home_rx;
    s32 tx_power;
    struct work_struct sae_work;
};

static struct vwifi_radio *vwifi_get_radio(struct wiphy *wiphy);
static struct platform_device *vwifi_parent;

/* Virtual interface pointed to by netdev_priv(). Fields in the structure are
 * interface-dependent. Every interface has its own vwifi_vif, regardless of the
 * interface mode (STA, AP, IBSS...).
 */
struct vwifi_vif {
    struct wireless_dev wdev;
    struct vwifi_mgmt mgmt;
    struct vwifi_radio *radio;
    struct vwifi_group *group;
    struct net_device *ndev;
    struct net_device_stats stats;

    size_t ssid_len;
    /* Currently connected BSS id */
    u8 bssid[ETH_ALEN];
    u8 ssid[IEEE80211_MAX_SSID_LEN];

    /* Store all vwifi_vif which is in the same BSS (AP will be the head). */
    struct list_head bss_list;

    struct mutex lock;

    /* Split logic for the interface mode */
    struct {
        /* Structure for STA mode */
        struct {
            /* For the case the STA is going to roam to another BSS */
            u8 req_ssid[IEEE80211_MAX_SSID_LEN];

            struct cfg80211_scan_request *scan_request;
            u8 scan_addr[ETH_ALEN];
            enum sme_state sme_state; /* connection information */
            /* last connection time to a AP (in jiffies) */
            unsigned long conn_time;
            unsigned long active_time; /**< last tx/rx time (in jiffies) */
            u16 disconnect_reason_code;
            struct work_struct cqm_work;
            s32 cqm_low, cqm_high, cqm_last;
            u32 cqm_hyst;
            bool cqm_range;
            struct delayed_work loss_work;
            unsigned long loss_due;
            u32 lost_packets;
            bool loss_reported;

            struct timer_list scan_timeout;
            struct work_struct ws_connect, ws_disconnect;
            struct work_struct ws_scan, ws_scan_timeout;

            /* Local association and pending firmware roam notification. */
            u8 *assoc_ie;
            size_t assoc_ie_len;
            bool control_port, mfp;
            bool sta_authorized, ap_authorized;
            bool waiting_for_tx;
            struct vwifi_psk *psk;
            struct vwifi_ft *ft;
            struct delayed_work roam_work;
            bool roam_pending;
            unsigned long roam_due;
            u8 last_bssid[ETH_ALEN] __aligned(2);
            unsigned long last_leave;

            /* Association waiting for an AP or station userspace reply. */
            struct vwifi_vif *pending_ap;
            struct cfg80211_bss *pending_bss;
            struct list_head pending_list;
            struct delayed_work pending_work;
            unsigned long pending_due;
            bool pending_owe;
            bool pending_rejoin;
            bool pending_delay;
            bool pending_reassoc;
            bool pending_had_link;
            enum vwifi_sae_state sae_state;
            struct vwifi_sae_file *firmware;
            struct vwifi_sae_cache cache;
            struct vwifi_pmksa_cache pmksa;

            /* For quickly finding the AP */
            struct vwifi_vif *ap;
        };
        /* Structure for AP mode */
        struct {
            bool ap_enabled;
            bool ap_control_port;
            bool ap_external_auth;
            struct vwifi_pmkid pmkids[VWIFI_MAX_PMKIDS];
            unsigned int n_pmkids;
            struct list_head pending_stations;
            bool privacy;
            bool hidden_ssid;
            struct list_head ap_list;
            /* beacon interval in us */
            u64 beacon_int;
            struct hrtimer beacon_timer;
            struct cfg80211_chan_def chandef;
        };
        /* Structure for IBSS(ad hoc) mode */
        struct {
            struct list_head ibss_list, ibss_peers;
            bool ibss_control_port;
            struct cfg80211_chan_def ibss_chandef;
            u16 ibss_beacon_int;
            bool ibss_privacy;
            bool ibss_ready;
            struct delayed_work ibss_work;
            u32 ibss_group_ciphers[4];
        };
    };

    struct timer_list scan_complete;
    u8 req_bssid[ETH_ALEN];
    struct vwifi_beacon beacon;
    struct vwifi_csa csa;

    /* Store all STAs in the same BSS, right now only used when virtio enabled
     */
    DECLARE_HASHTABLE(bss_sta_table, 4);
    /* Don't share the vif->lock because updating bss_sta_table may take a long
     * time */
    struct mutex bss_sta_table_lock;
    u32 bss_sta_table_entry_num;

    /* Packet virtio header size */
    u8 vnet_hdr_len;
};

static DEFINE_MUTEX(vwifi_control_lock);
static bool fw_roam;
module_param(fw_roam, bool, 0444);
MODULE_PARM_DESC(fw_roam, "Advertise firmware roaming on the initial radios.");

static int station = 2;
module_param(station, int, 0444);
MODULE_PARM_DESC(station, "Number of virtual interfaces running in STA mode.");

/* The legacy vwifi-tool socket belongs to the initial namespace. */
#define MAX_DENYLIST_SIZE 1024
static char denylist[MAX_DENYLIST_SIZE];
static struct sock *nl_sk;

static bool denylist_check(struct vwifi_vif *dest, struct vwifi_vif *source)
{
    char rule[2 * IFNAMSIZ + 8];
    const char *entry = denylist;
    size_t len;

    if (!*entry || dest->group != vwifi_group(&init_net))
        return false;

    len = scnprintf(rule, sizeof(rule), "%s denys %s\n", dest->ndev->name,
                    source->ndev->name);
    while (*entry) {
        if (!strncmp(entry, rule, len))
            return true;
        entry = strchr(entry, '\n');
        if (!entry)
            break;
        entry++;
    }
    return false;
}

static void denylist_nl_recv(struct sk_buff *skb)
{
    struct nlmsghdr *nlh; /* netlink message header */
    int pid;
    struct sk_buff *skb_out;
    char *msg = "vwifi has received your denylist";
    int msg_size = strlen(msg) + 1;
    size_t len;

    nlh = (struct nlmsghdr *) skb->data;

    if (!nlmsg_ok(nlh, skb->len))
        return;

    spin_lock_bh(&vif_list_lock);
    len = min_t(size_t, nlmsg_len(nlh), MAX_DENYLIST_SIZE - 1);
    memcpy(denylist, nlmsg_data(nlh), len);
    denylist[len] = 0;
    spin_unlock_bh(&vif_list_lock);

    /* pid of sending process */
    pid = NETLINK_CB(skb).portid;

    skb_out = nlmsg_new(msg_size, 0);
    if (!skb_out) {
        pr_info("netlink: Failed to allocate new skb\n");
        return;
    }

    nlh = nlmsg_put(skb_out, 0, 0, NLMSG_DONE, msg_size, 0);
    NETLINK_CB(skb_out).dst_group = 0; /* unicast group */
    memcpy(nlmsg_data(nlh), msg, msg_size);

    if (nlmsg_unicast(nl_sk, skb_out, pid) < 0)
        pr_info("netlink: Error while sending back to user\n");
}

static struct netlink_kernel_cfg nl_config = {
    .input = denylist_nl_recv,
};

/**
 * enum virtio_vqs - queues for virtio frame transmission and receivement
 *
 * For virtio-net device, We expect 1 RX virtqueue followed by 1 TX virtqueue,
 * followed by possible N-1 RX/TX queue pairs used in multiqueue mode, followed
 * by possible control vq. For now, we don't support multiqueue mode virtio-net
 * device and control vq as well, so there are only 1 RX vq and 1 TX vq.
 *
 * @VWIFI_VQ_TX: send frames to external entity
 * @VWIFI_VQ_RX: receive frames
 * @VWIFI_NUM_VQS: enum limit
 */
enum {
    VWIFI_VQ_RX,
    VWIFI_VQ_TX,
    VWIFI_NUM_VQS,
};

static struct virtqueue *vwifi_vqs[VWIFI_NUM_VQS];
static bool vwifi_virtio_enabled;

static DEFINE_SPINLOCK(vwifi_virtio_lock);

static void vwifi_virtio_rx_work(struct work_struct *work);
static DECLARE_WORK(vwifi_virtio_rx, vwifi_virtio_rx_work);

/**
 * enum VWIFI_VIRTIO_PACKET_TYPE - non-standard management frame type for VWIFI
 *
 * Most of these types are inspired by IEEE 802.11 management frame, with
 * little modifications since we are sending Ethernet frames. And note that
 * we send these management frame with the Ethertype/length field being
 * length (i.e. 802.3 frames), so we can distinguish it from a data frame
 * (Ethernet II).
 *
 * See struct vwifi_virtio_header for the VWIFI management frame structures.
 * For future modifications, please ensure that the VWIFI management frame
 * contains the needed informations consumed by cfg80211/nl80211.
 *
 * For the reason why we have the VWIFI_STA_ENTRY_REQUEST and
 * VWIFI_STA_ENTRY_RESPONSE: There are three to four addresses in a normal
 * 802.11 data frame, an STA can recognize whether the frame is for our BSS or
 * not by looking at a specific address (ToDS/FromDS in the frame control
 * determines the address layout). However, we get Ethernet frames from network
 * stack (cfg80211 doesn't implement the 802.11 data TX path), and we don't
 * convert it to IEEE 802.11 frame since we pretend ourself (vwifi) to be a
 * virtio-net driver and would like to pass Ethernet frame to virtio-net device.
 * So the VWIFI_STA_ENTRY_REQUEST and VWIFI_STA_ENTRY_RESPONSE comes to the
 * rescue. After an STA has connected to an an AP, the STA will request the AP
 * about the informations (currently only MAC address) of other STAs in the same
 * BSS, and then store them in an STA entry table. Whenever an STA receives a
 * data frame, it checks whether the source address in the Ethernet header is in
 * its STA entry table, and only if the condition is true, the STA pass the
 * frame into network stack.
 *
 * @VWIFI_SCAN_REQUEST: active scan, request AP to reveal its informations.
 * @VWIFI_SCAN_RESPONSE: AP informs its informations to STA.
 * @VWIFI_CONNECT_REQUEST: request a connection to an AP.
 * @VWIFI_CONNECT_RESPONSE: inform the STA about the success of the connection,
 *                          and AP will call cfg80211_add_sta() to inform
 * hostapd. If the AP runs with WPA/WPA2 (STA knows it since the beacon_ies
 * contains WPA/RSN IE), hostapd will then fire the 4-way handshake to change
 * keys with the STA. Only until the 4-way handshake is done (we learn it from
 * cfg80211->change_station()), the STA can start to exchange packets with other
 * STAs in the same BSS.
 * @VWIFI_DISCONNECT: inform the disconnection. This type can be sent by STA or
 * AP.
 * @VWIFI_STA_ENTRY_REQUEST: STA requests the connected AP for the STA entries
 * in the same BSS.
 * @VWIFI_STA_ENTRY_RESPONSE: There are two case:
 *                            1. AP reply the STA's request about the STA
 * entries and the STA entries include all the STAs in the BSS.
 *                            2. An unsolicited VWIFI_STA_ENTRY_RESPONSE will be
 * broadcasted by AP when an STA is connected or disconnected, so other STAs in
 * the same BSS can update their STA entry table.
 */
enum VWIFI_VIRTIO_PACKET_TYPE {
    VWIFI_SCAN_REQUEST,
    VWIFI_SCAN_RESPONSE,
    VWIFI_CONNECT_REQUEST,
    VWIFI_CONNECT_RESPONSE,
    VWIFI_DISCONNECT,
    VWIFI_STA_ENTRY_REQUEST,
    VWIFI_STA_ENTRY_RESPONSE,
};

struct vwifi_virtio_header {
    __le16 type;
#define VWIFI_VIRTIO_HEADER_TYPE_BYTE 2
    union {
        struct vwifi_virtio_scan_req {
            __le32 ssid_len;
            u8 ssid[IEEE80211_MAX_SSID_LEN];
        } __packed scan_req;
        struct vwifi_virtio_scan_resp {
            u8 bssid[ETH_ALEN];
            __le64 timestamp;
            __le16 beacon_int;
            __le16 capab_info;
            __le32 ssid_len;
            u8 ssid[IEEE80211_MAX_SSID_LEN];
            __le32 channel; /* center frquency */
            __le32 beacon_ies_len;
            u8 beacon_ies[];
        } __packed scan_resp;
        struct vwifi_virtio_conn_req {
            u8 bssid[ETH_ALEN];
            __le32 ssid_len;
            u8 ssid[IEEE80211_MAX_SSID_LEN];
        } __packed connect_req;
        struct vwifi_virtio_conn_resp {
            __le16 status_code;
            __le16 capab_info;
        } __packed connect_resp;
        struct vwifi_virtio_disconn {
            u8 bssid[ETH_ALEN];
            __le16 reason_code;
        } __packed disconn;
        struct vwifi_virtio_sta_entry_resp {
            u8 bssid[ETH_ALEN];
            __le16 cmd;
            __le32 count;
            u8 macs[ETH_ALEN];
        } __packed sta_entry_resp;
    } u;
} __packed;

enum VWIFI_STA_ENTRY_CMD {
    VWIFI_STA_ENTRY_ADD,
    VWIFI_STA_ENTRY_ADD_ALL,
    VWIFI_STA_ENTRY_DEL,
};

struct bss_sta_entry {
    struct hlist_node node;
    u8 mac[ETH_ALEN];
};

/* helper function to retrieve vif from net_device */
static inline struct vwifi_vif *ndev_get_vwifi_vif(struct net_device *ndev)
{
    return (struct vwifi_vif *) netdev_priv(ndev);
}

/* helper function to retrieve vif from wireless_dev */
static inline struct vwifi_vif *wdev_get_vwifi_vif(struct wireless_dev *wdev)
{
    return container_of(wdev, struct vwifi_vif, wdev);
}

static bool vwifi_is_client(struct vwifi_vif *vif)
{
    return vif->wdev.iftype == NL80211_IFTYPE_STATION ||
           vif->wdev.iftype == NL80211_IFTYPE_P2P_CLIENT;
}

static bool vwifi_is_ap(struct vwifi_vif *vif)
{
    return vif->wdev.iftype == NL80211_IFTYPE_AP ||
           vif->wdev.iftype == NL80211_IFTYPE_P2P_GO;
}

/* Since 7.1 cfg80211 uses wireless_dev for station and key operations. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 1, 0)
typedef struct wireless_dev vwifi_sta_dev;
#define vwifi_sta_device(vif) (&(vif)->wdev)
#define vwifi_sta_vif(dev) wdev_get_vwifi_vif(dev)
#else
typedef struct net_device vwifi_sta_dev;
#define vwifi_sta_device(vif) ((vif)->ndev)
#define vwifi_sta_vif(dev) ndev_get_vwifi_vif(dev)
#endif

static inline u32 vwifi_mac_to_32(const u8 *mac)
{
    u32 h = 3323198485U;
    for (int i = 0; i < ETH_ALEN; i++) {
        h ^= *(mac + i);
        h *= 0x5bd1e995;
        h ^= h >> 15;
    }
    return h;
}

#define SIN_S3_MIN (-(1 << 12))
#define SIN_S3_MAX (1 << 12)

/* A sine approximation via a third-order approx.
 * Refer to https://www.coranac.com/2009/07/sines for details about the
 * algorithm. Some parameters have been adjusted to increase the frequency
 * of the sine function.
 * Note: __sin_s3() is intended for internal use by rand_int_smooth() and
 * should not be called elsewhere.
 *
 * @x: seed to generate third-order sine value
 * @return: signed 32-bit integer ranging from SIN_S3_MIN to SIN_S3_MAX
 */
static inline s32 __sin_s3(s32 x)
{
    /* S(x) = (x * (3 * 2^p - (x * x)/2^r)) / 2^s
     * @n: the angle scale
     * @A: the amplitude
     * @p: keep the multiplication from overflowing
     */
    const int32_t n = 6, A = 12, p = 10, r = 2 * n - p, s = n + p + 1 - A;

    x = x << (30 - n);

    if ((x ^ (x << 1)) < 0)
        x = (1 << 31) - x;

    x = x >> (30 - n);
    return (x * ((3 << p) - ((x * x) >> r))) >> s;
}

/* Generate a signed 32-bit integer by feeding the seed into __sin_s3().
 * The distribution of (seed, rand_int_smooth()) is closer to a sine function
 * when plotted.
 */
static inline s32 rand_int_smooth(s32 low, s32 up, s32 seed)
{
    s32 result = __sin_s3(seed) - SIN_S3_MIN;
    result = (result * (up - low)) / (SIN_S3_MAX - SIN_S3_MIN);
    result += low;
    return result;
}

/* Overrides follow radios through interface renames and namespace moves.
 * Hold vif_list_lock when accessing this list or association state.
 */
struct vwifi_signal_override {
    struct list_head list;
    struct vwifi_radio *sta, *ap;
    int dbm;
};

static struct vwifi_signal_override *vwifi_find_signal(struct vwifi_radio *sta,
                                                       struct vwifi_radio *ap)
{
    struct vwifi_signal_override *entry;

    list_for_each_entry (entry, &sta->group->signals, list) {
        if (entry->sta == sta && entry->ap == ap)
            return entry;
    }
    return NULL;
}

static int vwifi_signal(struct vwifi_vif *sta, struct vwifi_vif *ap)
{
    struct vwifi_signal_override *entry =
        vwifi_find_signal(sta->radio, ap->radio);

    return entry ? entry->dbm : -50;
}

/* Older cfg80211 versions may synchronously reconfigure the range from
 * cfg80211_cqm_rssi_notify(). Notify without holding vif_list_lock.
 */
static void vwifi_cqm_work(struct work_struct *work)
{
    struct vwifi_vif *sta = container_of(work, struct vwifi_vif, cqm_work);
    enum nl80211_cqm_rssi_threshold_event event;
    int dbm, last;

    spin_lock_bh(&vif_list_lock);
    if (!sta->ap || !sta->cqm_low)
        goto out;

    dbm = vwifi_signal(sta, sta->ap);
    last = sta->cqm_last;
    if (dbm < sta->cqm_low &&
        (!last || (sta->cqm_range ? last >= sta->cqm_low
                                  : dbm < (s64) last - sta->cqm_hyst)))
        event = NL80211_CQM_RSSI_THRESHOLD_EVENT_LOW;
    else if (dbm > sta->cqm_high &&
             (!last || (sta->cqm_range ? last <= sta->cqm_high
                                       : dbm > (s64) last + sta->cqm_hyst)))
        event = NL80211_CQM_RSSI_THRESHOLD_EVENT_HIGH;
    else
        goto out;

    sta->cqm_last = dbm;
    spin_unlock_bh(&vif_list_lock);
    cfg80211_cqm_rssi_notify(sta->ndev, event, dbm, GFP_KERNEL);
    return;

out:
    spin_unlock_bh(&vif_list_lock);
}

static void vwifi_check_cqm(struct vwifi_vif *sta)
{
    if (sta->ap && sta->cqm_low)
        schedule_work(&sta->cqm_work);
}

#define VWIFI_LOSS_THRESHOLD 50

/* Hold vif_list_lock. A burst can reach the threshold before the second
 * expires and the station may send nothing more until the event.
 */
static void vwifi_check_loss(struct vwifi_vif *sta)
{
    unsigned long now = jiffies;

    if (sta->lost_packets < VWIFI_LOSS_THRESHOLD || sta->loss_reported)
        return;
    if (time_before(now, sta->loss_due)) {
        schedule_delayed_work(&sta->loss_work, sta->loss_due - now);
        return;
    }
    sta->loss_reported = true;
    cfg80211_cqm_pktloss_notify(sta->ndev, sta->bssid, sta->lost_packets,
                                GFP_ATOMIC);
}

static void vwifi_loss_work(struct work_struct *work)
{
    struct vwifi_vif *sta =
        container_of(to_delayed_work(work), struct vwifi_vif, loss_work);

    spin_lock_bh(&vif_list_lock);
    vwifi_check_loss(sta);
    spin_unlock_bh(&vif_list_lock);
}

static void vwifi_reset_loss(struct vwifi_vif *sta)
{
    if (!sta->lost_packets)
        return;
    sta->lost_packets = 0;
    sta->loss_reported = false;
    cancel_delayed_work(&sta->loss_work);
}

static int vwifi_config_cqm(struct net_device *dev,
                            s32 low,
                            s32 high,
                            u32 hyst,
                            bool range)
{
    struct vwifi_vif *sta = ndev_get_vwifi_vif(dev);

    if (READ_ONCE(vwifi_virtio_enabled))
        return -EOPNOTSUPP;

    spin_lock_bh(&vif_list_lock);
    sta->cqm_low = low;
    sta->cqm_high = high;
    sta->cqm_hyst = hyst;
    sta->cqm_range = range;
    sta->cqm_last = 0;
    vwifi_check_cqm(sta);
    spin_unlock_bh(&vif_list_lock);
    return 0;
}

static int vwifi_set_cqm_rssi_config(struct wiphy *wiphy,
                                     struct net_device *dev,
                                     s32 threshold,
                                     u32 hyst)
{
    return vwifi_config_cqm(dev, threshold, threshold, hyst, false);
}

static int vwifi_set_cqm_rssi_range_config(struct wiphy *wiphy,
                                           struct net_device *dev,
                                           s32 low,
                                           s32 high)
{
    return vwifi_config_cqm(dev, low, high, 0, true);
}

static int vwifi_set_signal(struct vwifi_radio *sta,
                            struct vwifi_radio *ap,
                            int dbm)
{
    struct vwifi_signal_override *entry;
    struct vwifi_mgmt *mgmt;

    if (sta == ap || dbm < -127 || dbm >= 0)
        return -EINVAL;

    entry = vwifi_find_signal(sta, ap);
    if (!entry) {
        entry = kmalloc(sizeof(*entry), GFP_ATOMIC);
        if (!entry)
            return -ENOMEM;
        entry->sta = sta;
        entry->ap = ap;
        list_add(&entry->list, &sta->group->signals);
    }

    entry->dbm = dbm;
    list_for_each_entry (mgmt, &sta->group->mgmt, list) {
        struct vwifi_vif *vif = mgmt->vif;

        if (vif->radio == sta && vif->ap && vif->ap->radio == ap)
            vwifi_check_cqm(vif);
    }
    return 0;
}

static void vwifi_remove_signals(struct vwifi_radio *radio)
{
    struct vwifi_signal_override *entry, *tmp;

    list_for_each_entry_safe (entry, tmp, &radio->group->signals, list) {
        if (entry->sta == radio || entry->ap == radio) {
            list_del(&entry->list);
            kfree(entry);
        }
    }
}

/* Without a complete Probe Response template, use the beacon as the base.
 * Replace all fragments of a matching element, distinguishing vendor IEs
 * by OUI and type (e.g. WPS must not replace WPA or WMM).
 */
static void vwifi_build_probe(struct vwifi_vif *vif, struct vwifi_beacon *bcn)
{
    const struct element *elem;
    u8 *pos = bcn->probe_ie;

    *pos++ = WLAN_EID_SSID;
    *pos++ = vif->ssid_len;
    memcpy(pos, vif->ssid, vif->ssid_len);
    pos += vif->ssid_len;
    for_each_element(elem, bcn->ies, bcn->len)
    {
        size_t match = 0;

        if (elem->id == WLAN_EID_SSID)
            continue;
        if (elem->id == WLAN_EID_VENDOR_SPECIFIC)
            match = 4;
        else if (elem->id == WLAN_EID_EXTENSION)
            match = 1;
        if (elem->datalen >= match &&
            cfg80211_find_elem_match(elem->id, bcn->probe_extra,
                                     bcn->probe_extra_len, elem->data, match,
                                     0))
            continue;
        memcpy(pos, elem, sizeof(*elem) + elem->datalen);
        pos += sizeof(*elem) + elem->datalen;
    }
    memcpy(pos, bcn->probe_extra, bcn->probe_extra_len);
    bcn->probe_ie_len = pos - bcn->probe_ie + bcn->probe_extra_len;
}

/* Preserve omitted components on partial beacon updates. */
static int vwifi_set_beacon(struct vwifi_vif *vif,
                            struct vwifi_beacon *bcn,
                            const struct cfg80211_beacon_data *beacon)
{
    size_t offset = sizeof(bcn->header);
    size_t head = vif->ap_enabled ? bcn->head_len : 0;
    size_t tail = vif->ap_enabled ? bcn->len - head : 0;
    const struct element *hs20;

    if (beacon->head) {
        if (beacon->head_len < offset)
            return -EINVAL;
        head = beacon->head_len - offset;
    } else if (!vif->ap_enabled) {
        return -EINVAL;
    }
    if (beacon->tail)
        tail = beacon->tail_len;
    if (head > IE_MAX_LEN || tail > IE_MAX_LEN - head ||
        beacon->assocresp_ies_len > sizeof(bcn->assocresp_ies))
        return -EMSGSIZE;

    /* The offload template includes WPS, but hostapd builds it for
     * non-P2P probes. For a GO use the response-specific P2P elements
     * supplied separately, replacing the corresponding beacon elements.
     */
    if (beacon->probe_resp &&
        !(vif->wdev.iftype == NL80211_IFTYPE_P2P_GO && beacon->proberesp_ies &&
          cfg80211_find_vendor_ie(WLAN_OUI_WFA, WLAN_OUI_TYPE_WFA_P2P,
                                  beacon->proberesp_ies,
                                  beacon->proberesp_ies_len))) {
        if (beacon->probe_resp_len < offset)
            return -EINVAL;
        if (beacon->probe_resp_len - offset > sizeof(bcn->probe_ie))
            return -EMSGSIZE;
        bcn->probe_template = true;
        bcn->probe_ie_len = beacon->probe_resp_len - offset;
        memcpy(bcn->probe_ie, beacon->probe_resp + offset, bcn->probe_ie_len);
    } else if (beacon->proberesp_ies || !vif->ap_enabled) {
        if (beacon->proberesp_ies_len > sizeof(bcn->probe_extra))
            return -EMSGSIZE;
        bcn->probe_template = false;
        bcn->probe_extra_len = beacon->proberesp_ies_len;
        if (bcn->probe_extra_len)
            memcpy(bcn->probe_extra, beacon->proberesp_ies,
                   bcn->probe_extra_len);
    }

    if (beacon->assocresp_ies || !vif->ap_enabled) {
        bcn->assocresp_ies_len = beacon->assocresp_ies_len;
        if (bcn->assocresp_ies_len)
            memcpy(bcn->assocresp_ies, beacon->assocresp_ies,
                   bcn->assocresp_ies_len);
    }

    if (beacon->tail)
        memcpy(bcn->ies + head, beacon->tail, tail);
    else if (tail)
        memmove(bcn->ies + head, bcn->ies + bcn->head_len, tail);
    if (beacon->head) {
        const struct ieee80211_mgmt *hdr = (const void *) beacon->head;

        bcn->capability = le16_to_cpu(hdr->u.beacon.capab_info);
        memcpy(&bcn->frame, beacon->head, beacon->head_len);
    }

    bcn->head_len = head;
    bcn->len = head + tail;
    hs20 = cfg80211_find_vendor_elem(WLAN_OUI_WFA, VWIFI_HS20_INDICATION,
                                     bcn->ies, bcn->len);
    bcn->dgaf_disabled = hs20 && hs20->datalen >= 5 &&
                         (hs20->data[4] & VWIFI_HS20_DGAF_DISABLED);
    if (!bcn->probe_template)
        vwifi_build_probe(vif, bcn);
    return 0;
}

static int vwifi_frame_delay(struct vwifi_vif *src,
                             struct vwifi_vif *dst,
                             __be16 proto);

/* A wildcard Ethernet drop makes the transmitter inaudible. */
static bool vwifi_blocked(struct vwifi_vif *src, struct vwifi_vif *dst)
{
    return vwifi_frame_delay(src, dst, 0) < 0;
}

/* The channel pointer must belong to the receiving wiphy. Hidden networks
 * reveal the SSID in directed probe responses, never in beacons.
 */
static struct cfg80211_bss *vwifi_report_ap(struct vwifi_vif *sta,
                                            struct vwifi_vif *ap,
                                            bool probe)
{
    struct wiphy *wiphy = sta->wdev.wiphy;
    struct cfg80211_inform_bss data = {
        .chan = ieee80211_get_channel(wiphy, ap->chandef.chan->center_freq),
        .signal = DBM_TO_MBM(vwifi_signal(sta, ap)),
        .boottime_ns = ktime_get_boottime_ns(),
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 7, 0)
        .scan_width = NL80211_BSS_CHAN_WIDTH_20,
#endif
    };
    u16 capability = ap->beacon.capability;
    const u8 *ies = ap->beacon.ies;
    size_t len = ap->beacon.len;

    if (!data.chan || (data.chan->flags & IEEE80211_CHAN_DISABLED) ||
        vwifi_blocked(ap, sta))
        return NULL;

    /* The station can still hear beacons if its probe cannot reach the AP. */
    if (probe && vwifi_blocked(sta, ap))
        probe = false;

    if (probe) {
        ies = ap->beacon.probe_ie;
        len = ap->beacon.probe_ie_len;
    }

    return cfg80211_inform_bss_data(
        wiphy, &data,
        probe ? CFG80211_BSS_FTYPE_PRESP : CFG80211_BSS_FTYPE_BEACON, ap->bssid,
        div_u64(data.boottime_ns, 1000), capability, ap->beacon_int / 1024, ies,
        len, GFP_ATOMIC);
}

static void inform_bss(struct vwifi_vif *sta)
{
    struct cfg80211_scan_request *req = sta->scan_request;
    struct vwifi_vif *ap;

    spin_lock_bh(&vif_list_lock);
    list_for_each_entry (ap, &sta->group->ap_list, ap_list) {
        struct cfg80211_bss *bss;
        bool wildcard = !req->n_ssids, directed = false;
        int i;

        if (ap->radio == sta->radio)
            continue;
        if (!is_zero_ether_addr(req->bssid) &&
            !is_broadcast_ether_addr(req->bssid) &&
            !ether_addr_equal(req->bssid, ap->bssid))
            continue;

        for (i = 0; i < req->n_channels; i++) {
            if (req->channels[i]->center_freq == ap->chandef.chan->center_freq)
                break;
        }
        if (i == req->n_channels)
            continue;

        for (i = 0; i < req->n_ssids; i++) {
            const struct cfg80211_ssid *ssid = &req->ssids[i];

            if (!ssid->ssid_len)
                wildcard = true;
            else if (sta->wdev.iftype == NL80211_IFTYPE_P2P_DEVICE &&
                     ap->wdev.iftype == NL80211_IFTYPE_P2P_GO &&
                     ssid->ssid_len == 7 && !memcmp(ssid->ssid, "DIRECT-", 7) &&
                     ap->ssid_len >= 7 && !memcmp(ap->ssid, "DIRECT-", 7))
                directed = true;
            else if (ssid->ssid_len == ap->ssid_len &&
                     !memcmp(ssid->ssid, ap->ssid, ssid->ssid_len))
                directed = true;
        }
        if (!wildcard && !directed)
            continue;

        bss = vwifi_report_ap(sta, ap,
                              directed || (req->n_ssids && !ap->hidden_ssid));
        cfg80211_put_bss(sta->wdev.wiphy, bss);
    }
    spin_unlock_bh(&vif_list_lock);
}

static struct cfg80211_bss *vwifi_report_ibss(struct vwifi_vif *vif,
                                              struct vwifi_vif *ibss)
{
    struct wiphy *wiphy = vif->wdev.wiphy;
    struct cfg80211_inform_bss data = {
        .chan =
            ieee80211_get_channel(wiphy, ibss->ibss_chandef.chan->center_freq),
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 7, 0)
        .scan_width = NL80211_BSS_CHAN_WIDTH_20,
#endif
        .signal = DBM_TO_MBM(vwifi_signal(vif, ibss)),
        .boottime_ns = ktime_get_boottime_ns(),
    };
    u16 capability = WLAN_CAPABILITY_IBSS;

    if (!data.chan || vwifi_blocked(ibss, vif))
        return NULL;
    if (ibss->ibss_privacy)
        capability |= WLAN_CAPABILITY_PRIVACY;
    return cfg80211_inform_bss_data(
        wiphy, &data, CFG80211_BSS_FTYPE_BEACON, ibss->bssid,
        div_u64(data.boottime_ns, 1000), capability, ibss->ibss_beacon_int,
        ibss->beacon.ies, ibss->beacon.len, GFP_ATOMIC);
}

static void ibss_inform_bss(struct vwifi_vif *vif)
{
    struct vwifi_vif *ibss;

    spin_lock_bh(&vif_list_lock);
    list_for_each_entry (ibss, &vif->group->ibss_list, ibss_list) {
        struct cfg80211_scan_request *req = vif->scan_request;
        int i;

        for (i = 0; i < req->n_channels; i++)
            if (req->channels[i]->center_freq ==
                ibss->ibss_chandef.chan->center_freq)
                break;
        if (i != req->n_channels)
            cfg80211_put_bss(vif->wdev.wiphy, vwifi_report_ibss(vif, ibss));
    }
    spin_unlock_bh(&vif_list_lock);
}

/* Track both ends of an IBSS link. A controlled port opens separately
 * on each station after it completes the handshake with that peer.
 */
struct vwifi_ibss_peer {
    struct list_head list;
    struct vwifi_vif *vif;
    struct vwifi_ibss_peer *other;
    bool authorized;
};

static struct vwifi_ibss_peer *vwifi_find_ibss_peer(struct vwifi_vif *vif,
                                                    const u8 *mac)
{
    struct vwifi_ibss_peer *peer;

    list_for_each_entry (peer, &vif->ibss_peers, list)
        if (ether_addr_equal(mac, peer->vif->ndev->dev_addr))
            return peer;
    return NULL;
}

static void vwifi_ibss_link(struct vwifi_vif *a, struct vwifi_vif *b)
{
    struct vwifi_ibss_peer *ab, *ba;
    struct station_info info = {};

    ab = kzalloc(sizeof(*ab), GFP_ATOMIC);
    ba = kzalloc(sizeof(*ba), GFP_ATOMIC);
    if (!ab || !ba) {
        kfree(ab);
        kfree(ba);
        return;
    }

    ab->vif = b;
    ab->other = ba;
    ab->authorized = !a->ibss_control_port;
    list_add_tail(&ab->list, &a->ibss_peers);
    ba->vif = a;
    ba->other = ab;
    ba->authorized = !b->ibss_control_port;
    list_add_tail(&ba->list, &b->ibss_peers);
    cfg80211_new_sta(vwifi_sta_device(a), b->ndev->dev_addr, &info, GFP_ATOMIC);
    cfg80211_new_sta(vwifi_sta_device(b), a->ndev->dev_addr, &info, GFP_ATOMIC);
}

/* Discover peers at the first beacon interval, after the join event.
 * Retry missing links while a directional rule prevents discovery.
 */
static void vwifi_ibss_work(struct work_struct *work)
{
    struct vwifi_vif *vif =
        container_of(to_delayed_work(work), struct vwifi_vif, ibss_work);
    struct vwifi_vif *peer;
    bool retry = false;

    spin_lock_bh(&vif_list_lock);
    vif->ibss_ready = true;
    list_for_each_entry (peer, &vif->group->ibss_list, ibss_list) {
        if (peer == vif || !peer->ibss_ready ||
            peer->ibss_privacy != vif->ibss_privacy ||
            peer->ssid_len != vif->ssid_len ||
            memcmp(peer->ssid, vif->ssid, vif->ssid_len) ||
            !ether_addr_equal(peer->bssid, vif->bssid) ||
            peer->ibss_chandef.chan->center_freq !=
                vif->ibss_chandef.chan->center_freq ||
            vwifi_find_ibss_peer(vif, peer->ndev->dev_addr))
            continue;
        if (vwifi_blocked(vif, peer) || vwifi_blocked(peer, vif)) {
            retry = true;
            continue;
        }
        vwifi_ibss_link(vif, peer);
    }
    if (retry)
        schedule_delayed_work(&vif->ibss_work,
                              usecs_to_jiffies(vif->ibss_beacon_int * 1024));
    spin_unlock_bh(&vif_list_lock);
}

/* A queued notification can outlive a disconnect or the removal of a
 * group interface. Pin its netdev until the worker rechecks the state.
 */
static void vwifi_queue_csa(struct vwifi_vif *vif)
{
    dev_hold(vif->ndev);
    if (!schedule_work(&vif->csa.work))
        dev_put(vif->ndev);
}

/* The generated Probe Response may have different IE offsets than the
 * beacon or a complete template supplied by userspace.
 */
static void vwifi_csa_count(u8 *ies, size_t len, u8 count)
{
    const u8 *ie = cfg80211_find_ie(WLAN_EID_CHANNEL_SWITCH, ies, len);

    if (ie && ie[1] == 3)
        ies[ie - ies + 4] = count;
    ie = cfg80211_find_ie(WLAN_EID_EXT_CHANSWITCH_ANN, ies, len);
    if (ie && ie[1] == 4)
        ies[ie - ies + 5] = count;
}

enum vwifi_mgmt_action {
    VWIFI_MGMT_DROP,
    VWIFI_MGMT_PASS,
    VWIFI_MGMT_ACK_ONLY,
    VWIFI_MGMT_DROP_ACK,
};

enum vwifi_mgmt_path {
    VWIFI_MGMT_TX_STATUS,
    VWIFI_MGMT_FRAME,
    VWIFI_MGMT_IMMEDIATE,
    VWIFI_MGMT_DEL_STA,
};

struct vwifi_mgmt_verdict {
    enum vwifi_mgmt_action action;
    unsigned int delay_ms, status_delay_ms;
};

static struct vwifi_mgmt_verdict vwifi_mgmt_match(struct vwifi_vif *src,
                                                  struct vwifi_vif *dst,
                                                  u32 freq,
                                                  const u8 *buf,
                                                  size_t len,
                                                  enum vwifi_mgmt_path path);

static bool vwifi_mgmt_blocked(struct vwifi_mgmt_verdict verdict)
{
    return verdict.action == VWIFI_MGMT_DROP ||
           verdict.action == VWIFI_MGMT_ACK_ONLY;
}

static void vwifi_delay_mgmt(struct vwifi_vif *src,
                             struct vwifi_vif *dst,
                             u32 freq,
                             int signal,
                             const u8 *buf,
                             size_t len,
                             bool scan,
                             unsigned int delay_ms);
static void vwifi_flush_frames(struct vwifi_vif *vif);

/* Userspace AP MLME subscribes to beacons from neighboring BSSes.
 * Report these directly without populating the receiver's scan cache.
 */
static void vwifi_report_obss(struct vwifi_vif *ap)
{
    struct vwifi_beacon *bcn = &ap->beacon;
    const u8 *frame = (const void *) &bcn->frame;
    size_t len = sizeof(bcn->header) + bcn->len;
    u32 freq = ap->chandef.chan->center_freq;
    struct vwifi_vif *peer;

    put_unaligned_le64(div_u64(ktime_get_boottime_ns(), NSEC_PER_USEC),
                       bcn->header + DOT11_MGMT_HDR_LEN);
    list_for_each_entry (peer, &ap->group->ap_list, ap_list) {
        struct vwifi_mgmt_verdict verdict;

        if (peer->radio == ap->radio ||
            !(peer->wdev.wiphy->flags & WIPHY_FLAG_REPORTS_OBSS) ||
            peer->chandef.chan->center_freq != freq)
            continue;
        verdict =
            vwifi_mgmt_match(ap, peer, freq, frame, len, VWIFI_MGMT_FRAME);
        if (vwifi_mgmt_blocked(verdict))
            continue;
        if (verdict.delay_ms) {
            vwifi_delay_mgmt(ap, peer, freq, 0, frame, len, false,
                             verdict.delay_ms);
            continue;
        }

        cfg80211_report_obss_beacon(peer->wdev.wiphy, frame, len, freq,
                                    vwifi_signal(peer, ap));
    }
}

/* Only associated stations update their scan cache between scans. */
static enum hrtimer_restart vwifi_beacon(struct hrtimer *timer)
{
    struct vwifi_vif *vif = container_of(timer, struct vwifi_vif, beacon_timer);
    struct vwifi_vif *sta;

    spin_lock_bh(&vif_list_lock);
    vwifi_report_obss(vif);
    list_for_each_entry (sta, &vif->bss_list, bss_list) {
        struct cfg80211_bss *bss = vwifi_report_ap(sta, vif, false);

        cfg80211_put_bss(sta->wdev.wiphy, bss);
    }
    if (vif->csa.after && vif->csa.count) {
        struct vwifi_beacon *bcn = &vif->beacon;

        if (--vif->csa.count) {
            vwifi_csa_count(bcn->ies, bcn->len, vif->csa.count);
            vwifi_csa_count(bcn->probe_ie, bcn->probe_ie_len, vif->csa.count);
        } else {
            vif->csa.finishing = true;
            vwifi_queue_csa(vif);
        }
    }
    spin_unlock_bh(&vif_list_lock);

    /* beacon at next TBTT */
    u64 tsf, until_tbtt;
    tsf = ktime_to_us(ktime_get_real());
    u32 bcn_int = vif->beacon_int;
    until_tbtt = bcn_int - do_div(tsf, bcn_int);
    hrtimer_forward_now(&vif->beacon_timer,
                        ns_to_ktime(until_tbtt * NSEC_PER_USEC));

    return HRTIMER_RESTART;
}

/* Keep the frame until both its TX status and response wait are complete. */
struct vwifi_mgmt_frame {
    struct list_head list;
    struct ieee80211_channel *chan;
    /* Injection targets one receiver and can override its RSSI. */
    struct vwifi_radio *receiver;
    int signal;
    u64 cookie;
    unsigned long due, status_due;
    unsigned int wait;
    bool sent, report_status, acked;
    size_t len;
    u8 buf[];
};

#define VWIFI_MGMT_MAX_PENDING 64

/* Raw management transport. cfg80211 checks the sender and matches RX
 * registrations, including their individual frame body prefixes.
 */
static const struct ieee80211_txrx_stypes
    vwifi_mgmt_stypes[NUM_NL80211_IFTYPES] = {
        [NL80211_IFTYPE_STATION] = {.tx = 0xffff, .rx = 0xffff},
        [NL80211_IFTYPE_AP] = {.tx = 0xffff, .rx = 0xffff},
        [NL80211_IFTYPE_ADHOC] = {.tx = 0xffff, .rx = 0xffff},
        [NL80211_IFTYPE_P2P_DEVICE] = {.tx = 0xffff, .rx = 0xffff},
        [NL80211_IFTYPE_P2P_CLIENT] = {.tx = 0xffff, .rx = 0xffff},
        [NL80211_IFTYPE_P2P_GO] = {.tx = 0xffff, .rx = 0xffff},
};

static struct vwifi_mgmt *vwifi_wdev_mgmt(struct wireless_dev *wdev)
{
    return &wdev_get_vwifi_vif(wdev)->mgmt;
}

static void vwifi_update_mgmt_frame_registrations(struct wiphy *wiphy,
                                                  struct wireless_dev *wdev,
                                                  struct mgmt_frame_regs *upd)
{
    struct vwifi_mgmt *mgmt = vwifi_wdev_mgmt(wdev);

    spin_lock_bh(&vif_list_lock);
    mgmt->rx_stypes = upd->interface_stypes;
    mgmt->mcast_stypes = upd->interface_mcast_stypes;
    spin_unlock_bh(&vif_list_lock);
}

/* Independent ROC and TX cookies can share one temporary channel. */
static struct ieee80211_channel *vwifi_mgmt_dwell(struct vwifi_mgmt *mgmt)
{
    struct vwifi_mgmt_frame *tx;

    if (mgmt->roc_chan)
        return mgmt->roc_chan;
    list_for_each_entry (tx, &mgmt->tx_queue, list) {
        if (tx->sent && tx->wait)
            return tx->chan;
    }
    return NULL;
}

static struct ieee80211_channel *vwifi_mgmt_channel(struct vwifi_mgmt *mgmt)
{
    struct ieee80211_channel *chan = vwifi_mgmt_dwell(mgmt);
    struct vwifi_vif *vif = mgmt->vif;

    if (chan || !mgmt->wdev->netdev)
        return chan;
    if (vif->ap_enabled)
        return vif->chandef.chan;
    /* A pending transmission must never retain a peer's channel pointer. */
    if (vif->sae_state != VWIFI_SAE_NONE || vif->ft)
        return ieee80211_get_channel(
            mgmt->wdev->wiphy, vif->pending_ap->chandef.chan->center_freq);
    if (vif->ap)
        return ieee80211_get_channel(mgmt->wdev->wiphy,
                                     vif->ap->chandef.chan->center_freq);
    if (!list_empty(&vif->ibss_list))
        return vif->ibss_chandef.chan;
    return NULL;
}

static bool vwifi_can_probe(struct ieee80211_channel *chan)
{
    return !(chan->flags & (IEEE80211_CHAN_DISABLED | IEEE80211_CHAN_NO_IR |
                            IEEE80211_CHAN_RADAR));
}

/* P2P devices listen for replies to their own probes. Local AP discovery
 * on a station is offloaded, so only injection supplies raw scan results.
 */
static bool vwifi_scan_frame(struct vwifi_mgmt *dst,
                             const struct ieee80211_mgmt *hdr,
                             bool injected)
{
    if (dst->wdev->iftype == NL80211_IFTYPE_P2P_DEVICE)
        return dst->scan && !is_multicast_ether_addr(hdr->da) &&
               ieee80211_is_probe_resp(hdr->frame_control);
    return injected && dst->wdev->iftype == NL80211_IFTYPE_STATION &&
           (ieee80211_is_beacon(hdr->frame_control) ||
            ieee80211_is_probe_resp(hdr->frame_control));
}

/* The scan covers all requested channels until completion. Stations can
 * also hear broadcasts and replies to their interface address during a
 * randomized scan.
 */
static struct ieee80211_channel *vwifi_scan_channel(
    struct vwifi_mgmt *dst,
    const struct ieee80211_mgmt *hdr,
    u32 freq)
{
    const struct cfg80211_scan_request *req = dst->scan;
    bool p2p = dst->wdev->iftype == NL80211_IFTYPE_P2P_DEVICE;
    int i;

    if (!req || (is_valid_ether_addr(req->bssid) &&
                 !ether_addr_equal(req->bssid, hdr->bssid)))
        return NULL;

    if (p2p) {
        if (!ether_addr_equal(hdr->da, dst->vif->scan_addr))
            return NULL;
    } else if (!is_broadcast_ether_addr(hdr->da)) {
        if (ieee80211_is_beacon(hdr->frame_control) ||
            (!ether_addr_equal(hdr->da, dst->vif->scan_addr) &&
             !ether_addr_equal(hdr->da, wdev_address(dst->wdev))))
            return NULL;
    }

    for (i = 0; i < req->n_channels; i++) {
        struct ieee80211_channel *chan = req->channels[i];

        if (chan->center_freq == freq && (!p2p || vwifi_can_probe(chan)))
            return chan;
    }
    return NULL;
}

static void vwifi_scan_result(struct wiphy *wiphy,
                              struct ieee80211_channel *chan,
                              int dbm,
                              struct ieee80211_mgmt *hdr,
                              size_t len)
{
    struct cfg80211_inform_bss data = {
        .chan = chan,
        .signal = DBM_TO_MBM(dbm),
        .boottime_ns = ktime_get_boottime_ns(),
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 7, 0)
        .scan_width = NL80211_BSS_CHAN_WIDTH_20,
#endif
    };
    struct cfg80211_bss *bss;

    if (len < offsetof(struct ieee80211_mgmt, u.probe_resp.variable))
        return;
    bss = cfg80211_inform_bss_frame_data(wiphy, &data, hdr, len, GFP_ATOMIC);
    cfg80211_put_bss(wiphy, bss);
}

static void vwifi_ft_rx(struct vwifi_vif *sta,
                        const struct ieee80211_mgmt *hdr,
                        size_t len);

static struct ieee80211_channel *vwifi_mgmt_receiver(
    struct vwifi_mgmt *dst,
    const struct ieee80211_mgmt *hdr,
    u32 freq,
    bool scan)
{
    struct vwifi_vif *vif = dst->vif;
    struct ieee80211_channel *chan;

    if (!dst->running)
        return NULL;
    if (scan)
        return vwifi_scan_channel(dst, hdr, freq);
    if (!is_multicast_ether_addr(hdr->da) &&
        !ether_addr_equal(hdr->da, wdev_address(dst->wdev)))
        return NULL;
    chan = vwifi_mgmt_channel(dst);
    if (chan && chan->center_freq == freq)
        return chan;

    /* Some radios keep listening on the associated channel during a
     * remain-on-channel request or a management TX response wait.
     */
    if (vif->radio->home_rx && vif->ap &&
        vif->ap->chandef.chan->center_freq == freq && vwifi_mgmt_dwell(dst))
        return ieee80211_get_channel(dst->wdev->wiphy, freq);
    return NULL;
}

static void vwifi_disconnect_sta(struct vwifi_vif *sta, u16 reason, bool local);

/* Management RX can run from a timer with vif_list_lock held. The
 * cfg80211 notification may sleep, so keep the frame until process context.
 */
static void vwifi_unprot_work(struct work_struct *work)
{
    struct vwifi_mgmt *mgmt = container_of(work, struct vwifi_mgmt, unprot_work);
    struct sk_buff *skb;

    while ((skb = skb_dequeue(&mgmt->unprot_queue))) {
        cfg80211_rx_unprot_mlme_mgmt(mgmt->wdev->netdev, skb->data, skb->len);
        consume_skb(skb);
    }
}

static void vwifi_rx_disconnect(struct vwifi_vif *sta,
                                const struct ieee80211_mgmt *hdr,
                                size_t len)
{
    struct vwifi_mgmt *mgmt = &sta->mgmt;
    size_t hdrlen = ieee80211_hdrlen(hdr->frame_control);
    struct sk_buff *skb;

    if (!sta->ap || len < hdrlen + sizeof(__le16) ||
        !ether_addr_equal(hdr->sa, sta->bssid) ||
        !ether_addr_equal(hdr->bssid, sta->bssid))
        return;

    if (sta->mfp && !ieee80211_has_protected(hdr->frame_control)) {
        if (!sta->radio->unprot_mlme ||
            skb_queue_len(&mgmt->unprot_queue) >= VWIFI_MGMT_MAX_PENDING)
            return;
        skb = alloc_skb(len, GFP_ATOMIC);
        if (!skb)
            return;
        skb_put_data(skb, hdr, len);
        skb_queue_tail(&mgmt->unprot_queue, skb);
        schedule_work(&mgmt->unprot_work);
        return;
    }
    vwifi_disconnect_sta(sta, get_unaligned_le16((const u8 *) hdr + hdrlen),
                         false);
}

static void vwifi_sae_rx(struct vwifi_vif *sta,
                         const struct ieee80211_mgmt *hdr,
                         size_t len);

static void vwifi_mgmt_rx(struct vwifi_vif *src,
                          struct vwifi_mgmt *dst,
                          struct ieee80211_channel *chan,
                          int dbm,
                          u8 *buf,
                          size_t len,
                          bool scan)
{
    struct ieee80211_mgmt *hdr = (void *) buf;
    bool multicast = is_multicast_ether_addr(hdr->da);
    u16 stype = le16_to_cpu(hdr->frame_control) & IEEE80211_FCTL_STYPE;

    if (stype == IEEE80211_STYPE_DEAUTH || stype == IEEE80211_STYPE_DISASSOC)
        vwifi_rx_disconnect(dst->vif, hdr, len);

    if (!src && !dbm)
        dbm = -50;
    if (stype == IEEE80211_STYPE_BEACON && dst->vif->ap_enabled &&
        (dst->wdev->wiphy->flags & WIPHY_FLAG_REPORTS_OBSS)) {
        if (len >= DOT11_MGMT_HDR_LEN + DOT11_BCN_PRB_FIXED_LEN)
            cfg80211_report_obss_beacon(dst->wdev->wiphy, buf, len,
                                        chan->center_freq,
                                        dbm ?: vwifi_signal(dst->vif, src));
        return;
    }
    if (!dbm)
        dbm = dst->vif->ap_enabled ? vwifi_signal(src, dst->vif)
                                   : vwifi_signal(dst->vif, src);
    if (scan)
        vwifi_scan_result(dst->wdev->wiphy, chan, dbm, hdr, len);
    if (!multicast && stype == IEEE80211_STYPE_AUTH && src &&
        dst->vif->pending_ap == src && dst->vif->psk && dst->vif->psk->sae) {
        vwifi_sae_rx(dst->vif, hdr, len);
        return;
    }
    if (!multicast && dst->vif->ft && dst->vif->pending_ap == src &&
        (stype == IEEE80211_STYPE_AUTH || stype == IEEE80211_STYPE_ASSOC_RESP ||
         stype == IEEE80211_STYPE_REASSOC_RESP)) {
        vwifi_ft_rx(dst->vif, hdr, len);
        return;
    }
    if (!(dst->rx_stypes & BIT(stype >> 4)))
        return;
    if (multicast && stype == IEEE80211_STYPE_ACTION &&
        !(dst->mcast_stypes & BIT(stype >> 4)))
        return;

    cfg80211_rx_mgmt(dst->wdev, chan->center_freq, dbm, buf, len, 0);
}

/* Keys are not simulated, but the receiver of a robust management frame
 * on a link with management frame protection still has to see that the
 * peer protected it. A real receiver keeps the Protected bit after
 * decryption. An injected frame stays as given, even from a peer's address.
 */
static bool vwifi_mgmt_protected(struct vwifi_vif *src,
                                 struct vwifi_vif *dst,
                                 const u8 *buf,
                                 size_t len)
{
    const struct ieee80211_mgmt *hdr = (const void *) buf;
    struct vwifi_vif *sta, *ap;

    if (len <= DOT11_MGMT_HDR_LEN || is_multicast_ether_addr(hdr->da) ||
        !_ieee80211_is_robust_mgmt_frame((struct ieee80211_hdr *) buf))
        return false;
    sta = vwifi_is_client(src) ? src : dst;
    ap = sta == src ? dst : src;
    return vwifi_is_client(sta) && sta->mfp && sta->ap == ap;
}

static bool vwifi_mgmt_deliver(struct vwifi_vif *src,
                               struct vwifi_mgmt_frame *tx)
{
    struct vwifi_group *group = tx->receiver ? tx->receiver->group : src->group;
    struct ieee80211_mgmt *hdr = (void *) tx->buf;
    bool multicast = is_multicast_ether_addr(hdr->da);
    struct vwifi_mgmt *dst;
    struct vwifi_radio *last_radio = NULL;
    enum vwifi_mgmt_path path =
        tx->report_status ? VWIFI_MGMT_TX_STATUS : VWIFI_MGMT_FRAME;
    struct vwifi_mgmt_verdict verdict = {.action = VWIFI_MGMT_PASS};
    unsigned int status_delay = 0;
    bool ack = false, protect;

    list_for_each_entry (dst, &group->mgmt, list) {
        struct ieee80211_channel *chan;
        bool scan;

        if ((src && src->radio == dst->vif->radio) ||
            (tx->receiver && dst->vif->radio != tx->receiver))
            continue;
        scan = vwifi_scan_frame(dst, hdr, tx->receiver != NULL);
        chan = vwifi_mgmt_receiver(dst, hdr, tx->chan->center_freq, scan);
        if (!chan)
            continue;

        /* A single over-the-air delivery may reach multiple interfaces.
         * Consume a counted filter only once per receiving radio.
         */
        if (dst->vif->radio != last_radio) {
            last_radio = dst->vif->radio;
            verdict = vwifi_mgmt_match(src, dst->vif, chan->center_freq,
                                       tx->buf, tx->len, path);
            /* A broadcast can match several receivers but has one cookie. */
            status_delay = max(status_delay, verdict.status_delay_ms);
        }
        if (verdict.action == VWIFI_MGMT_DROP)
            continue;

        /* A radio ACKs addressed frames independently of userspace watches. */
        if (src && !multicast && verdict.action != VWIFI_MGMT_DROP_ACK &&
            !vwifi_blocked(dst->vif, src))
            ack = true;
        if (verdict.action == VWIFI_MGMT_ACK_ONLY)
            continue;
        /* A delayed RX has its own copy, independent of TX status. */
        protect = !tx->receiver &&
                  vwifi_mgmt_protected(src, dst->vif, tx->buf, tx->len);
        if (protect)
            hdr->frame_control |= cpu_to_le16(IEEE80211_FCTL_PROTECTED);
        if (verdict.delay_ms)
            vwifi_delay_mgmt(src, dst->vif, chan->center_freq, tx->signal,
                             tx->buf, tx->len, scan, verdict.delay_ms);
        else
            vwifi_mgmt_rx(src, dst, chan, tx->signal, tx->buf, tx->len, scan);
        /* The sender's TX status reports the frame as it submitted it. */
        if (protect)
            hdr->frame_control &= ~cpu_to_le16(IEEE80211_FCTL_PROTECTED);
    }
    if (tx->report_status)
        tx->status_due = jiffies + msecs_to_jiffies(status_delay);
    return ack;
}

static void vwifi_roc_expired(struct vwifi_mgmt *mgmt)
{
    cfg80211_remain_on_channel_expired(mgmt->wdev, mgmt->roc_cookie,
                                       mgmt->roc_chan, GFP_ATOMIC);
    mgmt->roc_chan = NULL;
}

static void vwifi_mgmt_free_tx(struct vwifi_mgmt *mgmt,
                               struct vwifi_mgmt_frame *tx)
{
    list_del(&tx->list);
    mgmt->pending--;
    kfree(tx);
}

static void vwifi_mgmt_end_wait(struct vwifi_mgmt *mgmt,
                                struct vwifi_mgmt_frame *tx)
{
    cfg80211_tx_mgmt_expired(mgmt->wdev, tx->cookie, tx->chan, GFP_ATOMIC);
    tx->wait = 0;
}

static void vwifi_mgmt_report_status(struct vwifi_mgmt *mgmt,
                                     struct vwifi_mgmt_frame *tx)
{
    cfg80211_mgmt_tx_status(mgmt->wdev, tx->cookie, tx->buf, tx->len, tx->acked,
                            GFP_ATOMIC);
    tx->report_status = false;
}

static void vwifi_mgmt_cancel_tx(struct vwifi_mgmt *mgmt,
                                 struct vwifi_mgmt_frame *tx)
{
    if (tx->report_status)
        vwifi_mgmt_report_status(mgmt, tx);
    if (tx->wait)
        vwifi_mgmt_end_wait(mgmt, tx);
    vwifi_mgmt_free_tx(mgmt, tx);
}

/* Start ROC and transmit asynchronously so the request can return its cookie
 * before the corresponding events. Cancellation and expiry serialize here.
 */
static void vwifi_mgmt_timer(struct timer_list *timer)
{
    struct vwifi_mgmt *mgmt = container_of(timer, struct vwifi_mgmt, timer);
    struct vwifi_mgmt_frame *tx, *tmp;
    struct ieee80211_channel *dwell;
    unsigned long now;

    spin_lock(&vif_list_lock);
    now = jiffies;
    if (mgmt->roc_chan && time_after_eq(now, mgmt->roc_due)) {
        if (mgmt->roc_duration) {
            cfg80211_ready_on_channel(mgmt->wdev, mgmt->roc_cookie,
                                      mgmt->roc_chan, mgmt->roc_duration,
                                      GFP_ATOMIC);
            mgmt->roc_due = now + msecs_to_jiffies(mgmt->roc_duration);
            mgmt->roc_duration = 0;
        } else {
            vwifi_roc_expired(mgmt);
        }
    }
    if (mgmt->roc_chan)
        timer_reduce(timer, mgmt->roc_due);

    /* Only a response wait holds the channel. A TX status can arrive
     * after the wait expires or after a later frame's status.
     */
    dwell = mgmt->roc_chan;
    list_for_each_entry_safe (tx, tmp, &mgmt->tx_queue, list) {
        if (!tx->sent) {
            if (time_before(now, tx->due)) {
                timer_reduce(timer, tx->due);
                break;
            }
            if (dwell && dwell != tx->chan)
                break;
            tx->acked = vwifi_mgmt_deliver(mgmt->vif, tx);
            tx->sent = true;
            tx->due = now + msecs_to_jiffies(tx->wait);
        }
        if (tx->report_status) {
            if (time_before(jiffies, tx->status_due))
                timer_reduce(timer, tx->status_due);
            else
                vwifi_mgmt_report_status(mgmt, tx);
        }
        if (tx->wait) {
            if (time_before(now, tx->due)) {
                dwell = tx->chan;
                timer_reduce(timer, tx->due);
            } else {
                vwifi_mgmt_end_wait(mgmt, tx);
            }
        }
        if (!tx->wait && !tx->report_status)
            vwifi_mgmt_free_tx(mgmt, tx);
    }
    spin_unlock(&vif_list_lock);
}

static void vwifi_mgmt_init(struct vwifi_mgmt *mgmt,
                            struct vwifi_vif *vif,
                            struct wireless_dev *wdev)
{
    struct vwifi_mgmt *pos;
    struct list_head *before = &vif->group->mgmt;

    mgmt->wdev = wdev;
    mgmt->vif = vif;
    timer_setup(&mgmt->timer, vwifi_mgmt_timer, 0);
    INIT_LIST_HEAD(&mgmt->tx_queue);
    skb_queue_head_init(&mgmt->unprot_queue);
    INIT_WORK(&mgmt->unprot_work, vwifi_unprot_work);
    spin_lock_bh(&vif_list_lock);
    /* Keep each radio's endpoints adjacent for vwifi_mgmt_deliver(). */
    list_for_each_entry (pos, &vif->group->mgmt, list) {
        if (pos->vif->radio == vif->radio) {
            before = &pos->list;
            break;
        }
    }
    list_add_tail(&mgmt->list, before);
    spin_unlock_bh(&vif_list_lock);
}

static void vwifi_mgmt_start(struct vwifi_mgmt *mgmt)
{
    spin_lock_bh(&vif_list_lock);
    mgmt->running = true;
    spin_unlock_bh(&vif_list_lock);
}

static void vwifi_mgmt_stop(struct vwifi_mgmt *mgmt)
{
    struct vwifi_mgmt_frame *tx, *tmp;

    spin_lock_bh(&vif_list_lock);
    mgmt->running = false;
    vwifi_flush_frames(mgmt->vif);
    if (mgmt->roc_chan)
        vwifi_roc_expired(mgmt);
    list_for_each_entry_safe (tx, tmp, &mgmt->tx_queue, list)
        vwifi_mgmt_cancel_tx(mgmt, tx);
    spin_unlock_bh(&vif_list_lock);
    cancel_work_sync(&mgmt->unprot_work);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 84)
    timer_delete_sync(&mgmt->timer);
#else
    del_timer_sync(&mgmt->timer);
#endif
}

static void vwifi_mgmt_deinit(struct vwifi_mgmt *mgmt)
{
    vwifi_mgmt_stop(mgmt);
    spin_lock_bh(&vif_list_lock);
    list_del(&mgmt->list);
    spin_unlock_bh(&vif_list_lock);
}

/* cfg80211 assigns both cookies starting with Linux 7.3. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 3, 0)
static atomic64_t vwifi_next_cookie = ATOMIC64_INIT(0);
#endif

static int vwifi_remain_on_channel(struct wiphy *wiphy,
                                   struct wireless_dev *wdev,
                                   struct ieee80211_channel *chan,
                                   unsigned int duration,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
                                   u64 cookie,
                                   const u8 *rx_addr)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(7, 2, 0)
                                   u64 *cookie,
                                   const u8 *rx_addr)
#else
                                   u64 *cookie)
#endif
{
    struct vwifi_mgmt *mgmt = vwifi_wdev_mgmt(wdev);
    struct ieee80211_channel *dwell;
    int ret = 0;

    if (READ_ONCE(vwifi_virtio_enabled))
        return -EOPNOTSUPP;
    spin_lock_bh(&vif_list_lock);
    dwell = vwifi_mgmt_dwell(mgmt);
    if (!mgmt->running) {
        ret = -ENETDOWN;
    } else if (mgmt->roc_chan || (dwell && dwell != chan)) {
        ret = -EBUSY;
    } else {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
        mgmt->roc_cookie = cookie;
#else
        mgmt->roc_cookie = *cookie = atomic64_inc_return(&vwifi_next_cookie);
#endif
        mgmt->roc_chan = chan;
        mgmt->roc_duration = duration;
        mgmt->roc_due = jiffies + 1;
        timer_reduce(&mgmt->timer, mgmt->roc_due);
    }
    spin_unlock_bh(&vif_list_lock);
    return ret;
}

static int vwifi_cancel_remain_on_channel(struct wiphy *wiphy,
                                          struct wireless_dev *wdev,
                                          u64 cookie)
{
    struct vwifi_mgmt *mgmt = vwifi_wdev_mgmt(wdev);
    int ret = -ENOENT;

    spin_lock_bh(&vif_list_lock);
    if (mgmt->roc_chan && mgmt->roc_cookie == cookie) {
        vwifi_roc_expired(mgmt);
        if (mgmt->pending)
            timer_reduce(&mgmt->timer, jiffies + 1);
        ret = 0;
    }
    spin_unlock_bh(&vif_list_lock);
    return ret;
}

static int vwifi_mgmt_tx(struct wiphy *wiphy,
                         struct wireless_dev *wdev,
                         struct cfg80211_mgmt_tx_params *params,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
                         u64 cookie)
#else
                         u64 *cookie)
#endif
{
    const struct ieee80211_mgmt *hdr = (const void *) params->buf;
    struct vwifi_mgmt *mgmt = vwifi_wdev_mgmt(wdev);
    struct ieee80211_channel *chan;
    struct vwifi_mgmt_frame *tx;
    int ret = 0;

    if (READ_ONCE(vwifi_virtio_enabled))
        return -EOPNOTSUPP;
    if (params->len < DOT11_MGMT_HDR_LEN ||
        params->len < ieee80211_hdrlen(hdr->frame_control))
        return -EINVAL;

    tx = kzalloc(struct_size(tx, buf, params->len), GFP_KERNEL);
    if (!tx)
        return -ENOMEM;
    tx->report_status = !params->dont_wait_for_ack;
    tx->wait = params->wait;
    tx->len = params->len;
    memcpy(tx->buf, params->buf, tx->len);

    spin_lock_bh(&vif_list_lock);
    chan = params->chan ?: vwifi_mgmt_channel(mgmt);
    if (!mgmt->running)
        ret = -ENETDOWN;
    else if (!chan || (params->chan && !params->offchan &&
                       chan != vwifi_mgmt_channel(mgmt)))
        ret = -EINVAL;
    else if (mgmt->pending >= VWIFI_MGMT_MAX_PENDING)
        ret = -EBUSY;
    else {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
        tx->cookie = cookie;
#else
        tx->cookie = atomic64_inc_return(&vwifi_next_cookie);
        if (cookie)
            *cookie = tx->cookie;
#endif
        tx->chan = chan;
        tx->due = jiffies + 1;
        list_add_tail(&tx->list, &mgmt->tx_queue);
        mgmt->pending++;
        timer_reduce(&mgmt->timer, tx->due);
    }
    spin_unlock_bh(&vif_list_lock);
    if (ret)
        kfree(tx);
    return ret;
}

static int vwifi_mgmt_tx_cancel_wait(struct wiphy *wiphy,
                                     struct wireless_dev *wdev,
                                     u64 cookie)
{
    struct vwifi_mgmt *mgmt = vwifi_wdev_mgmt(wdev);
    struct vwifi_mgmt_frame *tx;
    int ret = -ENOENT;

    spin_lock_bh(&vif_list_lock);
    list_for_each_entry (tx, &mgmt->tx_queue, list) {
        if (tx->cookie != cookie || !tx->wait)
            continue;
        /* Canceling the response wait cannot undo a transmission. */
        if (tx->sent && tx->report_status)
            vwifi_mgmt_end_wait(mgmt, tx);
        else
            vwifi_mgmt_cancel_tx(mgmt, tx);
        if (mgmt->pending)
            timer_reduce(&mgmt->timer, jiffies + 1);
        ret = 0;
        break;
    }
    spin_unlock_bh(&vif_list_lock);
    return ret;
}

static void vwifi_virtio_fill_vq(struct virtqueue *vq, u8 vnet_hdr_len);

static int vwifi_ndo_open(struct net_device *dev)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(dev);

    vwifi_mgmt_start(&vif->mgmt);
    netif_start_queue(dev);

    vwifi_virtio_fill_vq(vwifi_vqs[VWIFI_VQ_RX], vif->vnet_hdr_len);

    return 0;
}

/* vif_list_lock also protects frame rules and their pending deliveries.
 * Disconnect discards in-flight frames, deletion also removes the rules.
 */
struct vwifi_filter {
    struct list_head list;
    struct vwifi_radio *src, *dst;
    __be16 proto;
    int delay_ms;
};

struct vwifi_frame {
    struct list_head list;
    struct vwifi_vif *src, *dst;
    unsigned long expires;
    enum { VWIFI_DATA, VWIFI_MGMT, VWIFI_KICK } type;
    union {
        struct sk_buff *skb;
        struct {
            u32 freq;
            int signal;
            size_t len;
            bool scan;
        };
        u16 reason;
    };
    u8 buf[];
};

#define VWIFI_MAX_PENDING 128

static int vwifi_set_filter(struct vwifi_radio *src,
                            struct vwifi_radio *dst,
                            u16 proto,
                            int delay_ms)
{
    struct vwifi_filter *rule;

    if (src == dst || delay_ms < -1 || delay_ms > 60000)
        return -EINVAL;

    list_for_each_entry (rule, &src->group->filters, list) {
        if (rule->src != src || rule->dst != dst || rule->proto != htons(proto))
            continue;
        if (!delay_ms) {
            list_del(&rule->list);
            kfree(rule);
        } else {
            rule->delay_ms = delay_ms;
        }
        return 0;
    }

    if (!delay_ms)
        return 0;
    rule = kmalloc(sizeof(*rule), GFP_ATOMIC);
    if (!rule)
        return -ENOMEM;

    rule->src = src;
    rule->dst = dst;
    rule->proto = htons(proto);
    rule->delay_ms = delay_ms;
    list_add(&rule->list, &src->group->filters);
    return 0;
}

static int vwifi_frame_delay(struct vwifi_vif *src,
                             struct vwifi_vif *dst,
                             __be16 proto)
{
    struct vwifi_filter *rule;
    int delay = 0;

    /* A specific EtherType takes precedence over a wildcard. */
    list_for_each_entry (rule, &src->group->filters, list) {
        if (rule->src != src->radio || rule->dst != dst->radio)
            continue;
        if (rule->proto == proto)
            return rule->delay_ms;
        if (!rule->proto)
            delay = rule->delay_ms;
    }
    return delay;
}

static const char *const vwifi_mgmt_actions[] = {
    [VWIFI_MGMT_DROP] = "drop",
    [VWIFI_MGMT_PASS] = "pass",
    [VWIFI_MGMT_ACK_ONLY] = "ack_only",
    [VWIFI_MGMT_DROP_ACK] = "drop_ack",
};

/* A NULL endpoint matches any radio in this group. Offsets count from
 * the start of the 802.11 header, as in OWD's hwsim frame rules.
 */
struct vwifi_mgmt_filter {
    struct list_head list;
    struct vwifi_radio *src, *dst;
    int count;
    struct vwifi_mgmt_verdict verdict;
    u16 freq, offset;
    u8 subtype;
    u8 len;
    u8 match[32];
};

/* Check eligible receivers under vif_list_lock. A one-shot rule counts
 * matching deliveries, so other channels and destinations do not consume it.
 */
static struct vwifi_mgmt_verdict vwifi_mgmt_match(struct vwifi_vif *src,
                                                  struct vwifi_vif *dst,
                                                  u32 freq,
                                                  const u8 *buf,
                                                  size_t len,
                                                  enum vwifi_mgmt_path path)
{
    struct vwifi_mgmt_filter *rule;

    if (src && vwifi_blocked(src, dst))
        return (struct vwifi_mgmt_verdict) {.action = VWIFI_MGMT_DROP};

    list_for_each_entry (rule, &dst->group->mgmt_filters, list) {
        if (!rule->count || (rule->src && (!src || rule->src != src->radio)) ||
            (rule->dst && rule->dst != dst->radio))
            continue;
        if (rule->freq && rule->freq != freq)
            continue;
        if (rule->subtype != U8_MAX && (!len || rule->subtype != buf[0]))
            continue;
        if (rule->offset + rule->len > len ||
            memcmp(buf + rule->offset, rule->match, rule->len))
            continue;

        /* Only count a rule if this path can honor it. Reserve ACK
         * actions and status delays for requests with a TX status.
         */
        if (path != VWIFI_MGMT_TX_STATUS &&
            (rule->verdict.status_delay_ms ||
             rule->verdict.action == VWIFI_MGMT_ACK_ONLY ||
             rule->verdict.action == VWIFI_MGMT_DROP_ACK))
            continue;
        if (path == VWIFI_MGMT_DEL_STA &&
            rule->verdict.action != VWIFI_MGMT_PASS)
            continue;
        if (path == VWIFI_MGMT_IMMEDIATE && rule->verdict.delay_ms)
            continue;

        /* Keep a spent rule until the writer clears or replaces it. */
        if (rule->count > 0)
            WRITE_ONCE(rule->count, rule->count - 1);
        return rule->verdict;
    }
    return (struct vwifi_mgmt_verdict) {.action = VWIFI_MGMT_PASS};
}

static void vwifi_purge_mgmt_filters(struct vwifi_group *group,
                                     struct vwifi_radio *radio)
{
    struct vwifi_mgmt_filter *rule, *tmp;

    list_for_each_entry_safe (rule, tmp, &group->mgmt_filters, list) {
        if (radio && rule->src != radio && rule->dst != radio)
            continue;
        list_del(&rule->list);
        kfree(rule);
    }
}

/* The local SME models only the first frame control byte. Do not invent
 * frame contents for rules which match a header or body beyond it.
 */
static bool vwifi_sme_blocked(struct vwifi_vif *src,
                              struct vwifi_vif *dst,
                              u8 subtype,
                              unsigned int *delay_ms)
{
    struct vwifi_vif *ap = src->ap_enabled ? src : dst;
    u32 freq = ap->chandef.chan->center_freq;
    struct vwifi_mgmt_verdict verdict =
        vwifi_mgmt_match(src, dst, freq, &subtype, sizeof(subtype),
                         delay_ms ? VWIFI_MGMT_FRAME : VWIFI_MGMT_IMMEDIATE);

    if (delay_ms)
        *delay_ms += verdict.delay_ms;
    return vwifi_mgmt_blocked(verdict);
}

static bool vwifi_auth_blocked(struct vwifi_vif *sta,
                               struct vwifi_vif *ap,
                               unsigned int *delay_ms)
{
    return vwifi_sme_blocked(sta, ap, IEEE80211_STYPE_AUTH, delay_ms) ||
           vwifi_sme_blocked(ap, sta, IEEE80211_STYPE_AUTH, delay_ms);
}

static bool vwifi_assoc_req_blocked(struct vwifi_vif *sta,
                                    struct vwifi_vif *ap,
                                    bool reassoc,
                                    unsigned int *delay_ms)
{
    return vwifi_sme_blocked(
        sta, ap,
        reassoc ? IEEE80211_STYPE_REASSOC_REQ : IEEE80211_STYPE_ASSOC_REQ,
        delay_ms);
}

static bool vwifi_assoc_resp_blocked(struct vwifi_vif *sta,
                                     struct vwifi_vif *ap,
                                     bool reassoc,
                                     unsigned int *delay_ms)
{
    return vwifi_sme_blocked(
        ap, sta,
        reassoc ? IEEE80211_STYPE_REASSOC_RESP : IEEE80211_STYPE_ASSOC_RESP,
        delay_ms);
}

static void vwifi_flush_frames(struct vwifi_vif *vif)
{
    struct vwifi_frame *frame, *tmp;

    skb_queue_purge(&vif->mgmt.unprot_queue);
    list_for_each_entry_safe (frame, tmp, &vif->group->frames, list) {
        if (frame->src != vif && frame->dst != vif)
            continue;
        list_del(&frame->list);
        vif->group->pending--;
        if (frame->type == VWIFI_DATA)
            kfree_skb(frame->skb);
        kfree(frame);
    }
}

static void vwifi_purge_filters(struct vwifi_radio *radio)
{
    struct vwifi_filter *rule, *tmp;

    vwifi_purge_mgmt_filters(radio->group, radio);
    list_for_each_entry_safe (rule, tmp, &radio->group->filters, list) {
        if (rule->src == radio || rule->dst == radio) {
            list_del(&rule->list);
            kfree(rule);
        }
    }
}

static void vwifi_abort_scan(struct vwifi_vif *vif);
static void vwifi_fail_connect(struct vwifi_vif *sta, int status);

static void vwifi_clear_pmksas(struct vwifi_pmksa_cache *cache)
{
    memzero_explicit(cache->entries, sizeof(cache->entries));
    cache->count = 0;
}

static int vwifi_ndo_stop(struct net_device *dev)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(dev);

    netif_stop_queue(dev);
    vwifi_mgmt_stop(&vif->mgmt);
    vwifi_abort_scan(vif);
    cancel_work_sync(&vif->cqm_work);
    cancel_delayed_work_sync(&vif->loss_work);
    cancel_delayed_work_sync(&vif->pending_work);
    hrtimer_cancel(&vif->pmksa.timer);
    spin_lock_bh(&vif_list_lock);
    vwifi_reset_loss(vif);
    if (vif->pending_ap)
        vwifi_fail_connect(vif, WLAN_STATUS_UNSPECIFIED_FAILURE);
    if (vif->psk && vif->ap)
        vwifi_disconnect_sta(vif, WLAN_REASON_DEAUTH_LEAVING, true);
    memzero_explicit(&vif->cache, sizeof(vif->cache));
    /* SET_PMKSA requires a running netdev and eth_mac_addr requires
     * it down. Forget this station's keys before its MAC can change.
     */
    vwifi_clear_pmksas(&vif->pmksa);
    vwifi_flush_frames(vif);
    spin_unlock_bh(&vif_list_lock);
    return 0;
}

static struct net_device_stats *vwifi_ndo_get_stats(struct net_device *dev)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(dev);
    return &vif->stats;
}

static bool vwifi_ap_tx(struct vwifi_vif *ap,
                        struct vwifi_vif *origin,
                        struct sk_buff *skb);
static void vwifi_psk_rx(struct vwifi_vif *sta, struct sk_buff *skb);
static void vwifi_set_pending_timeout(struct vwifi_vif *sta,
                                      unsigned long delay);

/* An 802.1X authenticator can send M1 right after EAP-Success, before
 * userspace has had a chance to supply the new PMK. This applies to
 * reauthentication too, when the old PMK still has a valid PTK.
 */
static bool vwifi_offload_eapol(struct vwifi_vif *sta, struct sk_buff *skb)
{
    struct vwifi_psk *psk = sta->psk;
    const struct ethhdr *eth = (const void *) skb->data;
    const u8 *eapol = skb->data + ETH_HLEN;

    if (!psk->eap)
        return true;
    if (skb->len < ETH_HLEN + 4)
        return false;
    if (eapol[1] == 3) /* EAPOL-Key */
        return true;
    if (sta->sta_authorized && skb->len >= ETH_HLEN + 8 &&
        ether_addr_equal(eth->h_source, sta->bssid) && eapol[1] == 0 &&
        get_unaligned_be16(eapol + 2) == 4 && eapol[4] == 3 &&
        get_unaligned_be16(eapol + 6) == 4)
        psk->eap = VWIFI_1X_WAIT_PMK;
    return false;
}

static void vwifi_rx(struct vwifi_vif *src,
                     struct vwifi_vif *dst,
                     struct sk_buff *skb)
{
    const struct ethhdr *eth = (const struct ethhdr *) skb->data;

    dst->stats.rx_packets++;
    dst->stats.rx_bytes += skb->len;
    dst->active_time = jiffies;

    if (src->ap == dst && !is_multicast_ether_addr(eth->h_dest))
        vwifi_reset_loss(src);

    if (dst->psk && src == dst->ap && eth->h_proto == htons(ETH_P_PAE) &&
        vwifi_offload_eapol(dst, skb)) {
        vwifi_psk_rx(dst, skb);
        consume_skb(skb);
        return;
    }

    /* Relay unicast between stations. Group traffic also goes up the AP
     * stack. EAPOL terminates at the authenticator, even for a group DA.
     */
    if (vwifi_is_ap(dst) && eth->h_proto != htons(ETH_P_PAE) &&
        !ether_addr_equal(eth->h_dest, dst->ndev->dev_addr)) {
        vwifi_ap_tx(dst, src, skb);
        if (!is_multicast_ether_addr(eth->h_dest)) {
            consume_skb(skb);
            return;
        }
    }

    /* This scrubs sender metadata when crossing network namespaces. */
    if (dev_forward_skb(dst->ndev, skb) != NET_RX_SUCCESS)
        dst->stats.rx_dropped++;
}

/* Recheck the endpoint and channel at expiry without matching the rule
 * a second time. Stopping either interface purges its queued copies.
 */
static void vwifi_deliver_mgmt(struct vwifi_frame *frame)
{
    struct vwifi_vif *src = frame->src, *dst = frame->dst;
    struct ieee80211_mgmt *hdr = (void *) frame->buf;
    struct ieee80211_channel *chan;

    chan = vwifi_mgmt_receiver(&dst->mgmt, hdr, frame->freq, frame->scan);
    if (chan)
        vwifi_mgmt_rx(src, &dst->mgmt, chan, frame->signal, frame->buf,
                      frame->len, frame->scan);
}

static void vwifi_deliver_frames(struct timer_list *timer)
{
    struct vwifi_group *group =
        container_of(timer, struct vwifi_group, delivery_timer);
    struct vwifi_frame *frame;

    spin_lock(&vif_list_lock);
    while (!list_empty(&group->frames)) {
        frame = list_first_entry(&group->frames, struct vwifi_frame, list);
        if (time_before(jiffies, frame->expires)) {
            mod_timer(timer, frame->expires);
            break;
        }
        list_del(&frame->list);
        group->pending--;
        switch (frame->type) {
        case VWIFI_DATA:
            vwifi_rx(frame->src, frame->dst, frame->skb);
            break;
        case VWIFI_MGMT:
            vwifi_deliver_mgmt(frame);
            break;
        case VWIFI_KICK:
            if (frame->dst->ap == frame->src)
                vwifi_disconnect_sta(frame->dst, frame->reason, false);
            break;
        }
        kfree(frame);
    }
    spin_unlock(&vif_list_lock);
}

static void vwifi_filters_exit(struct vwifi_group *group)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 84)
    timer_delete_sync(&group->delivery_timer);
#else
    del_timer_sync(&group->delivery_timer);
#endif
    /* Both endpoints can be wildcards, independent of a radio's lifetime. */
    vwifi_purge_mgmt_filters(group, NULL);
}

static struct vwifi_frame *vwifi_queue_frame(struct vwifi_vif *src,
                                             struct vwifi_vif *dst,
                                             unsigned int delay_ms,
                                             size_t len)
{
    struct vwifi_group *group = dst->group;
    struct vwifi_frame *frame, *pos;

    if (group->pending >= VWIFI_MAX_PENDING)
        return NULL;
    frame = kmalloc(struct_size(frame, buf, len), GFP_ATOMIC);
    if (!frame)
        return NULL;

    frame->src = src;
    frame->dst = dst;
    frame->expires = jiffies + msecs_to_jiffies(delay_ms);

    /* Keep equal-deadline frames in transmit order. */
    list_for_each_entry_reverse(pos, &group->frames, list)
    {
        if (time_before_eq(pos->expires, frame->expires))
            break;
    }
    list_add(&frame->list, &pos->list);
    group->pending++;
    if (list_is_first(&frame->list, &group->frames))
        mod_timer(&group->delivery_timer, frame->expires);
    return frame;
}

static void vwifi_delay_mgmt(struct vwifi_vif *src,
                             struct vwifi_vif *dst,
                             u32 freq,
                             int signal,
                             const u8 *buf,
                             size_t len,
                             bool scan,
                             unsigned int delay_ms)
{
    struct vwifi_frame *frame = vwifi_queue_frame(src, dst, delay_ms, len);

    if (!frame)
        return;
    frame->type = VWIFI_MGMT;
    frame->freq = freq;
    frame->signal = signal;
    frame->len = len;
    frame->scan = scan;
    memcpy(frame->buf, buf, len);
}

static bool vwifi_forward(struct vwifi_vif *src,
                          struct vwifi_vif *dst,
                          struct sk_buff *skb)
{
    const struct ethhdr *eth = (const struct ethhdr *) skb->data;
    struct vwifi_vif *sta = vwifi_is_client(src) ? src : dst;
    struct sk_buff *copy;
    int delay;

    if (src->group != dst->group || !netif_running(dst->ndev) ||
        denylist_check(dst, src))
        goto lost;
    if (sta->ap && sta->ap->csa.after && sta->ap->csa.block_tx)
        return false;
    /* Hotspot 2.0 can disable downstream group-addressed forwarding. */
    if (src->ap_enabled && src->beacon.dgaf_disabled &&
        is_multicast_ether_addr(eth->h_dest) && eth->h_proto != htons(ETH_P_PAE))
        return false;
    if (vwifi_is_client(sta) && eth->h_proto != htons(ETH_P_PAE) &&
        (!sta->sta_authorized || !sta->ap_authorized))
        return false;

    delay = vwifi_frame_delay(src, dst, eth->h_proto);
    if (delay < 0)
        goto lost;

    copy = skb_copy(skb, GFP_ATOMIC);
    if (!copy)
        return false;
    if (!delay)
        vwifi_rx(src, dst, copy);
    else {
        struct vwifi_frame *frame = vwifi_queue_frame(src, dst, delay, 0);

        if (!frame) {
            kfree_skb(copy);
            return false;
        }
        skb_dst_drop(copy);
        frame->type = VWIFI_DATA;
        frame->skb = copy;
    }
    return true;

lost:
    /* Count only losses on the station's hop to its AP. Local queue
     * limits and a closed controlled port are not radio failures.
     */
    if (src->radio->pkt_loss && src->ap == dst && !src->loss_reported &&
        !is_multicast_ether_addr(eth->h_dest)) {
        if (!src->lost_packets)
            src->loss_due = jiffies + HZ;
        if (++src->lost_packets == VWIFI_LOSS_THRESHOLD)
            vwifi_check_loss(src);
    }
    return false;
}

static bool vwifi_send(struct vwifi_vif *src,
                       struct vwifi_vif *dst,
                       struct sk_buff *skb)
{
    if (!vwifi_forward(src, dst, skb))
        return false;
    src->stats.tx_packets++;
    src->stats.tx_bytes += skb->len;
    src->active_time = jiffies;
    return true;
}

static bool vwifi_ap_tx(struct vwifi_vif *ap,
                        struct vwifi_vif *origin,
                        struct sk_buff *skb)
{
    const struct ethhdr *eth = (const struct ethhdr *) skb->data;
    struct vwifi_vif *sta;
    bool sent = false;

    list_for_each_entry (sta, &ap->bss_list, bss_list) {
        if (sta == origin ||
            (!is_multicast_ether_addr(eth->h_dest) &&
             !ether_addr_equal(eth->h_dest, sta->ndev->dev_addr)))
            continue;
        if (origin && denylist_check(sta, origin))
            continue;
        sent |= vwifi_send(ap, sta, skb);
    }
    return sent;
}

static netdev_tx_t vwifi_virtio_tx(struct vwifi_vif *vif, struct sk_buff *skb);

static netdev_tx_t vwifi_ndo_start_xmit(struct sk_buff *skb,
                                        struct net_device *dev)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(dev);
    struct vwifi_ibss_peer *peer;
    const struct ethhdr *eth;
    unsigned long flags;
    bool sent = false;

    spin_lock_irqsave(&vwifi_virtio_lock, flags);
    if (vwifi_virtio_enabled) {
        spin_unlock_irqrestore(&vwifi_virtio_lock, flags);
        return vwifi_virtio_tx(vif, skb);
    }
    spin_unlock_irqrestore(&vwifi_virtio_lock, flags);

    spin_lock_bh(&vif_list_lock);
    if (!pskb_may_pull(skb, ETH_HLEN))
        goto out;
    eth = (const struct ethhdr *) skb->data;

    switch (vif->wdev.iftype) {
    case NL80211_IFTYPE_STATION:
    case NL80211_IFTYPE_P2P_CLIENT:
        if (vif->ap && vif->ap->ap_enabled)
            sent = vwifi_send(vif, vif->ap, skb);
        break;
    case NL80211_IFTYPE_AP:
    case NL80211_IFTYPE_P2P_GO:
        if (vif->ap_enabled)
            sent = vwifi_ap_tx(vif, NULL, skb);
        break;
    case NL80211_IFTYPE_ADHOC:
        list_for_each_entry (peer, &vif->ibss_peers, list) {
            if (eth->h_proto != htons(ETH_P_PAE) &&
                (!peer->authorized || !peer->other->authorized))
                continue;
            if (is_multicast_ether_addr(eth->h_dest) ||
                ether_addr_equal(eth->h_dest, peer->vif->ndev->dev_addr))
                sent |= vwifi_send(vif, peer->vif, skb);
        }
        break;
    default:
        break;
    }

out:
    if (!sent)
        vif->stats.tx_dropped++;
    spin_unlock_bh(&vif_list_lock);
    dev_kfree_skb(skb);
    return NETDEV_TX_OK;
}

/* Structure of functions for network devices.
 * It should have at least ndo_start_xmit functions called for packet to be
 * sent.
 */
static struct net_device_ops vwifi_ndev_ops = {
    .ndo_open = vwifi_ndo_open,
    .ndo_set_mac_address = eth_mac_addr,
    .ndo_stop = vwifi_ndo_stop,
    .ndo_start_xmit = vwifi_ndo_start_xmit,
    .ndo_get_stats = vwifi_ndo_get_stats,
};

/* P2P devices in listen mode answer these through mgmt_tx. Include the
 * scanner's WSC and P2P elements verbatim and advertise only OFDM rates.
 */
static void vwifi_p2p_scan_start(struct vwifi_vif *vif)
{
    static const u8 rates[] = {
        WLAN_EID_SUPP_RATES, 8, 12, 18, 24, 36, 48, 72, 96, 108};
    const struct cfg80211_scan_request *req = vif->scan_request;
    struct vwifi_mgmt *mgmt = &vif->mgmt;
    struct vwifi_mgmt_frame *tx;
    struct ieee80211_mgmt *hdr;
    size_t len;
    int i, j;

    if (!req->n_ssids)
        return;

    len = DOT11_MGMT_HDR_LEN + 2 + IEEE80211_MAX_SSID_LEN + sizeof(rates) +
          req->ie_len;
    tx = kzalloc(struct_size(tx, buf, len), GFP_KERNEL);
    if (!tx)
        return;
    hdr = (void *) tx->buf;
    hdr->frame_control = cpu_to_le16(IEEE80211_STYPE_PROBE_REQ);
    eth_broadcast_addr(hdr->da);
    ether_addr_copy(hdr->sa, vif->scan_addr);
    eth_broadcast_addr(hdr->bssid);

    for (i = 0; i < req->n_ssids; i++) {
        const struct cfg80211_ssid *ssid = &req->ssids[i];
        u8 *pos = tx->buf + DOT11_MGMT_HDR_LEN;

        *pos++ = WLAN_EID_SSID;
        *pos++ = ssid->ssid_len;
        memcpy(pos, ssid->ssid, ssid->ssid_len);
        pos += ssid->ssid_len;
        memcpy(pos, rates, sizeof(rates));
        pos += sizeof(rates);
        if (req->ie_len)
            memcpy(pos, req->ie, req->ie_len);
        tx->len = pos - tx->buf + req->ie_len;

        for (j = 0; j < req->n_channels; j++) {
            tx->chan = req->channels[j];
            if (!vwifi_can_probe(tx->chan))
                continue;
            spin_lock_bh(&vif_list_lock);
            if (mgmt->running) {
                mgmt->scan = req;
                vwifi_mgmt_deliver(vif, tx);
            }
            spin_unlock_bh(&vif_list_lock);
        }
    }
    kfree(tx);
}

/* Stop management RX using the request before handing it to cfg80211. */
static void vwifi_scan_stop(struct vwifi_vif *vif)
{
    spin_lock_bh(&vif_list_lock);
    vif->mgmt.scan = NULL;
    spin_unlock_bh(&vif_list_lock);
}

static void vwifi_scan_timeout_work(struct work_struct *w)
{
    struct vwifi_vif *vif = container_of(w, struct vwifi_vif, ws_scan_timeout);
    struct cfg80211_scan_info info = {};

    inform_bss(vif);
    vwifi_scan_stop(vif);
    if (vif->wdev.iftype != NL80211_IFTYPE_P2P_DEVICE)
        ibss_inform_bss(vif);

    mutex_lock(&vif->lock);
    cfg80211_scan_done(vif->scan_request, &info);
    vif->scan_request = NULL;
    mutex_unlock(&vif->lock);
}

static void vwifi_scan_timeout(struct timer_list *t)
{
    struct vwifi_vif *vif = container_of(t, struct vwifi_vif, scan_timeout);

    if (vif->scan_request)
        schedule_work(&vif->ws_scan_timeout);
}

static void vwifi_virtio_scan_request(struct vwifi_vif *vif);

static void vwifi_scan_routine(struct work_struct *w)
{
    struct vwifi_vif *vif = container_of(w, struct vwifi_vif, ws_scan);
    unsigned long flags;

    spin_lock_irqsave(&vwifi_virtio_lock, flags);

    if (vwifi_virtio_enabled) {
        spin_unlock_irqrestore(&vwifi_virtio_lock, flags);
        vwifi_virtio_scan_request(vif);
        return;
    }

    spin_unlock_irqrestore(&vwifi_virtio_lock, flags);

    if (vif->wdev.iftype == NL80211_IFTYPE_P2P_DEVICE)
        vwifi_p2p_scan_start(vif);
    mod_timer(&vif->scan_timeout, jiffies + msecs_to_jiffies(SCAN_TIMEOUT_MS));
}

static void vwifi_virtio_connect_request(struct vwifi_vif *vif);

static void vwifi_virtio_disconnect(struct vwifi_vif *vif);

static void vwifi_connect_routine(struct work_struct *w)
{
    vwifi_virtio_connect_request(container_of(w, struct vwifi_vif, ws_connect));
}

static void vwifi_disconnect_routine(struct work_struct *w)
{
    vwifi_virtio_disconnect(container_of(w, struct vwifi_vif, ws_disconnect));
}

/* Local association state is protected by vif_list_lock. */
static void vwifi_psk_free(struct vwifi_psk *psk)
{
    if (!psk)
        return;
    crypto_free_shash(psk->mic);
    crypto_free_shash(psk->prf);
    kfree_skb(psk->early_m1);
    kfree(psk->resp_ie);
    kfree_sensitive(psk->sae);
    kfree_sensitive(psk);
}

/* Allocate synchronous transforms in process context. The handshake itself
 * runs on the normal frame delivery path, under vif_list_lock.
 */
static struct vwifi_psk *vwifi_psk_alloc(u32 akm)
{
    struct vwifi_psk *psk;
    bool sha256 = akm == WLAN_AKM_SUITE_FT_PSK || akm == WLAN_AKM_SUITE_SAE;
    int err;

    psk = kzalloc(sizeof(*psk), GFP_KERNEL);
    if (!psk)
        return ERR_PTR(-ENOMEM);
    psk->akm = akm;
    psk->mic = crypto_alloc_shash(sha256 ? "cmac(aes)" : "hmac(sha1)", 0, 0);
    if (IS_ERR(psk->mic)) {
        err = PTR_ERR(psk->mic);
        psk->mic = NULL;
        goto fail;
    }
    if (akm == WLAN_AKM_SUITE_8021X) {
        /* SET_PMK supplies the keyed transform after EAP. */
        psk->eap = VWIFI_1X_WAIT_PMK;
        return psk;
    }
    psk->prf = crypto_alloc_shash(sha256 ? "hmac(sha256)" : "hmac(sha1)", 0, 0);
    if (IS_ERR(psk->prf)) {
        err = PTR_ERR(psk->prf);
        psk->prf = NULL;
        goto fail;
    }
    return psk;
fail:
    vwifi_psk_free(psk);
    return ERR_PTR(err);
}

static void vwifi_ft_free(struct vwifi_ft *ft)
{
    if (!ft)
        return;
    vwifi_psk_free(ft->psk);
    kfree(ft->req_ie);
    kfree(ft->resp_ie);
    kfree(ft);
}

static struct vwifi_psk *vwifi_psk_new(
    struct wiphy *wiphy,
    const struct cfg80211_connect_params *sme)
{
    const struct cfg80211_crypto_settings *c = &sme->crypto;
    struct vwifi_psk *psk;
    bool ft, sae = !!c->sae_pwd;
    int err;

    if (c->n_akm_suites != 1)
        return ERR_PTR(-EOPNOTSUPP);
    ft = c->akm_suites[0] == WLAN_AKM_SUITE_FT_PSK;
    if (sae) {
        if (!wiphy_ext_feature_isset(wiphy, NL80211_EXT_FEATURE_SAE_OFFLOAD) ||
            c->psk || sme->want_1x || !c->sae_pwd_len ||
            c->sae_pwd_len > sizeof(psk->sae->request.password) ||
            c->akm_suites[0] != WLAN_AKM_SUITE_SAE ||
            sme->mfp != NL80211_MFP_REQUIRED ||
            sme->auth_type != NL80211_AUTHTYPE_SAE)
            return ERR_PTR(-EOPNOTSUPP);
    } else if (sme->want_1x) {
        if (c->psk || c->akm_suites[0] != WLAN_AKM_SUITE_8021X ||
            !wiphy_ext_feature_isset(wiphy,
                                     NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_1X))
            return ERR_PTR(-EOPNOTSUPP);
    } else if (!wiphy_ext_feature_isset(
                   wiphy, NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_PSK) ||
               (c->akm_suites[0] != WLAN_AKM_SUITE_PSK && !ft)) {
        return ERR_PTR(-EOPNOTSUPP);
    }
    if (c->wpa_versions !=
            (sae ? NL80211_WPA_VERSION_3 : NL80211_WPA_VERSION_2) ||
        (ft && (!(wiphy->flags & WIPHY_FLAG_SUPPORTS_FW_ROAM) ||
                sme->prev_bssid || sme->auth_type == NL80211_AUTHTYPE_FT)) ||
        c->n_ciphers_pairwise != 1 ||
        c->ciphers_pairwise[0] != WLAN_CIPHER_SUITE_CCMP ||
        c->cipher_group != WLAN_CIPHER_SUITE_CCMP ||
        (!sae && (sme->mfp == NL80211_MFP_REQUIRED ||
                  sme->auth_type == NL80211_AUTHTYPE_SAE)))
        return ERR_PTR(-EOPNOTSUPP);
    if (!sme->ie_len || !cfg80211_find_elem(WLAN_EID_RSN, sme->ie, sme->ie_len))
        return ERR_PTR(-EINVAL);

    psk = vwifi_psk_alloc(c->akm_suites[0]);
    if (IS_ERR(psk) || sme->want_1x)
        return psk;
    if (sae) {
        struct vwifi_sae *auth =
            kzalloc(struct_size(auth, ies, sme->ie_len), GFP_KERNEL);

        if (!auth) {
            vwifi_psk_free(psk);
            return ERR_PTR(-ENOMEM);
        }
        auth->pwe = c->sae_pwe;
        auth->request.password_len = c->sae_pwd_len;
        memcpy(auth->request.password, c->sae_pwd, c->sae_pwd_len);
        auth->request.ssid_len = sme->ssid_len;
        memcpy(auth->request.ssid, sme->ssid, sme->ssid_len);
        memcpy(auth->ies, sme->ie, sme->ie_len);
        auth->ie_len = sme->ie_len;
        psk->sae = auth;
        return psk;
    }
    memcpy(psk->pmk, c->psk, sizeof(psk->pmk));
    if (ft)
        return psk;
    err = crypto_shash_setkey(psk->prf, psk->pmk, sizeof(psk->pmk));
    if (!err)
        return psk;
    vwifi_psk_free(psk);
    return ERR_PTR(err);
}

/* RSN EAPOL-Key, including the IEEE 802.1X header covered by the MIC. */
struct vwifi_eapol_key {
    u8 version, type;
    __be16 length;
    u8 descriptor;
    __be16 info, key_len;
    __be64 replay;
    u8 nonce[32], iv[16], rsc[8], reserved[8], mic[16];
    __be16 data_len;
    u8 data[];
} __packed;

enum vwifi_key_info {
    VWIFI_KEY_SHA1 = 2,
    VWIFI_KEY_CMAC = 3,
    VWIFI_KEY_PAIRWISE = BIT(3),
    VWIFI_KEY_INSTALL = BIT(6),
    VWIFI_KEY_ACK = BIT(7),
    VWIFI_KEY_MIC = BIT(8),
    VWIFI_KEY_SECURE = BIT(9),
    VWIFI_KEY_ENCRYPTED = BIT(12),
};

#define VWIFI_PTK_LABEL "Pairwise key expansion"
#define VWIFI_FT_FIXED_LEN (2 + 16 + 2 * 32) /* MIC control, MIC and nonces */
#define VWIFI_FT_CONTEXT_LEN \
    (1 + IEEE80211_MAX_SSID_LEN + 2 + 1 + VWIFI_R0KH_MAX_LEN + ETH_ALEN)

/* IEEE 802.11 FT-PSK and SAE use the SHA-256 KDF with a little-endian
 * counter and output length, both in the HMAC input.
 */
static int vwifi_sha256_kdf(struct crypto_shash *prf,
                            const u8 *key,
                            const char *label,
                            const u8 *context,
                            size_t len,
                            u8 *out,
                            size_t out_len)
{
    u8 input[2 + sizeof(VWIFI_PTK_LABEL) - 1 + VWIFI_FT_CONTEXT_LEN + 2];
    u8 digest[SHA256_DIGEST_SIZE];
    size_t label_len = strlen(label), n;
    u16 counter = 1;
    int err;

    if (label_len >= sizeof(VWIFI_PTK_LABEL) || len > VWIFI_FT_CONTEXT_LEN)
        return -EINVAL;

    err = crypto_shash_setkey(prf, key, SHA256_DIGEST_SIZE);
    if (err)
        return err;
    memcpy(input + 2, label, label_len);
    memcpy(input + 2 + label_len, context, len);
    put_unaligned_le16(out_len * 8, input + 2 + label_len + len);
    while (out_len) {
        put_unaligned_le16(counter++, input);
        err = crypto_shash_tfm_digest(prf, input, 4 + label_len + len, digest);
        if (err)
            break;
        n = min(out_len, sizeof(digest));
        memcpy(out, digest, n);
        out += n;
        out_len -= n;
    }
    memzero_explicit(digest, sizeof(digest));
    return err;
}

static bool vwifi_psk_has_ie(const struct element *elem,
                             const u8 *ies,
                             size_t len)
{
    const struct element *match;

    if (!elem)
        return false;
    match = cfg80211_find_elem(elem->id, ies, len);
    return match && match->datalen == elem->datalen &&
           !memcmp(match->data, elem->data, elem->datalen);
}

static int vwifi_ft_derive_ptk(struct vwifi_psk *psk,
                               const u8 *addr,
                               const u8 *bssid)
{
    u8 context[64 + 2 * ETH_ALEN], *pos;
    u8 r1[SHA256_DIGEST_SIZE], name[SHA256_DIGEST_SIZE];
    int err;

    /* PMKR1Name and PMK-R1 share the R1KH-ID || S1KH-ID suffix. */
    memcpy(context, "FT-R1N", 6);
    memcpy(context + 6, psk->domain.pmk_r0_name, WLAN_PMKID_LEN);
    pos = context + 6 + WLAN_PMKID_LEN;
    memcpy(pos, psk->r1kh, ETH_ALEN);
    memcpy(pos + ETH_ALEN, addr, ETH_ALEN);
    sha256(context, 6 + WLAN_PMKID_LEN + 2 * ETH_ALEN, name);
    memcpy(psk->pmk_r1_name, name, WLAN_PMKID_LEN);
    err = vwifi_sha256_kdf(psk->prf, psk->domain.pmk_r0, "FT-R1", pos,
                           2 * ETH_ALEN, r1, sizeof(r1));
    if (err)
        goto done;

    memcpy(context, psk->snonce, 32);
    memcpy(context + 32, psk->anonce, 32);
    memcpy(context + 64, bssid, ETH_ALEN);
    memcpy(context + 64 + ETH_ALEN, addr, ETH_ALEN);
    err = vwifi_sha256_kdf(psk->prf, r1, "FT-PTK", context, 64 + 2 * ETH_ALEN,
                           psk->ptk, sizeof(psk->ptk));
done:
    memzero_explicit(r1, sizeof(r1));
    memzero_explicit(context, sizeof(context));
    return err;
}

static const struct element *vwifi_psk_response_ie(struct vwifi_vif *sta, u8 id)
{
    const struct vwifi_psk *psk = sta->psk;
    const struct vwifi_beacon *bcn = &sta->ap->beacon;

    if (psk->resp_ie)
        return cfg80211_find_elem(id, psk->resp_ie, psk->resp_ie_len);
    return cfg80211_find_elem(id, bcn->assocresp_ies, bcn->assocresp_ies_len);
}

/* An initial mobility domain association carries the key holder IDs in
 * the AP's FTIE. The fixed fields (MIC control, MIC and two nonces) are
 * zero. Never infer either identifier from the BSSID.
 */
static int vwifi_ft_derive(struct vwifi_vif *sta)
{
    struct vwifi_psk *psk = sta->psk;
    const struct vwifi_beacon *bcn = &sta->ap->beacon;
    const struct element *mde, *fte, *elem, *r0kh = NULL, *r1kh = NULL;
    const u8 *addr = sta->ndev->dev_addr, *sub;
    size_t sub_len;
    u8 context[VWIFI_FT_CONTEXT_LEN], *pos;
    u8 r0[SHA256_DIGEST_SIZE + WLAN_PMKID_LEN];
    u8 name[SHA256_DIGEST_SIZE];
    int err;

    mde = cfg80211_find_elem(WLAN_EID_MOBILITY_DOMAIN, sta->assoc_ie,
                             sta->assoc_ie_len);
    fte = vwifi_psk_response_ie(sta, WLAN_EID_FAST_BSS_TRANSITION);
    if (!mde || mde->datalen != 3 ||
        !vwifi_psk_has_ie(mde, bcn->ies, bcn->len) ||
        !vwifi_psk_has_ie(vwifi_psk_response_ie(sta, WLAN_EID_MOBILITY_DOMAIN),
                          sta->assoc_ie, sta->assoc_ie_len) ||
        !fte || fte->datalen < VWIFI_FT_FIXED_LEN ||
        memchr_inv(fte->data, 0, VWIFI_FT_FIXED_LEN))
        return -EINVAL;

    sub = fte->data + VWIFI_FT_FIXED_LEN;
    sub_len = fte->datalen - VWIFI_FT_FIXED_LEN;
    for_each_element(elem, sub, sub_len)
    {
        switch (elem->id) {
        case 1: /* R1KH-ID */
            if (r1kh || elem->datalen != ETH_ALEN)
                return -EINVAL;
            r1kh = elem;
            break;
        case 3: /* R0KH-ID */
            if (r0kh || !elem->datalen || elem->datalen > VWIFI_R0KH_MAX_LEN)
                return -EINVAL;
            r0kh = elem;
            break;
        }
    }
    if (!r0kh || !r1kh || !for_each_element_completed(elem, sub, sub_len))
        return -EINVAL;

    /* R0-Key-Data = PMK-R0 || PMK-R0Name-Salt. */
    pos = context;
    *pos++ = sta->ssid_len;
    memcpy(pos, sta->ssid, sta->ssid_len);
    pos += sta->ssid_len;
    memcpy(pos, mde->data, 2);
    pos += 2;
    *pos++ = r0kh->datalen;
    memcpy(pos, r0kh->data, r0kh->datalen);
    pos += r0kh->datalen;
    memcpy(pos, addr, ETH_ALEN);
    pos += ETH_ALEN;
    err = vwifi_sha256_kdf(psk->prf, psk->pmk, "FT-R0", context, pos - context,
                           r0, sizeof(r0));
    if (err)
        goto done;

    memcpy(context, "FT-R0N", 6);
    memcpy(context + 6, r0 + SHA256_DIGEST_SIZE, WLAN_PMKID_LEN);
    sha256(context, 6 + WLAN_PMKID_LEN, name);

    memcpy(psk->domain.pmk_r0, r0, WLAN_PMK_LEN);
    memcpy(psk->domain.pmk_r0_name, name, WLAN_PMKID_LEN);
    memcpy(psk->domain.mdid, mde->data, 2);
    psk->domain.r0kh_len = r0kh->datalen;
    memcpy(psk->domain.r0kh, r0kh->data, r0kh->datalen);
    memcpy(psk->r1kh, r1kh->data, ETH_ALEN);
    err = vwifi_ft_derive_ptk(psk, addr, sta->bssid);
done:
    memzero_explicit(r0, sizeof(r0));
    memzero_explicit(context, sizeof(context));
    return err;
}

/* Insert one PMKID (PMKR1Name for FT) after the RSN capabilities and
 * preserve any management cipher.
 */
static int vwifi_rsne_pmkid(const struct element *rsn,
                            const u8 *name,
                            u8 *data,
                            size_t max_len)
{
    unsigned int i, pos = 6, caps, tail, total;

    if (!rsn)
        return -EINVAL;
    for (i = 0; i < 2; i++) {
        if (pos + 2 > rsn->datalen)
            return -EINVAL;
        pos += 2 + 4 * get_unaligned_le16(rsn->data + pos);
    }
    caps = pos == rsn->datalen ? 0 : 2;
    if (pos + caps > rsn->datalen)
        return -EINVAL;
    tail = rsn->datalen - pos - caps;
    if (tail && ((tail != 2 && tail != 6) ||
                 get_unaligned_le16(rsn->data + pos + caps)))
        return -EINVAL;

    total = 2 + pos + 2 + 2 + WLAN_PMKID_LEN + (tail == 6 ? 4 : 0);
    if (total > max_len || total - 2 > U8_MAX)
        return -EMSGSIZE;
    data[0] = WLAN_EID_RSN;
    data[1] = total - 2;
    memcpy(data + 2, rsn->data, pos + caps);
    if (!caps)
        put_unaligned_le16(0, data + 2 + pos);
    put_unaligned_le16(1, data + 4 + pos);
    memcpy(data + 6 + pos, name, WLAN_PMKID_LEN);
    if (tail == 6)
        memcpy(data + total - 4, rsn->data + rsn->datalen - 4, 4);
    return total;
}

static void vwifi_psk_sort(u8 *out, const u8 *a, const u8 *b, size_t len)
{
    if (memcmp(a, b, len) > 0)
        swap(a, b);
    memcpy(out, a, len);
    memcpy(out + len, b, len);
}

/* IEEE 802.11 PRF-384. The label includes its terminating zero. */
static int vwifi_psk_derive(struct vwifi_vif *sta)
{
    struct vwifi_psk *psk = sta->psk;
    static const char label[] = VWIFI_PTK_LABEL;
    u8 input[sizeof(label) + 2 * ETH_ALEN + 64 + 1];
    u8 digest[SHA1_DIGEST_SIZE];
    size_t offset;
    int err;

    if (psk->transitioned)
        return vwifi_ft_derive_ptk(psk, sta->ndev->dev_addr, sta->bssid);
    if (psk->akm == WLAN_AKM_SUITE_FT_PSK)
        return vwifi_ft_derive(sta);
    memcpy(input, label, sizeof(label));
    vwifi_psk_sort(input + sizeof(label), sta->bssid, sta->ndev->dev_addr,
                   ETH_ALEN);
    vwifi_psk_sort(input + sizeof(label) + 2 * ETH_ALEN, psk->anonce,
                   psk->snonce, 32);
    if (psk->sae)
        return vwifi_sha256_kdf(psk->prf, psk->pmk, label,
                                input + sizeof(label), 2 * ETH_ALEN + 64,
                                psk->ptk, sizeof(psk->ptk));
    for (offset = 0; offset < sizeof(psk->ptk); offset += sizeof(digest)) {
        input[sizeof(input) - 1] = offset / sizeof(digest);
        err = crypto_shash_tfm_digest(psk->prf, input, sizeof(input), digest);
        if (err)
            break;
        memcpy(psk->ptk + offset, digest,
               min(sizeof(digest), sizeof(psk->ptk) - offset));
    }
    memzero_explicit(digest, sizeof(digest));
    return err;
}

/* RFC 3394 unwrap with the KEK. The first semiblock is the integrity
 * check. The remaining semiblocks hold the key data on success.
 */
static bool vwifi_psk_unwrap(const u8 *kek, u8 *data, size_t len)
{
    u8 block[AES_BLOCK_SIZE];
    int t, n;
    bool valid;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
    struct aes_key key;
#else
    struct crypto_aes_ctx key;
#endif

    if (len < 24 || len % 8)
        return false;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
    aes_preparekey(&key, kek, AES_KEYSIZE_128);
#else
    aes_expandkey(&key, kek, AES_KEYSIZE_128);
#endif
    n = len / 8 - 1;
    memcpy(block, data, 8);
    for (t = 6 * n; t; t--) {
        u8 *r = data + 8 + (t - 1) % n * 8;

        put_unaligned_be64(get_unaligned_be64(block) ^ t, block);
        memcpy(block + 8, r, 8);
        aes_decrypt(&key, block, block);
        memcpy(r, block + 8, 8);
    }
    memzero_explicit(&key, sizeof(key));
    valid = get_unaligned_be64(block) == 0xa6a6a6a6a6a6a6a6ULL;
    memzero_explicit(block, sizeof(block));
    return valid;
}

static int vwifi_psk_mic(struct vwifi_psk *psk, struct vwifi_eapol_key *key)
{
    u8 digest[SHA1_DIGEST_SIZE];
    int err;

    memset(key->mic, 0, sizeof(key->mic));
    err = crypto_shash_tfm_digest(psk->mic, (u8 *) key, 4 + ntohs(key->length),
                                  digest);
    if (!err)
        memcpy(key->mic, digest, sizeof(key->mic));
    memzero_explicit(digest, sizeof(digest));
    return err;
}

/* At most two full-sized elements (RSNE and FTIE) and a five-byte MDIE. */
#define VWIFI_M2_MAX_LEN (2 * (2 + U8_MAX) + 5)

static int vwifi_psk_m2(struct vwifi_vif *sta, u8 *data)
{
    const struct element *rsn, *mde, *fte;
    int len;

    rsn = cfg80211_find_elem(WLAN_EID_RSN, sta->assoc_ie, sta->assoc_ie_len);
    if (sta->psk->akm != WLAN_AKM_SUITE_FT_PSK) {
        len = 2 + rsn->datalen;
        memcpy(data, rsn, len);
        if (sta->psk->sae) {
            const struct element *ext = cfg80211_find_elem(
                WLAN_EID_RSNX, sta->assoc_ie, sta->assoc_ie_len);

            if (ext) {
                memcpy(data + len, ext, 2 + ext->datalen);
                len += 2 + ext->datalen;
            }
        }
        return len;
    }

    /* The reassociation request already contains the target's PMKR1Name. */
    if (sta->psk->transitioned) {
        len = 2 + rsn->datalen;
        memcpy(data, rsn, len);
    } else {
        len = vwifi_rsne_pmkid(rsn, sta->psk->pmk_r1_name, data,
                               VWIFI_M2_MAX_LEN);
        if (len < 0)
            return len;
    }
    mde = cfg80211_find_elem(WLAN_EID_MOBILITY_DOMAIN, sta->assoc_ie,
                             sta->assoc_ie_len);
    fte = vwifi_psk_response_ie(sta, WLAN_EID_FAST_BSS_TRANSITION);
    if (!mde || mde->datalen != 3 || !fte)
        return -EINVAL;
    memcpy(data + len, mde, 2 + mde->datalen);
    len += 2 + mde->datalen;
    memcpy(data + len, fte, 2 + fte->datalen);
    return len + 2 + fte->datalen;
}

static bool vwifi_psk_reply(struct vwifi_vif *sta,
                            u8 version,
                            u16 info,
                            bool m2)
{
    struct vwifi_psk *psk = sta->psk;
    struct vwifi_eapol_key *key;
    struct ethhdr *eth;
    struct sk_buff *skb;
    bool sent = false;

    skb = alloc_skb(ETH_HLEN + sizeof(*key) + (m2 ? VWIFI_M2_MAX_LEN : 0),
                    GFP_ATOMIC);
    if (!skb)
        return false;
    skb->dev = sta->ndev;
    skb->protocol = htons(ETH_P_PAE);
    skb_reset_mac_header(skb);
    eth = skb_put(skb, ETH_HLEN);
    ether_addr_copy(eth->h_dest, sta->bssid);
    ether_addr_copy(eth->h_source, sta->ndev->dev_addr);
    eth->h_proto = htons(ETH_P_PAE);
    key = skb_put_zero(skb, sizeof(*key));
    key->version = version;
    key->type = 3;
    key->descriptor = 2;
    key->info = htons(info | VWIFI_KEY_MIC);
    key->replay = cpu_to_be64(psk->replay);
    if (m2) {
        int len = vwifi_psk_m2(sta, key->data);

        if (len < 0)
            goto out;
        skb_put(skb, len);
        key->data_len = htons(len);
        memcpy(key->nonce, psk->snonce, sizeof(key->nonce));
    }
    key->length = htons(skb->len - ETH_HLEN - 4);
    if (!vwifi_psk_mic(psk, key))
        sent = vwifi_send(sta, sta->ap, skb);
out:
    consume_skb(skb);
    return sent;
}

static bool vwifi_psk_check_rsn(struct vwifi_vif *sta,
                                const u8 *data,
                                size_t len)
{
    const struct vwifi_beacon *bcn = &sta->ap->beacon;
    const struct element *rsn, *mde, *fte;
    u8 expected[2 + U8_MAX];

    rsn = cfg80211_find_elem(WLAN_EID_RSN, bcn->ies, bcn->len);
    if (sta->psk->sae && sta->psk->sae->request.h2e &&
        !vwifi_psk_has_ie(cfg80211_find_elem(WLAN_EID_RSNX, bcn->ies, bcn->len),
                          data, len))
        return false;
    if (sta->psk->akm != WLAN_AKM_SUITE_FT_PSK)
        return vwifi_psk_has_ie(rsn, data, len);

    if (vwifi_rsne_pmkid(rsn, sta->psk->pmk_r1_name, expected,
                         sizeof(expected)) < 0)
        return false;
    mde = cfg80211_find_elem(WLAN_EID_MOBILITY_DOMAIN, sta->assoc_ie,
                             sta->assoc_ie_len);
    fte = vwifi_psk_response_ie(sta, WLAN_EID_FAST_BSS_TRANSITION);
    return vwifi_psk_has_ie((const struct element *) expected, data, len) &&
           vwifi_psk_has_ie(mde, data, len) && vwifi_psk_has_ie(fte, data, len);
}

static void vwifi_1x_authorized(struct vwifi_vif *sta)
{
    struct vwifi_psk *psk = sta->psk;

    if (psk->eap != VWIFI_1X_WAIT_AP || !psk->installed || psk->waiting_m3 ||
        !sta->ap_authorized)
        return;
    psk->eap = VWIFI_1X_AUTHORIZED;
    cancel_delayed_work(&sta->pending_work);
    sta->sta_authorized = true;
    cfg80211_port_authorized(sta->ndev, sta->bssid, NULL, 0, GFP_ATOMIC);
}

static void vwifi_psk_rx(struct vwifi_vif *sta, struct sk_buff *skb)
{
    struct vwifi_psk *psk = sta->psk;
    struct vwifi_eapol_key *key = (void *) (skb->data + ETH_HLEN);
    const struct ethhdr *eth = (const void *) skb->data;
    const struct element *gtk;
    /* SAE uses AKM-defined descriptor version zero with AES-CMAC. */
    u16 info, ver = psk->sae                            ? 0
                    : psk->akm == WLAN_AKM_SUITE_FT_PSK ? VWIFI_KEY_CMAC
                                                        : VWIFI_KEY_SHA1;
    u16 m1 = ver | VWIFI_KEY_PAIRWISE | VWIFI_KEY_ACK;
    u16 group = ver | VWIFI_KEY_ACK | VWIFI_KEY_MIC | VWIFI_KEY_SECURE |
                VWIFI_KEY_ENCRYPTED;
    u8 mic[sizeof(key->mic)];
    size_t len;
    u64 replay;
    bool pairwise;

    if (skb->len < ETH_HLEN + sizeof(*key) ||
        !ether_addr_equal(eth->h_source, sta->bssid) || key->type != 3 ||
        key->descriptor != 2 || !key->version || key->version > 3)
        return;
    len = ntohs(key->data_len);
    replay = be64_to_cpu(key->replay);
    if (len + sizeof(*key) != 4 + ntohs(key->length) ||
        len + sizeof(*key) > skb->len - ETH_HLEN ||
        (psk->started && replay <= psk->replay))
        return;

    info = ntohs(key->info);
    if (info == m1 || (psk->installed && info == (m1 | VWIFI_KEY_SECURE))) {
        if (ntohs(key->key_len) != WLAN_KEY_LEN_CCMP)
            return;
        if (psk->eap == VWIFI_1X_WAIT_PMK) {
            kfree_skb(psk->early_m1);
            skb_dst_drop(skb);
            psk->early_m1 = skb_get(skb);
            return;
        }
        get_random_bytes(psk->snonce, sizeof(psk->snonce));
        memcpy(psk->anonce, key->nonce, sizeof(psk->anonce));
        psk->started = false;
        if (vwifi_psk_derive(sta) ||
            crypto_shash_setkey(psk->mic, psk->ptk, 16))
            return;
        psk->started = psk->waiting_m3 = true;
        if (psk->eap == VWIFI_1X_WAIT_M1) {
            psk->eap = VWIFI_1X_WAIT_AP;
            if (sta->sta_authorized)
                vwifi_set_pending_timeout(sta, msecs_to_jiffies(5000));
        }
        psk->replay = replay;
        vwifi_psk_reply(sta, key->version, info & ~VWIFI_KEY_ACK, true);
        return;
    }
    pairwise = info == (group | VWIFI_KEY_PAIRWISE | VWIFI_KEY_INSTALL);
    if (!psk->started || (!pairwise && info != group))
        return;
    if (pairwise) {
        if (ntohs(key->key_len) != WLAN_KEY_LEN_CCMP ||
            memcmp(key->nonce, psk->anonce, sizeof(key->nonce)))
            return;
    } else if (!psk->installed || psk->waiting_m3) {
        return;
    }

    memcpy(mic, key->mic, sizeof(mic));
    if (vwifi_psk_mic(psk, key) || crypto_memneq(mic, key->mic, sizeof(mic)))
        return;
    if (!vwifi_psk_unwrap(psk->ptk + 16, key->data, len))
        goto out;
    if (pairwise && !vwifi_psk_check_rsn(sta, key->data + 8, len - 8))
        goto out;
    gtk = cfg80211_find_vendor_elem(0x000fac, 1, key->data + 8, len - 8);
    if (!gtk || gtk->datalen != 6 + sizeof(psk->gtk))
        goto out;

    /* A lost M4 can cause another M3. Acknowledge it without installing
     * keys a second time. Like SET_KEY, these are simulated key slots.
     */
    if (!pairwise || psk->waiting_m3) {
        memcpy(psk->gtk, gtk->data + 6, sizeof(psk->gtk));
        psk->gtk_index = gtk->data[4] & 3;
        if (pairwise) {
            memcpy(psk->tk, psk->ptk + 32, sizeof(psk->tk));
            psk->installed = true;
            psk->waiting_m3 = false;
        }
    }
    psk->replay = replay;
    if (!vwifi_psk_reply(sta, key->version,
                         ver | VWIFI_KEY_SECURE | (info & VWIFI_KEY_PAIRWISE),
                         false))
        goto out;
    /* Reauthentication may leave the AP's controlled port open. */
    if (pairwise && psk->eap)
        vwifi_1x_authorized(sta);
out:
    memzero_explicit(key->data, len);
}

/* IEEE 802.11 FT over the air. The new association owns a separate
 * supplicant state until both sides accept the reassociation.
 */
struct vwifi_ft_fixed {
    u8 control, count, mic[16], anonce[32], snonce[32];
};

static int vwifi_ft_mic(struct vwifi_vif *sta,
                        u8 seq,
                        const struct element *rsn,
                        const struct element *mde,
                        const struct element *fte,
                        u8 *mic)
{
    u8 input[2 * ETH_ALEN + 1 + VWIFI_M2_MAX_LEN], *pos = input;

    /* FT-PSK authenticates the three complete IEs in this order, with
     * the MIC field set to zero. No RIC or RSNXE is negotiated here.
     */
    memcpy(pos, sta->ndev->dev_addr, ETH_ALEN);
    pos += ETH_ALEN;
    memcpy(pos, sta->pending_ap->bssid, ETH_ALEN);
    pos += ETH_ALEN;
    *pos++ = seq;
    memcpy(pos, rsn, 2 + rsn->datalen);
    pos += 2 + rsn->datalen;
    memcpy(pos, mde, 2 + mde->datalen);
    pos += 2 + mde->datalen;
    memcpy(pos, fte, 2 + fte->datalen);
    memset(pos + 4, 0, 16);
    pos += 2 + fte->datalen;
    return crypto_shash_tfm_digest(sta->ft->psk->mic, input, pos - input, mic);
}

/* The target must offer the FT-PSK/CCMP profile we negotiated. Limit
 * transitions to a single pairwise cipher and AKM without PMF.
 */
static bool vwifi_ft_target(const struct element *rsn)
{
    const u8 *p;

    if (!rsn || (rsn->datalen != 18 && rsn->datalen != 20))
        return false;
    p = rsn->data;
    return get_unaligned_le16(p) == 1 &&
           get_unaligned_be32(p + 2) == WLAN_CIPHER_SUITE_CCMP &&
           get_unaligned_le16(p + 6) == 1 &&
           get_unaligned_be32(p + 8) == WLAN_CIPHER_SUITE_CCMP &&
           get_unaligned_le16(p + 12) == 1 &&
           get_unaligned_be32(p + 14) == WLAN_AKM_SUITE_FT_PSK &&
           (rsn->datalen == 18 || !(p[18] & (BIT(6) | BIT(7))));
}

static int vwifi_ft_request(struct vwifi_vif *sta,
                            bool reassoc,
                            u8 *ies,
                            size_t max_len)
{
    struct vwifi_psk *psk = sta->ft->psk;
    const struct vwifi_ft_domain *domain = &psk->domain;
    const struct vwifi_beacon *bcn = &sta->pending_ap->beacon;
    const struct element *ap_rsn, *rsn, *mde;
    struct element *fte;
    struct vwifi_ft_fixed *hdr;
    u8 base[22], *pos;
    int len, err;

    mde = cfg80211_find_elem(WLAN_EID_MOBILITY_DOMAIN, bcn->ies, bcn->len);
    ap_rsn = cfg80211_find_elem(WLAN_EID_RSN, bcn->ies, bcn->len);
    rsn = cfg80211_find_elem(WLAN_EID_RSN, sta->assoc_ie, sta->assoc_ie_len);
    if (!mde || mde->datalen != 3 || memcmp(mde->data, domain->mdid, 2) ||
        !vwifi_ft_target(ap_rsn) ||
        cfg80211_find_elem(WLAN_EID_RSNX, bcn->ies, bcn->len) || !rsn ||
        rsn->datalen < 18 || rsn->datalen == 19 ||
        memcmp(rsn->data, ap_rsn->data, 18))
        return -EOPNOTSUPP;

    /* Keep the station's RSN capabilities but replace any previous PMKID. */
    memcpy(base, rsn, min_t(size_t, sizeof(base), 2 + rsn->datalen));
    base[1] = min_t(u8, rsn->datalen, 20);
    len = vwifi_rsne_pmkid((const struct element *) base,
                           reassoc ? psk->pmk_r1_name : domain->pmk_r0_name,
                           ies, max_len);
    if (len < 0)
        return len;
    if (len + 5 + 2 + sizeof(*hdr) + (reassoc ? 2 + ETH_ALEN : 0) + 2 +
            domain->r0kh_len >
        max_len)
        return -EMSGSIZE;
    memcpy(ies + len, mde, 5);
    fte = (void *) (ies + len + 5);
    fte->id = WLAN_EID_FAST_BSS_TRANSITION;
    hdr = (void *) fte->data;
    memset(hdr, 0, sizeof(*hdr));
    memcpy(hdr->snonce, psk->snonce, sizeof(hdr->snonce));
    pos = fte->data + sizeof(*hdr);
    if (reassoc) {
        hdr->count = 3;
        memcpy(hdr->anonce, psk->anonce, sizeof(hdr->anonce));
        *pos++ = 1; /* R1KH-ID */
        *pos++ = ETH_ALEN;
        memcpy(pos, psk->r1kh, ETH_ALEN);
        pos += ETH_ALEN;
    }
    *pos++ = 3; /* R0KH-ID */
    *pos++ = domain->r0kh_len;
    memcpy(pos, domain->r0kh, domain->r0kh_len);
    pos += domain->r0kh_len;
    fte->datalen = pos - fte->data;

    if (reassoc) {
        err = vwifi_ft_mic(sta, 5, (const struct element *) ies, mde, fte,
                           hdr->mic);
        if (err)
            return err;
    }
    return pos - ies;
}

static int vwifi_ft_auth_ies(struct vwifi_vif *sta, u8 *ies, size_t max_len)
{
    struct vwifi_psk *psk = sta->ft->psk;

    if (!sta->psk->installed || !sta->psk->domain.r0kh_len)
        return -ENOTCONN;
    psk->domain = sta->psk->domain;
    get_random_bytes(psk->snonce, sizeof(psk->snonce));
    return vwifi_ft_request(sta, false, ies, max_len);
}

/* The authentication response identifies the target R1KH and supplies
 * ANonce. Reassociation must confirm both using the resulting KCK.
 */
static int vwifi_ft_response(struct vwifi_vif *sta,
                             const u8 *ies,
                             size_t len,
                             bool reassoc)
{
    struct vwifi_psk *psk = sta->ft->psk;
    const struct vwifi_ft_domain *domain = &psk->domain;
    const struct vwifi_beacon *bcn = &sta->pending_ap->beacon;
    const struct element *rsn = NULL, *mde = NULL, *fte = NULL, *ap_rsn;
    const struct element *r0kh = NULL, *r1kh = NULL, *gtk = NULL, *elem;
    const struct vwifi_ft_fixed *hdr;
    const u8 *sub;
    size_t sub_len;
    u8 expected[2 + U8_MAX], mic[16], wrapped[8 + WLAN_KEY_LEN_CCMP];
    int err;

    for_each_element(elem, ies, len)
    {
        switch (elem->id) {
        case WLAN_EID_RSN:
            if (rsn)
                return -EINVAL;
            rsn = elem;
            break;
        case WLAN_EID_MOBILITY_DOMAIN:
            if (mde)
                return -EINVAL;
            mde = elem;
            break;
        case WLAN_EID_FAST_BSS_TRANSITION:
            if (fte)
                return -EINVAL;
            fte = elem;
            break;
        case WLAN_EID_RIC_DATA:
        case WLAN_EID_RIC_DESCRIPTOR:
        case WLAN_EID_RSNX:
        case WLAN_EID_FRAGMENT:
            return -EOPNOTSUPP;
        }
    }
    if (!for_each_element_completed(elem, ies, len) || !rsn || !mde ||
        mde->datalen != 3 || memcmp(mde->data, domain->mdid, 2) ||
        !vwifi_psk_has_ie(mde, bcn->ies, bcn->len) || !fte ||
        fte->datalen < sizeof(*hdr))
        return -EINVAL;
    ap_rsn = cfg80211_find_elem(WLAN_EID_RSN, bcn->ies, bcn->len);
    if (!vwifi_ft_target(ap_rsn))
        return -EOPNOTSUPP;
    err = vwifi_rsne_pmkid(ap_rsn,
                           reassoc ? psk->pmk_r1_name : domain->pmk_r0_name,
                           expected, sizeof(expected));
    if (err < 0 || err != 2 + rsn->datalen || memcmp(rsn, expected, err))
        return -EINVAL;

    hdr = (const void *) fte->data;
    if (hdr->control || hdr->count != (reassoc ? 3 : 0) ||
        memcmp(hdr->snonce, psk->snonce, sizeof(hdr->snonce)) ||
        !memchr_inv(hdr->anonce, 0, sizeof(hdr->anonce)))
        return -EINVAL;
    sub = fte->data + sizeof(*hdr);
    sub_len = fte->datalen - sizeof(*hdr);
    for_each_element(elem, sub, sub_len)
    {
        switch (elem->id) {
        case 1: /* R1KH-ID */
            if (r1kh || elem->datalen != ETH_ALEN)
                return -EINVAL;
            r1kh = elem;
            break;
        case 2: /* GTK */
            if (gtk || !reassoc || elem->datalen != 11 + sizeof(wrapped))
                return -EINVAL;
            gtk = elem;
            break;
        case 3: /* R0KH-ID */
            if (r0kh || elem->datalen != domain->r0kh_len)
                return -EINVAL;
            r0kh = elem;
            break;
        default:
            return -EOPNOTSUPP;
        }
    }
    if (!for_each_element_completed(elem, sub, sub_len) || !r0kh || !r1kh ||
        memcmp(r0kh->data, domain->r0kh, domain->r0kh_len))
        return -EINVAL;

    if (!reassoc) {
        if (memchr_inv(hdr->mic, 0, sizeof(hdr->mic)))
            return -EINVAL;
        memcpy(psk->anonce, hdr->anonce, sizeof(psk->anonce));
        memcpy(psk->r1kh, r1kh->data, ETH_ALEN);
        err = vwifi_ft_derive_ptk(psk, sta->ndev->dev_addr,
                                  sta->pending_ap->bssid);
        if (err)
            return err;
        return crypto_shash_setkey(psk->mic, psk->ptk, AES_KEYSIZE_128);
    }

    if (!gtk || gtk->data[2] != sizeof(psk->gtk) ||
        memcmp(hdr->anonce, psk->anonce, sizeof(psk->anonce)) ||
        memcmp(r1kh->data, psk->r1kh, ETH_ALEN))
        return -EINVAL;
    err = vwifi_ft_mic(sta, 6, rsn, mde, fte, mic);
    if (err)
        return err;
    if (crypto_memneq(mic, hdr->mic, sizeof(mic)))
        return -EBADMSG;

    /* GTK subelement: Key Info, Key Length, eight-byte RSC, wrapped GTK. */
    memcpy(wrapped, gtk->data + 11, sizeof(wrapped));
    if (vwifi_psk_unwrap(psk->ptk + 16, wrapped, sizeof(wrapped))) {
        memcpy(psk->gtk, wrapped + 8, sizeof(psk->gtk));
        psk->gtk_index = gtk->data[0] & 3;
        memcpy(psk->tk, psk->ptk + 32, sizeof(psk->tk));
        psk->installed = psk->started = true;
    } else {
        err = -EBADMSG;
    }
    memzero_explicit(wrapped, sizeof(wrapped));
    return err;
}

static int vwifi_ft_reassoc_ies(struct vwifi_vif *sta,
                                const u8 *auth_ies,
                                size_t auth_len,
                                u8 *ies,
                                size_t max_len)
{
    int err = vwifi_ft_response(sta, auth_ies, auth_len, false);

    if (err)
        return err;
    return vwifi_ft_request(sta, true, ies, max_len);
}

static int vwifi_ft_validate(struct vwifi_vif *sta,
                             const u8 *resp_ies,
                             size_t len)
{
    if (sta->ft->psk->installed)
        return -EALREADY;
    return vwifi_ft_response(sta, resp_ies, len, true);
}

static void vwifi_new_sta(struct vwifi_vif *sta)
{
    struct station_info sinfo = {
        .assoc_req_ies = sta->assoc_ie,
        .assoc_req_ies_len = sta->assoc_ie_len,
    };

    cfg80211_new_sta(vwifi_sta_device(sta->ap), sta->ndev->dev_addr, &sinfo,
                     GFP_ATOMIC);
}

static int vwifi_netdev_event(struct notifier_block *nb,
                              unsigned long event,
                              void *ptr)
{
    struct net_device *dev = netdev_notifier_info_to_dev(ptr);
    struct vwifi_vif *sta;

    if (event != NETDEV_CHANGE || dev->netdev_ops != &vwifi_ndev_ops)
        return NOTIFY_DONE;

    sta = ndev_get_vwifi_vif(dev);
    spin_lock_bh(&vif_list_lock);
    if (sta->waiting_for_tx && netif_carrier_ok(dev) &&
        !qdisc_tx_is_noop(dev)) {
        sta->waiting_for_tx = false;
        vwifi_new_sta(sta);
    }
    spin_unlock_bh(&vif_list_lock);
    return NOTIFY_DONE;
}

static struct notifier_block vwifi_netdev_notifier = {
    .notifier_call = vwifi_netdev_event,
};

static void vwifi_roam_work(struct work_struct *work)
{
    struct vwifi_vif *sta =
        container_of(to_delayed_work(work), struct vwifi_vif, roam_work);

    spin_lock_bh(&vif_list_lock);
    /* An older callback can race a disconnect followed by another roam. */
    if (sta->roam_pending && time_after_eq(jiffies, sta->roam_due)) {
        sta->roam_pending = false;
        vwifi_new_sta(sta);
    }
    spin_unlock_bh(&vif_list_lock);
}

/* A userspace AP MLME learns about a departure on the air. It does not
 * use the DEL_STATION event that device AP SME sends to hostapd.
 */
static void vwifi_leave_ap(struct vwifi_vif *sta, struct vwifi_vif *ap)
{
    size_t len = DOT11_MGMT_HDR_LEN + sizeof(__le16);
    struct vwifi_mgmt_frame *tx;
    struct ieee80211_mgmt *hdr;

    if (!ap->ap_enabled)
        return;
    tx = kzalloc(struct_size(tx, buf, len), GFP_ATOMIC);
    if (!tx)
        return;
    tx->chan =
        ieee80211_get_channel(sta->wdev.wiphy, ap->chandef.chan->center_freq);
    tx->len = len;
    hdr = (void *) tx->buf;
    hdr->frame_control = cpu_to_le16(IEEE80211_STYPE_DEAUTH);
    ether_addr_copy(hdr->sa, sta->ndev->dev_addr);
    ether_addr_copy(hdr->da, ap->bssid);
    ether_addr_copy(hdr->bssid, ap->bssid);
    hdr->u.deauth.reason_code = cpu_to_le16(WLAN_REASON_DEAUTH_LEAVING);
    if (tx->chan)
        vwifi_mgmt_deliver(sta, tx);
    kfree(tx);
}

static void vwifi_unlink_sta(struct vwifi_vif *sta, bool leaving)
{
    sta->csa.starting = sta->csa.finishing = false;
    sta->roam_pending = false;
    cancel_delayed_work(&sta->roam_work);
    vwifi_flush_frames(sta);
    if (sta->waiting_for_tx)
        sta->waiting_for_tx = false;
    else if (sta->ap->wdev.wiphy->flags & WIPHY_FLAG_HAVE_AP_SME)
        cfg80211_del_sta(vwifi_sta_device(sta->ap), sta->ndev->dev_addr,
                         GFP_ATOMIC);
    else if (leaving)
        vwifi_leave_ap(sta, sta->ap);
    list_del_init(&sta->bss_list);
    sta->ap = NULL;
    sta->cqm_last = 0;
    vwifi_reset_loss(sta);
}

static void vwifi_disconnect_sta(struct vwifi_vif *sta, u16 reason, bool local)
{
    struct vwifi_psk *psk = sta->psk;
    bool pending = psk && psk->bss && !psk->roaming;

    if (sta->ft)
        vwifi_fail_connect(sta, -1);
    if (local) {
        ether_addr_copy(sta->last_bssid, sta->bssid);
        sta->last_leave = jiffies;
    }
    vwifi_unlink_sta(sta, local);
    if (psk && (psk->bss || psk->eap)) {
        cancel_delayed_work(&sta->pending_work);
        cfg80211_put_bss(sta->wdev.wiphy, psk->bss);
    }
    if (!pending || psk->had_link)
        cfg80211_disconnected(sta->ndev, reason, NULL, 0, local, GFP_ATOMIC);
    if (pending)
        cfg80211_connect_timeout(sta->ndev, sta->bssid, sta->assoc_ie,
                                 sta->assoc_ie_len, GFP_ATOMIC,
                                 NL80211_TIMEOUT_UNSPECIFIED);
    vwifi_psk_free(psk);
    sta->psk = NULL;
    sta->sme_state = SME_DISCONNECTED;
    eth_zero_addr(sta->bssid);
    kfree(sta->assoc_ie);
    sta->assoc_ie = NULL;
    sta->assoc_ie_len = 0;
    netif_carrier_off(sta->ndev);
}

static void vwifi_link_sta(struct vwifi_vif *sta, struct vwifi_vif *ap)
{
    list_add_tail(&sta->bss_list, &ap->bss_list);
    sta->ap = ap;
    eth_zero_addr(sta->last_bssid);
    ether_addr_copy(sta->bssid, ap->bssid);
    sta->sme_state = SME_CONNECTED;
    sta->conn_time = sta->active_time = jiffies;
    sta->sta_authorized = !sta->control_port;
    sta->ap_authorized = !ap->ap_control_port;
}

static struct vwifi_vif *vwifi_find_ap(struct vwifi_vif *sta,
                                       const u8 *ssid,
                                       size_t len,
                                       const u8 *bssid,
                                       struct ieee80211_channel *channel)
{
    struct vwifi_vif *ap, *result = ERR_PTR(-ENOENT);

    list_for_each_entry (ap, &sta->group->ap_list, ap_list) {
        if (sta->radio == ap->radio)
            continue;
        if (bssid && !ether_addr_equal(ap->bssid, bssid))
            continue;
        if (channel && channel->center_freq != ap->chandef.chan->center_freq)
            continue;
        if (len != ap->ssid_len || memcmp(ssid, ap->ssid, len))
            continue;
        /* Association needs both directions. An untargeted request can
         * still succeed through another AP advertising this SSID.
         */
        if (!vwifi_blocked(sta, ap) && !vwifi_blocked(ap, sta))
            return ap;
        result = ERR_PTR(-ETIMEDOUT);
    }
    return result;
}

/* Reserve ROAM for firmware decisions. OWD treats this event as an
 * unsolicited roam and does not process the response IEs needed by a
 * pending CONNECT. Supply a BSS reference so expiry cannot race the event.
 */
static void vwifi_roamed(struct vwifi_vif *sta, struct cfg80211_bss *bss)
{
    struct vwifi_ft *ft = sta->ft;
    struct cfg80211_roam_info info = {
        .req_ie = sta->assoc_ie,
        .req_ie_len = sta->assoc_ie_len,
        .resp_ie = ft ? ft->resp_ie : sta->ap->beacon.assocresp_ies,
        .resp_ie_len = ft ? ft->resp_ie_len : sta->ap->beacon.assocresp_ies_len,
    };

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
    info.links[0].bss = bss;
#else
    info.bss = bss;
#endif
    cfg80211_roamed(sta->ndev, &info, GFP_ATOMIC);
}

static void vwifi_sae_detach(struct vwifi_vif *sta)
{
    if (!sta->firmware)
        return;
    sta->firmware->sta = NULL;
    sta->firmware = NULL;
    wake_up_interruptible(&sta->group->sae_wait);
}

/* Until userspace replies, this station is owned by the AP's pending
 * list, separate from its connected stations. vif_list_lock protects both
 * lists, the timeout and the BSS reference.
 */
static void vwifi_end_pending(struct vwifi_vif *sta)
{
    vwifi_sae_detach(sta);
    cancel_delayed_work(&sta->pending_work);
    list_del_init(&sta->pending_list);
    sta->pending_ap = NULL;
    sta->pending_owe = false;
    sta->pending_rejoin = false;
    sta->pending_delay = false;
    sta->pending_reassoc = false;
    sta->pending_had_link = false;
    sta->sae_state = VWIFI_SAE_NONE;
    cfg80211_put_bss(sta->wdev.wiphy, sta->pending_bss);
    sta->pending_bss = NULL;
}

static void vwifi_cancel_pending(struct vwifi_vif *sta)
{
    vwifi_end_pending(sta);
    vwifi_psk_free(sta->psk);
    sta->psk = NULL;
    sta->sme_state = SME_DISCONNECTED;
    kfree(sta->assoc_ie);
    sta->assoc_ie = NULL;
    sta->assoc_ie_len = 0;
}

static void vwifi_fail_connect(struct vwifi_vif *sta, int status)
{
    if (sta->psk && sta->psk->sae && sta->psk->roaming) {
        netif_carrier_off(sta->ndev);
        eth_zero_addr(sta->bssid);
        cfg80211_disconnected(sta->ndev, WLAN_REASON_UNSPECIFIED, NULL, 0,
                              false, GFP_ATOMIC);
        vwifi_cancel_pending(sta);
        return;
    }
    if (sta->ft) {
        if (sta->ft->added)
            vwifi_leave_ap(sta, sta->pending_ap);
        vwifi_ft_free(sta->ft);
        sta->ft = NULL;
        if (sta->ap) {
            vwifi_end_pending(sta);
            sta->sme_state = SME_CONNECTED;
            return;
        }
    }
    /* A failed CONNECT releases the previous BSS in cfg80211 but does
     * not clear its connected flag. Drop the old link before reporting
     * the failure so userspace can retry without PREV_BSSID.
     */
    if (sta->pending_had_link) {
        eth_zero_addr(sta->bssid);
        netif_carrier_off(sta->ndev);
        cfg80211_disconnected(sta->ndev, WLAN_REASON_DEAUTH_LEAVING, NULL, 0,
                              true, GFP_ATOMIC);
    }

    /* Forward an AP rejection verbatim. In particular, OWE may retry with
     * another group after an unsupported-group rejection.
     */
    cfg80211_connect_bss(sta->ndev, sta->pending_ap->bssid, NULL, sta->assoc_ie,
                         sta->assoc_ie_len, NULL, 0, status, GFP_ATOMIC,
                         sta->sae_state != VWIFI_SAE_NONE
                             ? NL80211_TIMEOUT_AUTH
                             : NL80211_TIMEOUT_ASSOC);
    vwifi_cancel_pending(sta);
}

static void vwifi_set_pending_timeout(struct vwifi_vif *sta,
                                      unsigned long delay)
{
    sta->pending_due = jiffies + delay;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
    mod_delayed_work(system_percpu_wq, &sta->pending_work, delay);
#else
    mod_delayed_work(system_wq, &sta->pending_work, delay);
#endif
}

static void vwifi_begin_pending(struct vwifi_vif *sta,
                                struct vwifi_vif *ap,
                                struct cfg80211_bss *bss,
                                unsigned long timeout)
{
    sta->sme_state = SME_CONNECTING;
    sta->pending_ap = ap;
    sta->pending_bss = bss;
    list_add_tail(&sta->pending_list, &ap->pending_stations);
    vwifi_set_pending_timeout(sta, timeout);
}

/* PSK and SAE offload report CONNECT or ROAM at the end of the handshake.
 * Keep the BSS reference until the authenticator accepts message 4.
 */
static void vwifi_psk_begin(struct vwifi_vif *sta,
                            struct cfg80211_bss *bss,
                            bool roaming,
                            unsigned long delay)
{
    struct vwifi_psk *psk = sta->psk;

    memzero_explicit(&psk->exchange, sizeof(psk->exchange));
    psk->bss = bss;
    psk->roaming = roaming;
    sta->sta_authorized = sta->ap_authorized = false;
    sta->sme_state = SME_CONNECTING;
    vwifi_set_pending_timeout(sta, delay + msecs_to_jiffies(5000));
}

static void vwifi_1x_clear_pmk(struct vwifi_psk *psk)
{
    crypto_free_shash(psk->prf);
    psk->prf = NULL;
    kfree_skb(psk->early_m1);
    psk->early_m1 = NULL;
    psk->eap = VWIFI_1X_WAIT_PMK;
}

/* For 802.1X, report the association first so userspace can run EAP.
 * Never use the previous authenticator's PMK at a roam target.
 */
static void vwifi_1x_begin(struct vwifi_vif *sta, unsigned long delay)
{
    struct vwifi_psk *psk = sta->psk;

    vwifi_1x_clear_pmk(psk);
    memzero_explicit(&psk->exchange, sizeof(psk->exchange));
    sta->sta_authorized = sta->ap_authorized = false;
    vwifi_set_pending_timeout(sta, delay + msecs_to_jiffies(30000));
}

static int vwifi_set_pmk(struct wiphy *wiphy,
                         struct net_device *dev,
                         const struct cfg80211_pmk_conf *conf)
{
    struct vwifi_vif *sta = ndev_get_vwifi_vif(dev);
    struct vwifi_psk *psk;
    struct crypto_shash *prf;
    int err;

    if (conf->pmk_len != WLAN_PMK_LEN || conf->pmk_r0_name)
        return -EOPNOTSUPP;
    prf = crypto_alloc_shash("hmac(sha1)", 0, 0);
    if (IS_ERR(prf))
        return PTR_ERR(prf);
    err = crypto_shash_setkey(prf, conf->pmk, conf->pmk_len);
    if (err)
        goto free;

    spin_lock_bh(&vif_list_lock);
    psk = sta->psk;
    if (!sta->ap || !psk || !psk->eap ||
        !ether_addr_equal(sta->bssid, conf->aa)) {
        err = -ENOTCONN;
        goto out;
    }
    swap(psk->prf, prf);
    psk->eap = VWIFI_1X_WAIT_M1;
    /* An AP may renew EAP alone. On an established link wait for M1
     * before timing out the new four-way handshake.
     */
    if (!sta->sta_authorized)
        vwifi_set_pending_timeout(sta, msecs_to_jiffies(5000));
    if (psk->early_m1) {
        vwifi_psk_rx(sta, psk->early_m1);
        consume_skb(psk->early_m1);
        psk->early_m1 = NULL;
    }
out:
    spin_unlock_bh(&vif_list_lock);
free:
    crypto_free_shash(prf);
    return err;
}

static int vwifi_del_pmk(struct wiphy *wiphy,
                         struct net_device *dev,
                         const u8 *aa)
{
    struct vwifi_vif *sta = ndev_get_vwifi_vif(dev);
    struct vwifi_psk *psk;
    int err = -ENOENT;

    spin_lock_bh(&vif_list_lock);
    psk = sta->psk;
    if (sta->ap && psk && psk->eap && psk->prf &&
        ether_addr_equal(sta->bssid, aa)) {
        vwifi_1x_clear_pmk(psk);
        err = 0;
    }
    spin_unlock_bh(&vif_list_lock);
    return err;
}

/* Until both the station and target accept reassociation, ordinary data
 * and the controlled port still belong to the current AP.
 */
static void vwifi_ft_complete(struct vwifi_vif *sta)
{
    struct vwifi_ft *ft = sta->ft;
    struct vwifi_vif *ap = sta->pending_ap;
    struct cfg80211_bss *bss = sta->pending_bss;

    if (!ft->resp_ie || (sta->ap && !ft->authorized))
        return;
    if (bss->channel->center_freq != ap->chandef.chan->center_freq) {
        vwifi_fail_connect(sta, -1);
        return;
    }
    sta->pending_bss = NULL;
    vwifi_end_pending(sta);
    if (sta->ap) {
        vwifi_unlink_sta(sta, true);
        vwifi_psk_free(sta->psk);
        sta->psk = ft->psk;
        sta->psk->transitioned = true;
        ft->psk = NULL;
        kfree(sta->assoc_ie);
        sta->assoc_ie = ft->req_ie;
        sta->assoc_ie_len = ft->req_ie_len;
        ft->req_ie = NULL;
    }
    sta->psk->resp_ie = ft->resp_ie;
    sta->psk->resp_ie_len = ft->resp_ie_len;
    vwifi_link_sta(sta, ap);
    if (!sta->psk->transitioned) {
        /* Hostapd will send message 1 after receiving TX status for
         * its Association Response. Keep its per-station elements.
         */
        vwifi_psk_begin(sta, bss, false, 0);
    } else {
        sta->sta_authorized = sta->ap_authorized = true;
        vwifi_roamed(sta, bss);
        cfg80211_port_authorized(sta->ndev, sta->bssid, NULL, 0, GFP_ATOMIC);
        vwifi_check_cqm(sta);
    }
    ft->resp_ie = NULL;
    vwifi_ft_free(ft);
    sta->ft = NULL;
}

/* A firmware-generated request passes through the same channel and frame
 * filters as an Action frame. There is no userspace TX cookie.
 */
static int vwifi_ft_tx(struct vwifi_vif *sta, const u8 *auth, size_t auth_len)
{
    static const u8 rates[] = {
        WLAN_EID_SUPP_RATES, 8, 12, 18, 24, 36, 48, 72, 96, 108};
    struct vwifi_vif *ap = sta->pending_ap;
    struct vwifi_mgmt_frame *tx;
    struct ieee80211_mgmt *hdr;
    u8 *ies, *pos;
    int len;

    tx = kzalloc(struct_size(tx, buf, IEEE80211_MAX_DATA_LEN), GFP_ATOMIC);
    if (!tx)
        return -ENOMEM;
    tx->chan = sta->pending_bss->channel;
    hdr = (void *) tx->buf;
    ether_addr_copy(hdr->sa, sta->ndev->dev_addr);
    ether_addr_copy(hdr->da, ap->bssid);
    ether_addr_copy(hdr->bssid, ap->bssid);
    if (!auth) {
        hdr->frame_control = cpu_to_le16(IEEE80211_STYPE_AUTH);
        hdr->u.auth.auth_alg =
            cpu_to_le16(sta->ap ? WLAN_AUTH_FT : WLAN_AUTH_OPEN);
        hdr->u.auth.auth_transaction = cpu_to_le16(1);
        pos = hdr->u.auth.variable;
        len = sta->ap ? vwifi_ft_auth_ies(
                            sta, pos, IEEE80211_MAX_DATA_LEN - (pos - tx->buf))
                      : 0;
    } else {
        __le16 caps = cpu_to_le16(
            WLAN_CAPABILITY_ESS | WLAN_CAPABILITY_PRIVACY |
            WLAN_CAPABILITY_SHORT_SLOT_TIME | WLAN_CAPABILITY_SHORT_PREAMBLE);

        if (sta->ap) {
            hdr->frame_control = cpu_to_le16(IEEE80211_STYPE_REASSOC_REQ);
            hdr->u.reassoc_req.capab_info = caps;
            hdr->u.reassoc_req.listen_interval = cpu_to_le16(10);
            ether_addr_copy(hdr->u.reassoc_req.current_ap, sta->bssid);
            ies = pos = hdr->u.reassoc_req.variable;
        } else {
            hdr->frame_control = cpu_to_le16(IEEE80211_STYPE_ASSOC_REQ);
            hdr->u.assoc_req.capab_info = caps;
            hdr->u.assoc_req.listen_interval = cpu_to_le16(10);
            ies = pos = hdr->u.assoc_req.variable;
        }
        *pos++ = WLAN_EID_SSID;
        *pos++ = sta->ssid_len;
        memcpy(pos, sta->ssid, sta->ssid_len);
        pos += sta->ssid_len;
        memcpy(pos, rates, sizeof(rates));
        pos += sizeof(rates);
        if (sta->ap)
            len =
                vwifi_ft_reassoc_ies(sta, auth, auth_len, pos,
                                     IEEE80211_MAX_DATA_LEN - (pos - tx->buf));
        else if (sta->assoc_ie_len > IEEE80211_MAX_DATA_LEN - (pos - tx->buf))
            len = -EMSGSIZE;
        else {
            len = sta->assoc_ie_len;
            memcpy(pos, sta->assoc_ie, len);
        }
        if (len >= 0) {
            sta->ft->req_ie_len = pos - ies + len;
            sta->ft->req_ie = kmemdup(ies, sta->ft->req_ie_len, GFP_ATOMIC);
            if (!sta->ft->req_ie)
                len = -ENOMEM;
        }
    }
    if (len >= 0) {
        tx->len = pos - tx->buf + len;
        len = vwifi_mgmt_deliver(sta, tx) ? 0 : -ETIMEDOUT;
    }
    kfree(tx);
    return len;
}

static void vwifi_ft_rx(struct vwifi_vif *sta,
                        const struct ieee80211_mgmt *hdr,
                        size_t len)
{
    struct vwifi_ft *ft = sta->ft;
    const u8 *ies;
    size_t offset;
    int err;

    if (!ether_addr_equal(hdr->sa, sta->pending_ap->bssid) ||
        !ether_addr_equal(hdr->bssid, sta->pending_ap->bssid))
        return;
    if (ieee80211_is_auth(hdr->frame_control)) {
        offset = offsetof(struct ieee80211_mgmt, u.auth.variable);
        if (ft->req_ie || len < offset ||
            le16_to_cpu(hdr->u.auth.auth_alg) !=
                (sta->ap ? WLAN_AUTH_FT : WLAN_AUTH_OPEN) ||
            le16_to_cpu(hdr->u.auth.auth_transaction) != 2)
            return;
        err = hdr->u.auth.status_code
                  ? -ECONNREFUSED
                  : vwifi_ft_tx(sta, hdr->u.auth.variable, len - offset);
    } else {
        offset = offsetof(struct ieee80211_mgmt, u.assoc_resp.variable);
        if (!ft->req_ie || ft->resp_ie || len < offset ||
            ieee80211_is_reassoc_resp(hdr->frame_control) != !!sta->ap)
            return;
        ies = hdr->u.assoc_resp.variable;
        err = hdr->u.assoc_resp.status_code ? -ECONNREFUSED : 0;
        if (!err && sta->ap)
            err = vwifi_ft_validate(sta, ies, len - offset);
        if (!err) {
            ft->resp_ie = kmemdup(ies, len - offset, GFP_ATOMIC);
            if (!ft->resp_ie)
                err = -ENOMEM;
            else {
                ft->resp_ie_len = len - offset;
                vwifi_ft_complete(sta);
            }
        }
    }
    if (err) {
        pr_debug("vwifi: FT response rejected (%d)\n", err);
        vwifi_fail_connect(sta, -1);
    }
}

static void vwifi_psk_authorized(struct vwifi_vif *sta)
{
    struct vwifi_psk *psk = sta->psk;
    struct vwifi_beacon *bcn = &sta->ap->beacon;

    if (psk->eap) {
        vwifi_1x_authorized(sta);
        return;
    }
    if (!psk->bss || !psk->installed || psk->waiting_m3)
        return;
    /* The target can complete a channel switch while hostapd is
     * waiting for the station notification or a handshake reply.
     */
    if (psk->bss->channel->center_freq != sta->ap->chandef.chan->center_freq) {
        struct cfg80211_bss *bss = vwifi_report_ap(sta, sta->ap, true);

        if (!bss) {
            vwifi_disconnect_sta(sta, WLAN_REASON_UNSPECIFIED, false);
            return;
        }
        cfg80211_put_bss(sta->wdev.wiphy, psk->bss);
        psk->bss = bss;
    }
    cancel_delayed_work(&sta->pending_work);
    sta->sta_authorized = true;
    sta->sme_state = SME_CONNECTED;
    if (psk->sae) {
        memcpy(sta->cache.binding, psk->sae->binding, SHA256_DIGEST_SIZE);
        ether_addr_copy(sta->cache.bssid, sta->bssid);
        sta->cache.ssid_len = sta->ssid_len;
        memcpy(sta->cache.ssid, sta->ssid, sta->ssid_len);
        memcpy(sta->cache.pmk, psk->pmk, WLAN_PMK_LEN);
        memcpy(sta->cache.pmkid, psk->sae->pmkid, WLAN_PMKID_LEN);
        sta->cache.expires = jiffies + 12 * 60 * 60 * HZ;
    }
    netif_carrier_on(sta->ndev);
    if (psk->roaming)
        vwifi_roamed(sta, psk->bss);
    else
        cfg80211_connect_bss(
            sta->ndev, sta->bssid, psk->bss, sta->assoc_ie, sta->assoc_ie_len,
            psk->resp_ie ?: bcn->assocresp_ies,
            psk->resp_ie ? psk->resp_ie_len : bcn->assocresp_ies_len,
            WLAN_STATUS_SUCCESS, GFP_ATOMIC, NL80211_TIMEOUT_UNSPECIFIED);
    psk->bss = NULL;
    cfg80211_port_authorized(sta->ndev, sta->bssid, NULL, 0, GFP_ATOMIC);
    vwifi_check_cqm(sta);
}

static void vwifi_associate(struct vwifi_vif *sta,
                            struct vwifi_vif *ap,
                            struct cfg80211_bss *bss,
                            const u8 *resp_ie,
                            size_t resp_ie_len)
{
    vwifi_link_sta(sta, ap);
    if (sta->psk && sta->psk->eap) {
        vwifi_1x_begin(sta, 0);
    } else if (sta->psk) {
        vwifi_psk_begin(sta, bss, sta->psk->roaming, 0);
        vwifi_new_sta(sta);
        return;
    }
    netif_carrier_on(sta->ndev);
    cfg80211_connect_bss(sta->ndev, ap->bssid, bss, sta->assoc_ie,
                         sta->assoc_ie_len, resp_ie, resp_ie_len,
                         WLAN_STATUS_SUCCESS, GFP_ATOMIC,
                         NL80211_TIMEOUT_UNSPECIFIED);
    /* Linkwatch activates the TX queue asynchronously after carrier-on.
     * Wait for its NETDEV_CHANGE before letting hostapd start EAPOL or
     * the noop qdisc can discard the station's first reply.
     */
    if (qdisc_tx_is_noop(sta->ndev))
        sta->waiting_for_tx = true;
    else
        vwifi_new_sta(sta);
    vwifi_check_cqm(sta);
}

static void vwifi_finish_connect(struct vwifi_vif *sta,
                                 struct vwifi_vif *ap,
                                 u16 status,
                                 const u8 *resp_ie,
                                 size_t len)
{
    struct cfg80211_bss *bss = sta->pending_bss;
    u8 *combined = NULL;

    /* The BSS held at the start of the exchange can be on the old
     * channel if this AP completed a switch while userspace replied.
     */
    if (bss->channel->center_freq != ap->chandef.chan->center_freq ||
        vwifi_blocked(sta, ap) || vwifi_blocked(ap, sta)) {
        vwifi_fail_connect(sta, -1);
        return;
    }
    /* A deferred association already checked both frames in local_connect. */
    if (!sta->pending_rejoin && !sta->pending_delay &&
        ((!sta->pending_owe &&
          vwifi_assoc_req_blocked(sta, ap, sta->pending_reassoc, NULL)) ||
         vwifi_assoc_resp_blocked(sta, ap, sta->pending_reassoc, NULL))) {
        vwifi_fail_connect(sta, -1);
        return;
    }
    if (status || (sta->pending_owe && !len)) {
        vwifi_fail_connect(sta, status ?: WLAN_STATUS_INVALID_IE);
        return;
    }

    /* Per-station elements supplement the AP's common response template. */
    if (!len) {
        resp_ie = ap->beacon.assocresp_ies;
        len = ap->beacon.assocresp_ies_len;
    } else if (ap->beacon.assocresp_ies_len) {
        combined = kmalloc(len + ap->beacon.assocresp_ies_len, GFP_ATOMIC);
        if (!combined) {
            vwifi_fail_connect(sta, WLAN_STATUS_UNSPECIFIED_FAILURE);
            return;
        }
        memcpy(combined, resp_ie, len);
        memcpy(combined + len, ap->beacon.assocresp_ies,
               ap->beacon.assocresp_ies_len);
        resp_ie = combined;
        len += ap->beacon.assocresp_ies_len;
    }

    /* Transfer the BSS reference to cfg80211_connect_bss(). */
    sta->pending_bss = NULL;
    vwifi_end_pending(sta);
    vwifi_associate(sta, ap, bss, resp_ie, len);
    kfree(combined);
}

static void vwifi_pending_timeout(struct work_struct *work)
{
    struct vwifi_vif *sta =
        container_of(to_delayed_work(work), struct vwifi_vif, pending_work);

    spin_lock_bh(&vif_list_lock);
    /* A cancelled callback may race a new attempt by this station. */
    if (sta->pending_ap && time_after_eq(jiffies, sta->pending_due)) {
        if (sta->pending_rejoin || sta->pending_delay)
            vwifi_finish_connect(sta, sta->pending_ap, WLAN_STATUS_SUCCESS,
                                 NULL, 0);
        else
            vwifi_fail_connect(sta, -1);
    } else if (sta->psk && time_after_eq(jiffies, sta->pending_due)) {
        if (sta->psk->bss ||
            (sta->psk->eap == VWIFI_1X_WAIT_M1 && !sta->sta_authorized) ||
            sta->psk->eap == VWIFI_1X_WAIT_AP)
            vwifi_disconnect_sta(sta, WLAN_REASON_4WAY_HANDSHAKE_TIMEOUT,
                                 false);
        else if (sta->psk->eap == VWIFI_1X_WAIT_PMK && !sta->sta_authorized)
            vwifi_disconnect_sta(sta, WLAN_REASON_IEEE8021X_FAILED, false);
    }
    spin_unlock_bh(&vif_list_lock);
}

static void vwifi_start_owe(struct vwifi_vif *sta)
{
    struct cfg80211_update_owe_info info = {
        .ie = sta->assoc_ie,
        .ie_len = sta->assoc_ie_len,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
        .assoc_link_id = -1,
#endif
    };

    sta->pending_owe = true;
    ether_addr_copy(info.peer, sta->ndev->dev_addr);
    cfg80211_update_owe_info_event(sta->pending_ap->ndev, &info, GFP_ATOMIC);
}

static int vwifi_update_owe_info(struct wiphy *wiphy,
                                 struct net_device *ndev,
                                 struct cfg80211_update_owe_info *info)
{
    struct vwifi_vif *ap = ndev_get_vwifi_vif(ndev);
    struct vwifi_vif *sta;
    int ret = -ENOENT;

    spin_lock_bh(&vif_list_lock);
    list_for_each_entry (sta, &ap->pending_stations, pending_list) {
        if (!sta->pending_owe ||
            !ether_addr_equal(info->peer, sta->ndev->dev_addr))
            continue;
        vwifi_finish_connect(sta, ap, info->status, info->ie, info->ie_len);
        ret = 0;
        break;
    }
    spin_unlock_bh(&vif_list_lock);
    return ret;
}

/* nl80211 sets the connection owner's port ID only after .connect returns.
 * Take the wiphy lock before sending the request. Queue work on the radio so
 * a removed P2P client need not wait for this lock in .del_virtual_intf.
 */
static void vwifi_sae_work(struct work_struct *work)
{
    struct vwifi_radio *radio =
        container_of(work, struct vwifi_radio, sae_work);
    struct wiphy *wiphy = radio->wiphy;
    struct wireless_dev *wdev;

    wiphy_lock(wiphy);
    spin_lock_bh(&vif_list_lock);
    list_for_each_entry (wdev, &wiphy->wdev_list, list) {
        struct vwifi_vif *sta = wdev_get_vwifi_vif(wdev);
        struct cfg80211_external_auth_params auth = {
            .action = NL80211_EXTERNAL_AUTH_START,
            .key_mgmt_suite = WLAN_AKM_SUITE_SAE,
        };

        if (sta->sae_state != VWIFI_SAE_START || (sta->psk && sta->psk->sae))
            continue;
        ether_addr_copy(auth.bssid, sta->pending_ap->bssid);
        auth.ssid.ssid_len = sta->ssid_len;
        memcpy(auth.ssid.ssid, sta->ssid, sta->ssid_len);
        sta->sae_state = VWIFI_SAE_WAIT;
        if (cfg80211_external_auth_request(sta->ndev, &auth, GFP_ATOMIC))
            vwifi_fail_connect(sta, WLAN_STATUS_UNSPECIFIED_FAILURE);
    }
    spin_unlock_bh(&vif_list_lock);
    wiphy_unlock(wiphy);
}

/* The AP SME only needs the identifier. Userspace keeps the PMK and
 * removes expired entries with DEL_PMKSA, even after disassociation.
 */
static unsigned int vwifi_pmkid_index(struct vwifi_vif *ap, const u8 *peer)
{
    unsigned int i;

    for (i = 0; i < ap->n_pmkids; i++)
        if (ether_addr_equal(ap->pmkids[i].peer, peer))
            break;
    return i;
}

static void vwifi_cache_pmkid(struct vwifi_vif *ap,
                              const u8 *peer,
                              const u8 *id)
{
    unsigned int i = vwifi_pmkid_index(ap, peer);

    /* Keep one entry per peer, evicting the oldest on overflow. */
    if (i == ARRAY_SIZE(ap->pmkids))
        i--;
    else if (i == ap->n_pmkids)
        ap->n_pmkids++;
    memmove(ap->pmkids + 1, ap->pmkids, i * sizeof(*ap->pmkids));
    ether_addr_copy(ap->pmkids[0].peer, peer);
    memcpy(ap->pmkids[0].id, id, WLAN_PMKID_LEN);
}

/* vif_list_lock serializes the timer, cfg80211 callbacks and lookups.
 * A timer belongs to the interface, never to a slot which may have been
 * replaced or moved since it was armed.
 */
static struct vwifi_pmksa *vwifi_find_pmksa(struct vwifi_pmksa_cache *cache,
                                            const u8 *bssid)
{
    unsigned int i;

    for (i = 0; i < cache->count; i++)
        if (ether_addr_equal(cache->entries[i].bssid, bssid))
            return &cache->entries[i];
    return NULL;
}

static void vwifi_remove_pmksa(struct vwifi_pmksa_cache *cache,
                               struct vwifi_pmksa *entry)
{
    struct vwifi_pmksa *last = &cache->entries[--cache->count];

    if (last != entry)
        *entry = *last;
    memzero_explicit(last, sizeof(*last));
}

static ktime_t vwifi_expire_pmksas(struct vwifi_pmksa_cache *cache, ktime_t now)
{
    ktime_t next = KTIME_MAX;
    unsigned int i = 0;

    while (i < cache->count) {
        struct vwifi_pmksa *entry = &cache->entries[i];

        if (now >= entry->expires) {
            vwifi_remove_pmksa(cache, entry);
            cache->expired++;
            continue;
        }
        next = min(next, entry->expires);
        i++;
    }
    return next;
}

static enum hrtimer_restart vwifi_pmksa_timeout(struct hrtimer *timer)
{
    struct vwifi_pmksa_cache *cache =
        container_of(timer, struct vwifi_pmksa_cache, timer);
    ktime_t next;

    spin_lock_bh(&vif_list_lock);
    next = vwifi_expire_pmksas(cache, ktime_get_boottime());
    if (next != KTIME_MAX)
        hrtimer_start(timer, next, HRTIMER_MODE_ABS_SOFT);
    spin_unlock_bh(&vif_list_lock);
    return HRTIMER_NORESTART;
}

static bool vwifi_pmksa_eligible(const struct vwifi_pmksa *entry, ktime_t now)
{
    return now < entry->reauth && now < entry->expires;
}

static int vwifi_set_sta_pmksa(struct vwifi_pmksa_cache *cache,
                               const struct cfg80211_pmksa *pmksa)
{
    ktime_t now, next, expires = KTIME_MAX, reauth = KTIME_MAX;
    u32 lifetime = pmksa->pmk_lifetime;
    u8 threshold = pmksa->pmk_reauth_threshold;
    struct vwifi_pmksa *entry;

    /* With a MAC selector nl80211 need not pass the SSID. */
    if (!pmksa->bssid || !is_valid_ether_addr(pmksa->bssid) || !pmksa->pmkid ||
        !pmksa->pmk || pmksa->pmk_len != WLAN_PMK_LEN || threshold > 100)
        return -EINVAL;

    spin_lock_bh(&vif_list_lock);
    now = ktime_get_boottime();
    next = vwifi_expire_pmksas(cache, now);
    if (lifetime) {
        expires = now + (u64) lifetime * NSEC_PER_SEC;
        if (threshold)
            reauth = now + (u64) lifetime * threshold * (NSEC_PER_SEC / 100);
    }
    entry = vwifi_find_pmksa(cache, pmksa->bssid);
    if (!entry) {
        if (cache->count == ARRAY_SIZE(cache->entries)) {
            spin_unlock_bh(&vif_list_lock);
            return -ENOSPC;
        }
        entry = &cache->entries[cache->count++];
    } else if (!memcmp(entry->pmkid, pmksa->pmkid, WLAN_PMKID_LEN)) {
        /* Reinstalling a hit supplies rounded remaining seconds and a
         * percentage of those seconds. Never extend either deadline.
         */
        expires = min(expires, entry->expires);
        reauth = min(reauth, entry->reauth);
    }
    ether_addr_copy(entry->bssid, pmksa->bssid);
    memcpy(entry->pmkid, pmksa->pmkid, WLAN_PMKID_LEN);
    memcpy(entry->pmk, pmksa->pmk, WLAN_PMK_LEN);
    entry->lifetime = lifetime;
    entry->threshold = threshold;
    entry->reauth = reauth;
    entry->expires = expires;
    cache->sets++;
    next = min(next, expires);
    if (next != KTIME_MAX)
        hrtimer_start(&cache->timer, next, HRTIMER_MODE_ABS_SOFT);
    spin_unlock_bh(&vif_list_lock);
    return 0;
}

static int vwifi_set_pmksa(struct wiphy *wiphy,
                           struct net_device *dev,
                           struct cfg80211_pmksa *pmksa)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(dev);

    if (vif->wdev.iftype == NL80211_IFTYPE_STATION &&
        !wiphy_ext_feature_isset(wiphy, NL80211_EXT_FEATURE_SAE_OFFLOAD))
        return vwifi_set_sta_pmksa(&vif->pmksa, pmksa);
    if (!vwifi_is_ap(vif) || !pmksa->bssid || !pmksa->pmkid ||
        pmksa->pmk_lifetime)
        return -EOPNOTSUPP;
    if (!vif->ap_enabled)
        return -ENETDOWN;

    spin_lock_bh(&vif_list_lock);
    vwifi_cache_pmkid(vif, pmksa->bssid, pmksa->pmkid);
    spin_unlock_bh(&vif_list_lock);
    return 0;
}

static int vwifi_del_pmksa(struct wiphy *wiphy,
                           struct net_device *dev,
                           struct cfg80211_pmksa *pmksa)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(dev);
    unsigned int i;
    int err = -ENOENT;

    if (vwifi_is_client(vif) &&
        wiphy_ext_feature_isset(wiphy, NL80211_EXT_FEATURE_SAE_OFFLOAD)) {
        struct vwifi_sae_cache *cache = &vif->cache;

        spin_lock_bh(&vif_list_lock);
        if (cache->expires &&
            (!pmksa->bssid || ether_addr_equal(pmksa->bssid, cache->bssid)) &&
            (!pmksa->ssid ||
             (pmksa->ssid_len == cache->ssid_len &&
              !memcmp(pmksa->ssid, cache->ssid, pmksa->ssid_len))) &&
            (!pmksa->pmkid ||
             !memcmp(pmksa->pmkid, cache->pmkid, WLAN_PMKID_LEN))) {
            memzero_explicit(cache, sizeof(*cache));
            err = 0;
        }
        spin_unlock_bh(&vif_list_lock);
        return err;
    }
    if (vif->wdev.iftype == NL80211_IFTYPE_STATION && pmksa->bssid) {
        struct vwifi_pmksa_cache *cache = &vif->pmksa;
        struct vwifi_pmksa *entry;

        spin_lock_bh(&vif_list_lock);
        vwifi_expire_pmksas(cache, ktime_get_boottime());
        entry = vwifi_find_pmksa(cache, pmksa->bssid);
        if (entry && (!pmksa->pmkid ||
                      !memcmp(entry->pmkid, pmksa->pmkid, WLAN_PMKID_LEN))) {
            vwifi_remove_pmksa(cache, entry);
            cache->deleted++;
        }
        spin_unlock_bh(&vif_list_lock);
        /* Userspace can retire a PMKSA after it expired or was replaced. */
        return 0;
    }
    if (!vwifi_is_ap(vif) || !pmksa->bssid)
        return -EOPNOTSUPP;

    spin_lock_bh(&vif_list_lock);
    i = vwifi_pmkid_index(vif, pmksa->bssid);
    if (i < vif->n_pmkids &&
        (!pmksa->pmkid ||
         !memcmp(vif->pmkids[i].id, pmksa->pmkid, WLAN_PMKID_LEN))) {
        vif->n_pmkids--;
        memmove(vif->pmkids + i, vif->pmkids + i + 1,
                (vif->n_pmkids - i) * sizeof(*vif->pmkids));
        err = 0;
    }
    spin_unlock_bh(&vif_list_lock);
    return err;
}

static int vwifi_flush_pmksa(struct wiphy *wiphy, struct net_device *dev)
{
    struct vwifi_vif *sta = ndev_get_vwifi_vif(dev);
    bool offload =
        wiphy_ext_feature_isset(wiphy, NL80211_EXT_FEATURE_SAE_OFFLOAD);

    if (!vwifi_is_client(sta) ||
        (!offload && sta->wdev.iftype != NL80211_IFTYPE_STATION))
        return -EOPNOTSUPP;
    spin_lock_bh(&vif_list_lock);
    if (offload)
        memzero_explicit(&sta->cache, sizeof(sta->cache));
    else
        vwifi_clear_pmksas(&sta->pmksa);
    spin_unlock_bh(&vif_list_lock);
    return 0;
}

static bool vwifi_match_pmkid(const u8 *pmkid,
                              const struct cfg80211_connect_params *sme)
{
    const struct element *rsn;
    unsigned int i, count, pos = 6; /* Version and group cipher */

    if (!sme->ie_len)
        return false;
    rsn = cfg80211_find_elem(WLAN_EID_RSN, sme->ie, sme->ie_len);
    if (!rsn)
        return false;

    /* Skip the pairwise cipher and AKM lists, then RSN capabilities. */
    for (i = 0; i < 2; i++) {
        if (pos + 2 > rsn->datalen)
            return false;
        pos += 2 + 4 * get_unaligned_le16(rsn->data + pos);
    }
    if (pos + 4 > rsn->datalen)
        return false;
    count = get_unaligned_le16(rsn->data + pos + 2);
    pos += 4;
    if (pos + count * WLAN_PMKID_LEN > rsn->datalen)
        return false;
    for (i = 0; i < count; i++, pos += WLAN_PMKID_LEN)
        if (!memcmp(pmkid, rsn->data + pos, WLAN_PMKID_LEN))
            return true;
    return false;
}

/* Both peers must accept the exchange. Hostapd uses EXTERNAL_AUTH on
 * the AP even when the station's firmware supplies the PMK.
 */
static void vwifi_sae_complete(struct vwifi_vif *sta, bool ap, u16 status)
{
    if (status) {
        vwifi_fail_connect(sta, status);
    } else if (sta->sae_state == (ap ? VWIFI_SAE_STA_OK : VWIFI_SAE_AP_OK)) {
        sta->sae_state = VWIFI_SAE_NONE;
        vwifi_finish_connect(sta, sta->pending_ap, WLAN_STATUS_SUCCESS, NULL,
                             0);
    } else {
        sta->sae_state = ap ? VWIFI_SAE_AP_OK : VWIFI_SAE_STA_OK;
    }
}

static int vwifi_external_auth(struct wiphy *wiphy,
                               struct net_device *dev,
                               struct cfg80211_external_auth_params *params)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(dev);
    struct vwifi_vif *sta = vif;
    bool ap = vwifi_is_ap(vif);
    int err = -ENOENT;

    spin_lock_bh(&vif_list_lock);
    if (ap) {
        /* In AP mode BSSID identifies the authenticating peer. */
        list_for_each_entry (sta, &vif->pending_stations, pending_list) {
            if (ether_addr_equal(sta->ndev->dev_addr, params->bssid))
                break;
        }
        if (list_entry_is_head(sta, &vif->pending_stations, pending_list))
            goto out;
    } else if (!sta->pending_ap ||
               !ether_addr_equal(sta->pending_ap->bssid, params->bssid) ||
               sta->ssid_len != params->ssid.ssid_len ||
               memcmp(sta->ssid, params->ssid.ssid, sta->ssid_len)) {
        goto out;
    }
    if (sta->sae_state < VWIFI_SAE_WAIT || (!ap && sta->psk && sta->psk->sae))
        goto out;

    err = 0;
    /* For a token challenge or an unsupported group (IEEE status 77),
     * hostapd sends a status as well as a frame. Allow the STA to retry.
     */
    if (ap && (params->status == WLAN_STATUS_ANTI_CLOG_REQUIRED ||
               params->status == 77))
        goto out;
    if (ap && !params->status && params->pmkid)
        vwifi_cache_pmkid(vif, params->bssid, params->pmkid);
    vwifi_sae_complete(sta, ap, params->status);
out:
    spin_unlock_bh(&vif_list_lock);
    return err;
}

/* Keep the credentials and result on a private file descriptor in the
 * creating namespace. The AP's Authentication frames take the same path
 * as for external auth, including the management frame rules.
 */
static void vwifi_sae_rx(struct vwifi_vif *sta,
                         const struct ieee80211_mgmt *hdr,
                         size_t len)
{
    size_t off = offsetof(struct ieee80211_mgmt, u.auth.variable);
    struct vwifi_sae_file *fw = sta->firmware;
    struct vwifi_sae_msg *msg;
    struct sk_buff *skb;
    u16 op, status;

    if (!fw || len < off || len - off > sizeof(msg->data) ||
        hdr->u.auth.auth_alg != cpu_to_le16(WLAN_AUTH_SAE) ||
        !ether_addr_equal(hdr->sa, sta->pending_ap->bssid) ||
        !ether_addr_equal(hdr->bssid, sta->pending_ap->bssid))
        return;
    op = le16_to_cpu(hdr->u.auth.auth_transaction);
    status = le16_to_cpu(hdr->u.auth.status_code);
    if (op != VWIFI_SAE_COMMIT && op != VWIFI_SAE_CONFIRM)
        return;
    if (status && status != WLAN_STATUS_ANTI_CLOG_REQUIRED &&
        status != WLAN_STATUS_SAE_HASH_TO_ELEMENT) {
        vwifi_fail_connect(sta, status);
        return;
    }
    /* A peer can send its Confirm immediately after its Commit. */
    if (skb_queue_len(&fw->rx) >= 2)
        return;
    skb = alloc_skb(sizeof(*msg), GFP_ATOMIC);
    if (!skb)
        return;
    msg = skb_put_zero(skb, sizeof(*msg));
    msg->op = op;
    msg->status = status;
    msg->len = len - off;
    memcpy(msg->data, hdr->u.auth.variable, msg->len);
    skb_queue_tail(&fw->rx, skb);
    wake_up_interruptible(&sta->group->sae_wait);
}

static int vwifi_sae_open(struct inode *inode, struct file *file)
{
    struct vwifi_sae_file *fw;

    if (!capable(CAP_NET_ADMIN))
        return -EPERM;
    fw = kzalloc(sizeof(*fw), GFP_KERNEL);
    if (!fw)
        return -ENOMEM;
    fw->net = get_net(current->nsproxy->net_ns);
    skb_queue_head_init(&fw->rx);
    file->private_data = fw;
    return nonseekable_open(inode, file);
}

static int vwifi_sae_release(struct inode *inode, struct file *file)
{
    struct vwifi_sae_file *fw = file->private_data;

    spin_lock_bh(&vif_list_lock);
    if (fw->sta)
        vwifi_fail_connect(fw->sta, WLAN_STATUS_UNSPECIFIED_FAILURE);
    spin_unlock_bh(&vif_list_lock);
    skb_queue_purge(&fw->rx);
    put_net(fw->net);
    kfree(fw);
    return 0;
}

static int vwifi_sae_next(struct vwifi_sae_file *fw, struct vwifi_sae_msg *msg)
{
    struct vwifi_group *group = vwifi_group(fw->net);
    struct vwifi_mgmt *mgmt;
    int ret = 0;

    spin_lock_bh(&vif_list_lock);
    if (fw->claimed) {
        struct sk_buff *skb = skb_dequeue(&fw->rx);

        if (!fw->sta)
            ret = -ECANCELED;
        else if (skb) {
            memcpy(msg, skb->data, sizeof(*msg));
            ret = sizeof(*msg);
        }
        kfree_skb(skb);
    } else {
        list_for_each_entry (mgmt, &group->mgmt, list) {
            struct vwifi_vif *sta = mgmt->vif;

            if (sta->sae_state != VWIFI_SAE_START || !sta->psk ||
                !sta->psk->sae)
                continue;
            fw->sta = sta;
            fw->claimed = true;
            sta->firmware = fw;
            sta->sae_state = VWIFI_SAE_WAIT;
            msg->op = VWIFI_SAE_BEGIN;
            msg->request = sta->psk->sae->request;
            ret = sizeof(*msg);
            break;
        }
    }
    spin_unlock_bh(&vif_list_lock);
    return ret;
}

static ssize_t vwifi_sae_read(struct file *file,
                              char __user *buf,
                              size_t len,
                              loff_t *pos)
{
    struct vwifi_sae_file *fw = file->private_data;
    struct vwifi_sae_msg msg = {};
    int err, ret;

    if (len != sizeof(msg))
        return -EINVAL;
    err = wait_event_interruptible(vwifi_group(fw->net)->sae_wait,
                                   (ret = vwifi_sae_next(fw, &msg)) != 0);
    if (!err && ret > 0 && copy_to_user(buf, &msg, sizeof(msg)))
        err = -EFAULT;
    memzero_explicit(&msg, sizeof(msg));
    return err ?: ret;
}

static int vwifi_sae_tx(struct vwifi_vif *sta, const struct vwifi_sae_msg *msg)
{
    struct vwifi_mgmt_frame *tx;
    struct ieee80211_mgmt *hdr;
    size_t len = offsetof(struct ieee80211_mgmt, u.auth.variable) + msg->len;

    if (msg->len > sizeof(msg->data) ||
        (msg->op != VWIFI_SAE_COMMIT && msg->op != VWIFI_SAE_CONFIRM))
        return -EINVAL;
    tx = kzalloc(struct_size(tx, buf, len), GFP_ATOMIC);
    if (!tx)
        return -ENOMEM;
    tx->chan = sta->pending_bss->channel;
    tx->len = len;
    hdr = (void *) tx->buf;
    hdr->frame_control = cpu_to_le16(IEEE80211_STYPE_AUTH);
    ether_addr_copy(hdr->sa, sta->ndev->dev_addr);
    ether_addr_copy(hdr->da, sta->pending_ap->bssid);
    ether_addr_copy(hdr->bssid, sta->pending_ap->bssid);
    hdr->u.auth.auth_alg = cpu_to_le16(WLAN_AUTH_SAE);
    hdr->u.auth.auth_transaction = cpu_to_le16(msg->op);
    hdr->u.auth.status_code = cpu_to_le16(msg->status);
    memcpy(hdr->u.auth.variable, msg->data, msg->len);
    vwifi_mgmt_deliver(sta, tx);
    kfree(tx);
    return 0;
}

static ssize_t vwifi_sae_write(struct file *file,
                               const char __user *buf,
                               size_t len,
                               loff_t *pos)
{
    struct vwifi_sae_file *fw = file->private_data;
    struct vwifi_sae_msg msg;
    struct vwifi_vif *sta;
    int err = 0;

    if (len != sizeof(msg))
        return -EINVAL;
    if (copy_from_user(&msg, buf, sizeof(msg))) {
        err = -EFAULT;
        goto out;
    }
    spin_lock_bh(&vif_list_lock);
    sta = fw->sta;
    if (!sta) {
        err = -ECANCELED;
    } else if (msg.op == VWIFI_SAE_ACCEPT) {
        memcpy(sta->psk->pmk, msg.keys.pmk, WLAN_PMK_LEN);
        memcpy(sta->psk->sae->pmkid, msg.keys.pmkid, WLAN_PMKID_LEN);
        vwifi_sae_detach(sta);
        vwifi_sae_complete(sta, false, WLAN_STATUS_SUCCESS);
    } else {
        err = vwifi_sae_tx(sta, &msg);
    }
    spin_unlock_bh(&vif_list_lock);
out:
    memzero_explicit(&msg, sizeof(msg));
    return err ?: (ssize_t) len;
}

static const struct file_operations vwifi_sae_fops = {
    .owner = THIS_MODULE,
    .open = vwifi_sae_open,
    .release = vwifi_sae_release,
    .read = vwifi_sae_read,
    .write = vwifi_sae_write,
};

/* Start with the original CONNECT on each roam. Neither a PMKID nor an
 * H2E bit supplied by the firmware should follow us to another AP.
 */
static int vwifi_sae_ies(struct vwifi_vif *sta, bool cached)
{
    struct vwifi_sae *sae = sta->psk->sae;
    size_t size = sae->ie_len + 4 + WLAN_PMKID_LEN + 3;
    const struct element *elem;
    u8 *ies = kmalloc(size, GFP_ATOMIC), *pos = ies;
    bool ext = false;

    if (!ies)
        return -ENOMEM;
    for_each_element(elem, sae->ies, sae->ie_len)
    {
        if (cached && elem->id == WLAN_EID_RSN) {
            int n = vwifi_rsne_pmkid(elem, sae->pmkid, pos, ies + size - pos);

            if (n < 0) {
                kfree(ies);
                return n;
            }
            pos += n;
            cached = false;
            continue;
        }
        memcpy(pos, elem, 2 + elem->datalen);
        if (elem->id == WLAN_EID_RSNX && elem->datalen) {
            ext = true;
            if (sae->request.h2e)
                pos[2] |= WLAN_RSNX_CAPA_SAE_H2E;
            else
                pos[2] &= ~WLAN_RSNX_CAPA_SAE_H2E;
        }
        pos += 2 + elem->datalen;
    }
    if (!for_each_element_completed(elem, sae->ies, sae->ie_len)) {
        kfree(ies);
        return -EINVAL;
    }
    if (!ext && sae->request.h2e) {
        *pos++ = WLAN_EID_RSNX;
        *pos++ = 1;
        *pos++ = WLAN_RSNX_CAPA_SAE_H2E;
    }
    kfree(sta->assoc_ie);
    sta->assoc_ie = ies;
    sta->assoc_ie_len = pos - ies;
    return 0;
}

static void vwifi_sae_begin(struct vwifi_vif *sta, unsigned long rejoin)
{
    struct vwifi_vif *ap = sta->pending_ap;
    struct vwifi_sae *sae = sta->psk->sae;
    struct vwifi_sae_request *r = &sae->request;
    struct vwifi_sae_cache *cache = &sta->cache;
    const struct element *ext =
        cfg80211_find_elem(WLAN_EID_RSNX, ap->beacon.ies, ap->beacon.len);
    unsigned int i = vwifi_pmkid_index(ap, sta->ndev->dev_addr);
    bool cached;

    ether_addr_copy(r->sta, sta->ndev->dev_addr);
    ether_addr_copy(r->ap, ap->bssid);
    r->h2e = sae->pwe == NL80211_SAE_PWE_HASH_TO_ELEMENT ||
             (sae->pwe != NL80211_SAE_PWE_HUNT_AND_PECK && ext &&
              ext->datalen && (ext->data[0] & WLAN_RSNX_CAPA_SAE_H2E));
    /* The AP SME can reject a stale PMKID locally. Retry with SAE
     * before reporting the association.
     */
    sha256((const u8 *) r, sizeof(*r), sae->binding);
    cached =
        cache->expires && time_before(jiffies, cache->expires) &&
        !crypto_memneq(sae->binding, cache->binding, sizeof(sae->binding)) &&
        i < ap->n_pmkids &&
        !memcmp(cache->pmkid, ap->pmkids[i].id, WLAN_PMKID_LEN);
    if (cached) {
        memcpy(sta->psk->pmk, cache->pmk, WLAN_PMK_LEN);
        memcpy(sae->pmkid, cache->pmkid, WLAN_PMKID_LEN);
    } else {
        memzero_explicit(cache, sizeof(*cache));
    }
    if (vwifi_sae_ies(sta, cached)) {
        vwifi_fail_connect(sta, WLAN_STATUS_INVALID_IE);
    } else if (cached) {
        if (vwifi_auth_blocked(sta, ap, NULL)) {
            vwifi_fail_connect(sta, -1);
        } else if (rejoin) {
            /* A cache hit has no authentication round trip to let
             * hostapd process the previous DEL_STATION.
             */
            if (vwifi_assoc_req_blocked(sta, ap, sta->pending_reassoc, NULL) ||
                vwifi_assoc_resp_blocked(sta, ap, sta->pending_reassoc, NULL)) {
                vwifi_fail_connect(sta, -1);
                return;
            }
            sta->pending_rejoin = true;
            vwifi_set_pending_timeout(sta, rejoin);
        } else {
            vwifi_finish_connect(sta, ap, WLAN_STATUS_SUCCESS, NULL, 0);
        }
    } else {
        sta->sae_state = VWIFI_SAE_START;
        wake_up_interruptible(&sta->group->sae_wait);
    }
}

static int vwifi_local_connect(struct vwifi_vif *sta,
                               struct cfg80211_connect_params *sme)
{
    struct vwifi_psk *psk = NULL;
    struct cfg80211_bss *bss;
    struct vwifi_vif *ap;
    int err = 0;
    bool owe = sme->crypto.n_akm_suites &&
               sme->crypto.akm_suites[0] == WLAN_AKM_SUITE_OWE;
    /* A cached SAE PMKSA uses Open System authentication. */
    bool sae = sme->auth_type == NL80211_AUTHTYPE_SAE;
    bool reassoc = !!sme->prev_bssid;
    bool ap_mlme;
    bool invalid_pmkid = false, had_link;
    unsigned long rejoin = 0;
    unsigned int delay_ms = 0;
    u8 *ie = sme->ie_len ? kmemdup(sme->ie, sme->ie_len, GFP_KERNEL) : NULL;

    if (!ie && sme->ie_len)
        return -ENOMEM;
    if (sme->crypto.psk || sme->want_1x || sme->crypto.sae_pwd) {
        psk = vwifi_psk_new(sta->wdev.wiphy, sme);
        if (IS_ERR(psk)) {
            kfree(ie);
            return PTR_ERR(psk);
        }
    }

    spin_lock_bh(&vif_list_lock);
    if (sta->pending_ap || (sta->psk && sta->psk->bss)) {
        err = -EBUSY;
        goto out;
    }
    if (owe && !sme->ie_len) {
        err = -EINVAL;
        goto out;
    }
    if (sta->ap &&
        (!sme->prev_bssid || !ether_addr_equal(sta->bssid, sme->prev_bssid))) {
        err = -EISCONN;
        goto out;
    }

    ap = vwifi_find_ap(sta, sme->ssid, sme->ssid_len, sme->bssid, sme->channel);
    if (IS_ERR(ap)) {
        /* Reject a failed reassociation without tearing down the old BSS. */
        if (sta->ap) {
            err = PTR_ERR(ap);
        } else {
            enum nl80211_timeout_reason reason = NL80211_TIMEOUT_SCAN;

            if (PTR_ERR(ap) == -ETIMEDOUT)
                reason = NL80211_TIMEOUT_AUTH;
            cfg80211_connect_timeout(sta->ndev, sme->bssid, NULL, 0, GFP_ATOMIC,
                                     reason);
        }
        goto out;
    }
    ap_mlme = !(ap->wdev.wiphy->flags & WIPHY_FLAG_HAVE_AP_SME);
    if (ap_mlme && (!psk || psk->eap || psk->sae || reassoc)) {
        err = -EOPNOTSUPP;
        goto out;
    }
    if (sta->ap &&
        (ap->privacy != sta->ap->privacy || sta->ssid_len != sme->ssid_len ||
         memcmp(sta->ssid, sme->ssid, sta->ssid_len))) {
        err = -ENOENT;
        goto out;
    }

    if (sae && ((!psk && !(sme->flags & CONNECT_REQ_EXTERNAL_AUTH_SUPPORT)) ||
                !ap->ap_external_auth || sme->crypto.n_akm_suites != 1 ||
                sme->crypto.akm_suites[0] != WLAN_AKM_SUITE_SAE)) {
        err = -EOPNOTSUPP;
        goto out;
    }
    bss = vwifi_report_ap(sta, ap, true);
    if (!bss) {
        err = -ENOENT;
        goto out;
    }

    /* SAE authentication uses real management frames. Its association
     * follows authentication. For OWE, the request goes to hostapd now
     * and its response arrives through update_owe_info.
     */
    if (!sae && !ap_mlme) {
        unsigned int *delay = owe ? NULL : &delay_ms;
        bool lost_auth = vwifi_auth_blocked(sta, ap, delay);

        if (lost_auth || vwifi_assoc_req_blocked(sta, ap, reassoc, delay) ||
            (!owe && vwifi_assoc_resp_blocked(sta, ap, reassoc, delay))) {
            enum nl80211_timeout_reason reason =
                lost_auth ? NL80211_TIMEOUT_AUTH : NL80211_TIMEOUT_ASSOC;

            cfg80211_put_bss(sta->wdev.wiphy, bss);
            if (sta->ap)
                err = -ETIMEDOUT;
            else
                cfg80211_connect_timeout(sta->ndev, ap->bssid, NULL, 0,
                                         GFP_ATOMIC, reason);
            goto out;
        }
    }

    /* OWD chooses the PMKID and runs EAPOL. Check the station copy
     * independently. Only the AP can reject the offered identifier.
     */
    if ((sme->auth_type == NL80211_AUTHTYPE_OPEN_SYSTEM ||
         sme->auth_type == NL80211_AUTHTYPE_AUTOMATIC) &&
        sme->crypto.n_akm_suites == 1 &&
        sme->crypto.akm_suites[0] == WLAN_AKM_SUITE_SAE) {
        struct vwifi_pmksa *entry = vwifi_find_pmksa(&sta->pmksa, ap->bssid);
        unsigned int i = vwifi_pmkid_index(ap, sta->ndev->dev_addr);

        if (entry && vwifi_pmksa_eligible(entry, ktime_get_boottime()) &&
            vwifi_match_pmkid(entry->pmkid, sme))
            sta->pmksa.hits++;
        invalid_pmkid =
            i == ap->n_pmkids || !vwifi_match_pmkid(ap->pmkids[i].id, sme);
    }

    /* A client can rejoin immediately after WPS. The AP may still be
     * processing the previous departure, including a DEL_STATION for
     * the same MAC. Wait briefly for that command before accepting
     * another association. External auth and OWE already
     * wait for the AP before adding the station.
     */
    if ((!sae || psk) && !owe && !invalid_pmkid &&
        ether_addr_equal(sta->last_bssid, ap->bssid)) {
        unsigned long elapsed = jiffies - sta->last_leave;
        unsigned long interval = msecs_to_jiffies(VWIFI_REJOIN_MS);

        if (elapsed < interval)
            rejoin = interval - elapsed;
    }

    /* Once we accept the reassociation, leave the old AP without a
     * disconnect event. The new AP owns any pending exchange, so the
     * old AP can go away while userspace completes SAE or OWE.
     */
    had_link = !!sta->ap;
    if (had_link)
        vwifi_unlink_sta(sta, true);
    vwifi_psk_free(sta->psk);
    if (psk)
        psk->had_link = had_link;
    sta->psk = psk;
    psk = NULL;
    kfree(sta->assoc_ie);
    sta->assoc_ie = ie;
    sta->assoc_ie_len = sme->ie_len;
    ie = NULL;
    sta->control_port = sme->crypto.control_port;
    sta->mfp = sme->mfp == NL80211_MFP_REQUIRED;
    sta->ssid_len = sme->ssid_len;
    memcpy(sta->ssid, sme->ssid, sme->ssid_len);
    if (ap_mlme) {
        vwifi_begin_pending(sta, ap, bss, msecs_to_jiffies(3000));
        sta->ft = kzalloc(sizeof(*sta->ft), GFP_ATOMIC);
        if (!sta->ft || vwifi_ft_tx(sta, NULL, 0))
            vwifi_fail_connect(sta, -1);
    } else if (owe || sae || invalid_pmkid || rejoin || delay_ms) {
        unsigned long timeout = msecs_to_jiffies(5000);

        sta->pending_reassoc = reassoc;
        sta->pending_had_link = had_link;
        sta->pending_rejoin = !sae && rejoin;
        /* Ordinary device SME connections have no userspace exchanges
         * between authentication and association. Hold completion for
         * the combined delays, still allowing the AP to reject the STA.
         */
        if (!owe && !sae && !invalid_pmkid) {
            sta->pending_delay = !!delay_ms;
            timeout = max(rejoin, msecs_to_jiffies(delay_ms));
        }
        vwifi_begin_pending(sta, ap, bss, timeout);
        if (invalid_pmkid) {
            vwifi_fail_connect(sta, VWIFI_STATUS_INVALID_PMKID);
        } else if (owe) {
            vwifi_start_owe(sta);
        } else if (sae && sta->psk) {
            vwifi_sae_begin(sta, rejoin);
        } else if (sae) {
            sta->sae_state = VWIFI_SAE_START;
            schedule_work(&sta->radio->sae_work);
        }
    } else {
        vwifi_associate(sta, ap, bss, ap->beacon.assocresp_ies,
                        ap->beacon.assocresp_ies_len);
    }
out:
    spin_unlock_bh(&vif_list_lock);
    vwifi_psk_free(psk);
    kfree(ie);
    return err;
}

/* Negative delay suppresses the new AP notification for timeout tests. */
static int vwifi_roam(struct vwifi_vif *sta,
                      const u8 *bssid,
                      int delay_ms,
                      struct vwifi_psk **next)
{
    struct cfg80211_bss *bss;
    struct vwifi_vif *ap;

    if (!(sta->wdev.wiphy->flags & WIPHY_FLAG_SUPPORTS_FW_ROAM))
        return -EOPNOTSUPP;
    if (sta->pending_ap || (sta->psk && sta->psk->bss))
        return -EBUSY;
    if (!sta->ap)
        return -ENOTCONN;
    ap = vwifi_find_ap(sta, sta->ssid, sta->ssid_len, bssid, NULL);
    if (IS_ERR(ap))
        return PTR_ERR(ap);
    if (ap->privacy != sta->ap->privacy)
        return -ENOENT;
    if (ap == sta->ap)
        return -EALREADY;
    if (sta->psk && sta->psk->akm == WLAN_AKM_SUITE_FT_PSK) {
        int err;

        if ((ap->wdev.wiphy->flags & WIPHY_FLAG_HAVE_AP_SME) || delay_ms)
            return -EOPNOTSUPP;
        if (!*next)
            return -EAGAIN;
        bss = vwifi_report_ap(sta, ap, true);
        if (!bss)
            return -ENOENT;
        sta->ft = kzalloc(sizeof(*sta->ft), GFP_ATOMIC);
        if (!sta->ft) {
            cfg80211_put_bss(sta->wdev.wiphy, bss);
            return -ENOMEM;
        }
        sta->ft->psk = *next;
        *next = NULL;
        memcpy(sta->ft->psk->pmk, sta->psk->pmk, sizeof(sta->psk->pmk));
        vwifi_begin_pending(sta, ap, bss, msecs_to_jiffies(3000));
        err = vwifi_ft_tx(sta, NULL, 0);
        if (err)
            vwifi_fail_connect(sta, -1);
        return err;
    }
    if (!(ap->wdev.wiphy->flags & WIPHY_FLAG_HAVE_AP_SME))
        return -EOPNOTSUPP;
    if (sta->psk && sta->psk->sae) {
        if (!ap->ap_external_auth || delay_ms)
            return -EOPNOTSUPP;
        bss = vwifi_report_ap(sta, ap, true);
        if (!bss)
            return -ENOENT;
        vwifi_unlink_sta(sta, true);
        sta->psk->roaming = true;
        sta->pending_reassoc = true;
        vwifi_begin_pending(sta, ap, bss, msecs_to_jiffies(5000));
        vwifi_sae_begin(sta, 0);
        return 0;
    }
    if (vwifi_auth_blocked(sta, ap, NULL) ||
        vwifi_assoc_req_blocked(sta, ap, true, NULL) ||
        vwifi_assoc_resp_blocked(sta, ap, true, NULL))
        return -ETIMEDOUT;

    bss = vwifi_report_ap(sta, ap, true);
    if (!bss)
        return -ENOENT;

    vwifi_unlink_sta(sta, true);
    vwifi_link_sta(sta, ap);
    if (sta->psk && !sta->psk->eap) {
        vwifi_psk_begin(sta, bss, true, msecs_to_jiffies(max(0, delay_ms)));
    } else {
        if (sta->psk)
            vwifi_1x_begin(sta, msecs_to_jiffies(max(0, delay_ms)));
        vwifi_roamed(sta, bss);
        vwifi_check_cqm(sta);
    }
    if (!delay_ms) {
        vwifi_new_sta(sta);
    } else if (delay_ms > 0) {
        unsigned long delay = msecs_to_jiffies(delay_ms);

        sta->roam_pending = true;
        sta->roam_due = jiffies + delay;
        schedule_delayed_work(&sta->roam_work, delay);
    }
    return 0;
}

/* callback called by the kernel when user decided to scan.
 * This callback should initiate scan routine(through work_struct) and exit with
 * 0 if everything is ok.
 */
static int vwifi_scan(struct wiphy *wiphy,
                      struct cfg80211_scan_request *request)
{
    struct vwifi_vif *vif = wdev_get_vwifi_vif(request->wdev);

    if (mutex_lock_interruptible(&vif->lock))
        return -ERESTARTSYS;

    if (vif->scan_request) {
        mutex_unlock(&vif->lock);
        return -EBUSY;
    }

    /* Keep one source address for all probes and their replies. Local AP
     * discovery is offloaded and never transmits the interface address.
     */
    if (request->flags & NL80211_SCAN_FLAG_RANDOM_ADDR)
        get_random_mask_addr(vif->scan_addr, request->mac_addr,
                             request->mac_addr_mask);
    else
        ether_addr_copy(vif->scan_addr, wdev_address(request->wdev));
    vif->scan_request = request;

    if (vif->wdev.iftype == NL80211_IFTYPE_STATION) {
        spin_lock_bh(&vif_list_lock);
        vif->mgmt.scan = request;
        spin_unlock_bh(&vif_list_lock);
    }

    if (!schedule_work(&vif->ws_scan)) {
        vwifi_scan_stop(vif);
        vif->scan_request = NULL;
        mutex_unlock(&vif->lock);
        return -EBUSY;
    }
    mutex_unlock(&vif->lock);
    return 0;
}

static int vwifi_connect(struct wiphy *wiphy,
                         struct net_device *dev,
                         struct cfg80211_connect_params *sme)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(dev);

    if (!vwifi_is_client(vif))
        return -EINVAL;
    if (!READ_ONCE(vwifi_virtio_enabled))
        return vwifi_local_connect(vif, sme);

    if (mutex_lock_interruptible(&vif->lock))
        return -ERESTARTSYS;

    if (vif->sme_state != SME_DISCONNECTED) {
        mutex_unlock(&vif->lock);
        return -EBUSY;
    }

    vif->sme_state = SME_CONNECTING;
    vif->ssid_len = sme->ssid_len;
    memcpy(vif->req_ssid, sme->ssid, sme->ssid_len);
    if (sme->bssid)
        memcpy(vif->req_bssid, sme->bssid, ETH_ALEN);
    mutex_unlock(&vif->lock);

    if (!schedule_work(&vif->ws_connect))
        return -EBUSY;
    return 0;
}

static int vwifi_disconnect(struct wiphy *wiphy,
                            struct net_device *dev,
                            u16 reason_code)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(dev);

    if (!READ_ONCE(vwifi_virtio_enabled)) {
        spin_lock_bh(&vif_list_lock);
        if (vif->pending_ap)
            vwifi_fail_connect(vif, WLAN_STATUS_UNSPECIFIED_FAILURE);
        if (vif->ap)
            vwifi_disconnect_sta(vif, reason_code, true);
        spin_unlock_bh(&vif_list_lock);
        return 0;
    }

    if (mutex_lock_interruptible(&vif->lock))
        return -ERESTARTSYS;

    if (vif->sme_state == SME_DISCONNECTED) {
        mutex_unlock(&vif->lock);
        return -EINVAL;
    }

    if (vwifi_is_ap(vif)) {
        mutex_unlock(&vif->lock);
        return -EPERM;
    }

    vif->disconnect_reason_code = reason_code;

    mutex_unlock(&vif->lock);

    if (!schedule_work(&vif->ws_disconnect))
        return -EBUSY;

    return 0;
}

/* Return the station end of a local association, from either end. */
static struct vwifi_vif *vwifi_lookup_sta(struct vwifi_vif *vif, const u8 *mac)
{
    struct vwifi_vif *sta;

    if (vwifi_is_client(vif))
        return vif->ap && ether_addr_equal(vif->bssid, mac) ? vif : NULL;
    if (vif->ap_enabled) {
        list_for_each_entry (sta, &vif->bss_list, bss_list)
            if (ether_addr_equal(sta->ndev->dev_addr, mac))
                return sta;
    }
    return NULL;
}

static int vwifi_get_station(struct wiphy *wiphy,
                             vwifi_sta_dev *dev,
                             const u8 *mac,
                             struct station_info *sinfo)
{
    struct vwifi_vif *vif = vwifi_sta_vif(dev);
    struct vwifi_vif *sta;
    bool authorized;

    spin_lock_bh(&vif_list_lock);
    if (vif->wdev.iftype == NL80211_IFTYPE_ADHOC) {
        struct vwifi_ibss_peer *peer = vwifi_find_ibss_peer(vif, mac);

        if (peer) {
            sinfo->filled = BIT_ULL(NL80211_STA_INFO_STA_FLAGS) |
                            BIT_ULL(NL80211_STA_INFO_SIGNAL);
            sinfo->sta_flags.mask = BIT(NL80211_STA_FLAG_AUTHORIZED);
            if (peer->authorized)
                sinfo->sta_flags.set = BIT(NL80211_STA_FLAG_AUTHORIZED);
            sinfo->signal = vwifi_signal(vif, peer->vif);
        }
        spin_unlock_bh(&vif_list_lock);
        return peer ? 0 : -ENOENT;
    }
    sta = vwifi_lookup_sta(vif, mac);
    if (!sta) {
        spin_unlock_bh(&vif_list_lock);
        return -ENOENT;
    }

    sinfo->filled = BIT_ULL(NL80211_STA_INFO_TX_PACKETS) |
                    BIT_ULL(NL80211_STA_INFO_RX_PACKETS) |
                    BIT_ULL(NL80211_STA_INFO_TX_FAILED) |
                    BIT_ULL(NL80211_STA_INFO_TX_BYTES) |
                    BIT_ULL(NL80211_STA_INFO_RX_BYTES) |
                    BIT_ULL(NL80211_STA_INFO_SIGNAL) |
                    BIT_ULL(NL80211_STA_INFO_INACTIVE_TIME) |
                    BIT_ULL(NL80211_STA_INFO_RX_BITRATE) |
                    BIT_ULL(NL80211_STA_INFO_TX_BITRATE);

    sinfo->filled |= BIT_ULL(NL80211_STA_INFO_CONNECTED_TIME) |
                     BIT_ULL(NL80211_STA_INFO_STA_FLAGS);
    sinfo->connected_time = jiffies_to_msecs(jiffies - sta->conn_time) / 1000;
    authorized = sta == vif ? sta->sta_authorized : sta->ap_authorized;
    sinfo->sta_flags.mask = BIT(NL80211_STA_FLAG_AUTHORIZED);
    if (authorized)
        sinfo->sta_flags.set = BIT(NL80211_STA_FLAG_AUTHORIZED);
    sinfo->signal = vwifi_signal(sta, sta->ap);
    if (sta == vif) {
        sinfo->filled |= BIT_ULL(NL80211_STA_INFO_BEACON_SIGNAL_AVG) |
                         BIT_ULL(NL80211_STA_INFO_BSS_PARAM);
        sinfo->rx_beacon_signal_avg = sinfo->signal;
        sinfo->bss_param.beacon_interval = sta->ap->beacon_int / 1024;
        sinfo->bss_param.dtim_period = 1;
    }

    sinfo->tx_packets = vif->stats.tx_packets;
    sinfo->rx_packets = vif->stats.rx_packets;
    sinfo->tx_failed = vif->stats.tx_dropped;
    sinfo->tx_bytes = vif->stats.tx_bytes;
    sinfo->rx_bytes = vif->stats.rx_bytes;
    sinfo->inactive_time = jiffies_to_msecs(jiffies - sta->active_time);
    spin_unlock_bh(&vif_list_lock);
    /* HT20 MCS 15, two spatial streams with long GI, 130 Mbps. */
    sinfo->rxrate.flags |= RATE_INFO_FLAGS_MCS;
    sinfo->rxrate.mcs = 15;
    sinfo->rxrate.bw = RATE_INFO_BW_20;
    sinfo->rxrate.n_bonded_ch = 1;

    sinfo->txrate.flags |= RATE_INFO_FLAGS_MCS;
    sinfo->txrate.mcs = 15;
    sinfo->txrate.bw = RATE_INFO_BW_20;
    sinfo->txrate.n_bonded_ch = 1;
    return 0;
}

/* dump station callback -- resume dump at index @idx */
static int vwifi_dump_station(struct wiphy *wiphy,
                              vwifi_sta_dev *dev,
                              int idx,
                              u8 *mac,
                              struct station_info *sinfo)
{
    struct vwifi_vif *vif = vwifi_sta_vif(dev);
    struct vwifi_vif *sta;
    int ret = -ENOENT;

    spin_lock_bh(&vif_list_lock);
    if (vif->wdev.iftype == NL80211_IFTYPE_ADHOC) {
        struct vwifi_ibss_peer *peer;

        list_for_each_entry (peer, &vif->ibss_peers, list) {
            if (idx--)
                continue;
            ether_addr_copy(mac, peer->vif->ndev->dev_addr);
            ret = 0;
            break;
        }
    } else if (vif->ap && !idx) {
        ether_addr_copy(mac, vif->bssid);
        ret = 0;
    } else if (vif->ap_enabled) {
        list_for_each_entry (sta, &vif->bss_list, bss_list) {
            if (idx--)
                continue;
            ether_addr_copy(mac, sta->ndev->dev_addr);
            ret = 0;
            break;
        }
    }
    spin_unlock_bh(&vif_list_lock);
    return ret ?: vwifi_get_station(wiphy, dev, mac, sinfo);
}

/* Before reassociation completes, the station is still linked to its old
 * AP. The target's userspace MLME operates on the pending entry instead.
 */
static struct vwifi_vif *vwifi_find_ft_sta(struct vwifi_vif *ap, const u8 *mac)
{
    struct vwifi_vif *sta;

    list_for_each_entry (sta, &ap->pending_stations, pending_list) {
        if (sta->ft && ether_addr_equal(sta->ndev->dev_addr, mac))
            return sta;
    }
    return NULL;
}

static void vwifi_ft_sta_flags(struct vwifi_vif *sta,
                               struct station_parameters *params)
{
    if (!(params->sta_flags_mask & BIT(NL80211_STA_FLAG_AUTHORIZED)))
        return;

    sta->ft->authorized =
        params->sta_flags_set & BIT(NL80211_STA_FLAG_AUTHORIZED);
    if (sta->ft->authorized)
        vwifi_ft_complete(sta);
}

static int vwifi_add_station(struct wiphy *wiphy,
                             vwifi_sta_dev *dev,
                             const u8 *mac,
                             struct station_parameters *params)
{
    struct vwifi_vif *ap = vwifi_sta_vif(dev);
    struct vwifi_vif *sta;
    int ret = 0;

    if (!vwifi_is_ap(ap) || (wiphy->flags & WIPHY_FLAG_HAVE_AP_SME))
        return -EOPNOTSUPP;

    spin_lock_bh(&vif_list_lock);
    sta = vwifi_find_ft_sta(ap, mac);
    if (!sta)
        ret = vwifi_lookup_sta(ap, mac) ? -EEXIST : -ENOENT;
    else if (sta->ft->added)
        ret = -EEXIST;
    else {
        sta->ft->added = true;
        vwifi_ft_sta_flags(sta, params);
    }
    spin_unlock_bh(&vif_list_lock);
    return ret;
}

static bool vwifi_delay_kick(struct vwifi_vif *ap,
                             struct vwifi_vif *sta,
                             const struct station_del_parameters *params)
{
    struct vwifi_mgmt_verdict verdict;
    struct vwifi_frame *frame;
    u8 subtype = params->subtype << 4;

    verdict = vwifi_mgmt_match(ap, sta, ap->chandef.chan->center_freq, &subtype,
                               sizeof(subtype), VWIFI_MGMT_DEL_STA);
    if (!verdict.delay_ms)
        return false;
    frame = vwifi_queue_frame(ap, sta, verdict.delay_ms, 0);
    if (!frame)
        return false;
    frame->type = VWIFI_KICK;
    frame->reason = params->reason_code;
    return true;
}

static int vwifi_del_station(struct wiphy *wiphy,
                             vwifi_sta_dev *dev,
                             struct station_del_parameters *params)
{
    struct vwifi_vif *vif = vwifi_sta_vif(dev);
    struct vwifi_vif *sta, *tmp;
    int ret = params->mac ? -ENOENT : 0;

    if (!vwifi_is_ap(vif) || vwifi_virtio_enabled)
        return -EOPNOTSUPP;

    spin_lock_bh(&vif_list_lock);
    /* hostapd removes any stale entry before adding the new client. */
    if (!(wiphy->flags & WIPHY_FLAG_HAVE_AP_SME)) {
        list_for_each_entry_safe (sta, tmp, &vif->pending_stations,
                                  pending_list) {
            if (!sta->ft || !sta->ft->added)
                continue;
            if (params->mac &&
                !ether_addr_equal(sta->ndev->dev_addr, params->mac))
                continue;
            sta->ft->added = false;
            vwifi_fail_connect(sta, WLAN_STATUS_UNSPECIFIED_FAILURE);
            ret = 0;
        }
    }
    list_for_each_entry_safe (sta, tmp, &vif->bss_list, bss_list) {
        if (params->mac && !ether_addr_equal(sta->ndev->dev_addr, params->mac))
            continue;
        ret = 0;
        if (params->mac && (wiphy->flags & WIPHY_FLAG_HAVE_AP_SME) &&
            vwifi_delay_kick(vif, sta, params))
            continue;
        vwifi_disconnect_sta(sta, params->reason_code, false);
    }
    /* Reject an association held by a frame delay. A delete for the
     * previous link instead releases a waiting rejoin, leaving -ENOENT.
     */
    if (ret == -ENOENT) {
        list_for_each_entry (sta, &vif->pending_stations, pending_list) {
            if (!ether_addr_equal(sta->ndev->dev_addr, params->mac))
                continue;
            if (sta->pending_delay) {
                /* A late delete after WPS must neither reject this
                 * connection nor release the artificial delay early.
                 */
                if (sta->pending_rejoin &&
                    time_before(
                        jiffies,
                        sta->last_leave + msecs_to_jiffies(VWIFI_REJOIN_MS))) {
                    sta->pending_rejoin = false;
                    break;
                }
                vwifi_fail_connect(sta, WLAN_STATUS_UNSPECIFIED_FAILURE);
                ret = 0;
            } else if (sta->pending_rejoin) {
                vwifi_finish_connect(sta, vif, WLAN_STATUS_SUCCESS, NULL, 0);
            }
            break;
        }
    }
    spin_unlock_bh(&vif_list_lock);
    return ret;
}

static void vwifi_virtio_scan_complete(struct timer_list *t);
static void vwifi_csa_work(struct work_struct *work);

static void vwifi_init_vif(struct vwifi_vif *vif,
                           struct wiphy *wiphy,
                           enum nl80211_iftype type)
{
    vif->radio = vwifi_get_radio(wiphy);
    vif->group = vif->radio->group;
    vif->wdev.wiphy = wiphy;
    vif->wdev.iftype = type;
    /* All callbacks must be ready before registration publishes the vif. */
    mutex_init(&vif->lock);
    mutex_init(&vif->bss_sta_table_lock);
    INIT_LIST_HEAD(&vif->bss_list);
    INIT_LIST_HEAD(&vif->ap_list);
    INIT_LIST_HEAD(&vif->pending_list);
    INIT_LIST_HEAD(&vif->pending_stations);
    INIT_DELAYED_WORK(&vif->pending_work, vwifi_pending_timeout);
    INIT_LIST_HEAD(&vif->ibss_list);
    INIT_LIST_HEAD(&vif->ibss_peers);
    INIT_DELAYED_WORK(&vif->ibss_work, vwifi_ibss_work);
    hash_init(vif->bss_sta_table);
    timer_setup(&vif->scan_timeout, vwifi_scan_timeout, 0);
    timer_setup(&vif->scan_complete, vwifi_virtio_scan_complete, 0);
    INIT_WORK(&vif->ws_connect, vwifi_connect_routine);
    INIT_WORK(&vif->ws_disconnect, vwifi_disconnect_routine);
    INIT_WORK(&vif->ws_scan, vwifi_scan_routine);
    INIT_WORK(&vif->ws_scan_timeout, vwifi_scan_timeout_work);
    INIT_DELAYED_WORK(&vif->roam_work, vwifi_roam_work);
    INIT_WORK(&vif->cqm_work, vwifi_cqm_work);
    INIT_DELAYED_WORK(&vif->loss_work, vwifi_loss_work);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
    hrtimer_setup(&vif->pmksa.timer, vwifi_pmksa_timeout, CLOCK_BOOTTIME,
                  HRTIMER_MODE_ABS_SOFT);
#else
    hrtimer_init(&vif->pmksa.timer, CLOCK_BOOTTIME, HRTIMER_MODE_ABS_SOFT);
    vif->pmksa.timer.function = vwifi_pmksa_timeout;
#endif
    INIT_WORK(&vif->csa.work, vwifi_csa_work);
    vwifi_mgmt_init(&vif->mgmt, vif, &vif->wdev);
}

static struct vwifi_vif *vwifi_alloc_netdev(struct wiphy *wiphy,
                                            const char *name,
                                            u8 assign_type,
                                            enum nl80211_iftype type,
                                            const u8 *addr)
{
    struct net_device *ndev;
    struct vwifi_vif *vif;

    ndev = alloc_netdev(sizeof(*vif), name, assign_type, ether_setup);
    if (!ndev)
        return NULL;
    vif = ndev_get_vwifi_vif(ndev);
    vif->ndev = ndev;
    vif->wdev.netdev = ndev;
    ndev->ieee80211_ptr = &vif->wdev;
    ndev->netdev_ops = &vwifi_ndev_ops;
    SET_NETDEV_DEV(ndev, wiphy_dev(wiphy));
    dev_net_set(ndev, wiphy_net(wiphy));
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
    eth_hw_addr_set(ndev, addr);
#else
    ether_addr_copy(ndev->dev_addr, addr);
#endif
    vwifi_init_vif(vif, wiphy, type);
    return vif;
}

static bool vwifi_group_type(enum nl80211_iftype type)
{
    return type == NL80211_IFTYPE_P2P_CLIENT || type == NL80211_IFTYPE_P2P_GO;
}

static struct wireless_dev *vwifi_add_virtual_intf(struct wiphy *wiphy,
                                                   const char *name,
                                                   unsigned char assign_type,
                                                   enum nl80211_iftype type,
                                                   struct vif_params *params)
{
    struct vwifi_radio *radio = vwifi_get_radio(wiphy);
    struct vwifi_vif *vif;
    struct wireless_dev *wdev;
    u8 addr[ETH_ALEN];
    int err;

    if (!radio->ready)
        return ERR_PTR(-EBUSY);
    if (READ_ONCE(vwifi_virtio_enabled) ||
        !(wiphy->interface_modes & BIT(type)))
        return ERR_PTR(-EOPNOTSUPP);

    if (type != NL80211_IFTYPE_P2P_DEVICE && !vwifi_group_type(type) &&
        radio->primary)
        return ERR_PTR(-EBUSY);
    list_for_each_entry (wdev, &wiphy->wdev_list, list) {
        if (wdev->iftype == type ||
            (vwifi_group_type(type) && vwifi_group_type(wdev->iftype)))
            return ERR_PTR(-EBUSY);
    }
    if (is_valid_ether_addr(params->macaddr))
        ether_addr_copy(addr, params->macaddr);
    else if (!vwifi_group_type(type))
        ether_addr_copy(addr, wiphy->perm_addr);
    else
        eth_random_addr(addr);

    /* A P2P Device has no Ethernet interface. nl80211 registers the wdev
     * after add_virtual_intf returns.
     */
    if (type == NL80211_IFTYPE_P2P_DEVICE) {
        vif = kzalloc(sizeof(*vif), GFP_KERNEL);
        if (!vif)
            return ERR_PTR(-ENOMEM);
        ether_addr_copy(vif->wdev.address, addr);
        vwifi_init_vif(vif, wiphy, type);
        return &vif->wdev;
    }

    vif = vwifi_alloc_netdev(wiphy, name, assign_type, type, addr);
    if (!vif)
        return ERR_PTR(-ENOMEM);
    err = cfg80211_register_netdevice(vif->ndev);
    if (err) {
        vwifi_mgmt_deinit(&vif->mgmt);
        free_netdev(vif->ndev);
        return ERR_PTR(err);
    }
    vif->ndev->needs_free_netdev = true;
    if (!vwifi_group_type(type)) {
        spin_lock_bh(&vif_list_lock);
        radio->primary = vif;
        spin_unlock_bh(&vif_list_lock);
    }
    return &vif->wdev;
}

/* Create the initial netdev through the same path as its replacements. */
static int vwifi_interface_add(struct wiphy *wiphy)
{
    struct vwifi_radio *radio = vwifi_get_radio(wiphy);
    struct vif_params params = {};
    enum nl80211_iftype type;
    struct wireless_dev *wdev;

    if (wiphy->interface_modes & BIT(NL80211_IFTYPE_STATION))
        type = NL80211_IFTYPE_STATION;
    else if (wiphy->interface_modes & BIT(NL80211_IFTYPE_AP))
        type = NL80211_IFTYPE_AP;
    else
        type = NL80211_IFTYPE_ADHOC;

    rtnl_lock();
    wiphy_lock(wiphy);
    radio->ready = true;
    wdev =
        vwifi_add_virtual_intf(wiphy, NDEV_NAME, NET_NAME_ENUM, type, &params);
    if (IS_ERR(wdev)) {
        radio->ready = false;
    } else {
        spin_lock_bh(&vif_list_lock);
        list_add_tail(&radio->list, &vwifi_radios);
        spin_unlock_bh(&vif_list_lock);
    }
    wiphy_unlock(wiphy);
    rtnl_unlock();
    return PTR_ERR_OR_ZERO(wdev);
}

static int vwifi_start_p2p_device(struct wiphy *wiphy,
                                  struct wireless_dev *wdev)
{
    vwifi_mgmt_start(vwifi_wdev_mgmt(wdev));
    return 0;
}

static void vwifi_stop_p2p_device(struct wiphy *wiphy,
                                  struct wireless_dev *wdev)
{
    vwifi_abort_scan(wdev_get_vwifi_vif(wdev));
    vwifi_mgmt_stop(vwifi_wdev_mgmt(wdev));
}

static int vwifi_del_virtual_intf(struct wiphy *wiphy,
                                  struct wireless_dev *wdev)
{
    struct vwifi_vif *vif = wdev_get_vwifi_vif(wdev);
    struct bss_sta_entry *entry;
    struct hlist_node *tmp;
    int bkt;

    if (READ_ONCE(vwifi_virtio_enabled))
        return -EOPNOTSUPP;

    spin_lock_bh(&vif_list_lock);
    if (vif->radio->primary == vif)
        vif->radio->primary = NULL;
    spin_unlock_bh(&vif_list_lock);

    cancel_delayed_work_sync(&vif->roam_work);
    if (!vif->ndev)
        vwifi_stop_p2p_device(wiphy, wdev);
    cfg80211_unregister_wdev(wdev);
    vwifi_mgmt_deinit(&vif->mgmt);
    cancel_work_sync(&vif->cqm_work);
    cancel_delayed_work_sync(&vif->loss_work);
    cancel_work_sync(&vif->ws_connect);
    cancel_work_sync(&vif->ws_disconnect);
    hash_for_each_safe (vif->bss_sta_table, bkt, tmp, entry, node) {
        hash_del(&entry->node);
        kfree(entry);
    }
    if (!vif->ndev)
        kfree(vif);
    return 0;
}

/* Called by kernel when user decided to change the interface type. */
static int vwifi_change_iface(struct wiphy *wiphy,
                              struct net_device *ndev,
                              enum nl80211_iftype type,
                              struct vif_params *params)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(ndev);

    if (vwifi_group_type(type) != vwifi_group_type(vif->wdev.iftype) ||
        (!vwifi_group_type(type) && type != NL80211_IFTYPE_STATION &&
         type != NL80211_IFTYPE_AP && type != NL80211_IFTYPE_ADHOC))
        return -EOPNOTSUPP;
    if (type == vif->wdev.iftype)
        return 0;

    /* cfg80211 may change roles without closing the netdev. */
    vwifi_mgmt_stop(&vif->mgmt);
    spin_lock_bh(&vif_list_lock);
    vwifi_clear_pmksas(&vif->pmksa);
    vif->wdev.iftype = type;
    spin_unlock_bh(&vif_list_lock);
    if (netif_running(ndev))
        vwifi_mgmt_start(&vif->mgmt);
    return 0;
}

static int vwifi_start_ap(struct wiphy *wiphy,
                          struct net_device *ndev,
                          struct cfg80211_ap_settings *settings)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(ndev);
    struct bss_sta_entry *sta_ent;
    int err;

    if (!settings->ssid || !settings->chandef.chan)
        return -EINVAL;

    vif->ssid_len = settings->ssid_len;
    memcpy(vif->ssid, settings->ssid, settings->ssid_len);
    err = vwifi_set_beacon(vif, &vif->beacon, &settings->beacon);
    if (err)
        return err;

    ether_addr_copy(vif->bssid, ndev->dev_addr);
    vif->privacy = settings->privacy;
    vif->ap_control_port = settings->crypto.control_port;
    vif->ap_external_auth =
        settings->flags & NL80211_AP_SETTINGS_EXTERNAL_AUTH_SUPPORT;
    vif->hidden_ssid = settings->hidden_ssid != NL80211_HIDDEN_SSID_NOT_IN_USE;
    vif->chandef = settings->chandef;
    vif->beacon_int = (settings->beacon_interval ?: 100) * 1024ULL;

    if (READ_ONCE(vwifi_virtio_enabled)) {
        sta_ent = kmalloc(sizeof(*sta_ent), GFP_KERNEL);
        if (!sta_ent)
            return -ENOMEM;
        ether_addr_copy(sta_ent->mac, ndev->dev_addr);
        hash_add(vif->bss_sta_table, &sta_ent->node,
                 vwifi_mac_to_32(sta_ent->mac));
        vif->bss_sta_table_entry_num++;
    }

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
    hrtimer_setup(&vif->beacon_timer, vwifi_beacon, CLOCK_MONOTONIC,
                  HRTIMER_MODE_ABS_SOFT);
#else
    hrtimer_init(&vif->beacon_timer, CLOCK_MONOTONIC, HRTIMER_MODE_ABS_SOFT);
    vif->beacon_timer.function = vwifi_beacon;
#endif

    spin_lock_bh(&vif_list_lock);
    vif->ap_enabled = true;
    list_add_tail(&vif->ap_list, &vif->group->ap_list);
    spin_unlock_bh(&vif_list_lock);
    netif_carrier_on(ndev);
    hrtimer_start(&vif->beacon_timer,
                  ns_to_ktime(vif->beacon_int * NSEC_PER_USEC),
                  HRTIMER_MODE_REL_SOFT);
    return 0;
}

static bool vwifi_ap_has_radio(struct vwifi_vif *ap, struct vwifi_radio *radio)
{
    struct vwifi_vif *sta;

    list_for_each_entry (sta, &ap->bss_list, bss_list)
        if (sta->radio == radio)
            return true;
    return false;
}

/* Remove a directed Probe Response before its hidden beacon. cfg80211
 * keeps the beacon linked while any responses still refer to it.
 */
static void vwifi_expire_ap(struct vwifi_vif *ap)
{
    struct vwifi_radio *sta;

    list_for_each_entry (sta, &vwifi_radios, list) {
        struct wiphy *wiphy = sta->wiphy;
        struct ieee80211_channel *channel;
        struct cfg80211_bss *bss;

        if (sta->group != ap->group || sta == ap->radio)
            continue;
        /* cfg80211_ch_switch_notify moves the associated BSS in place. */
        if (ap->csa.after && vwifi_ap_has_radio(ap, sta))
            continue;
        channel = ieee80211_get_channel(wiphy, ap->chandef.chan->center_freq);
        if (!channel)
            continue;

        bss =
            cfg80211_get_bss(wiphy, channel, ap->bssid, ap->ssid, ap->ssid_len,
                             IEEE80211_BSS_TYPE_ESS, IEEE80211_PRIVACY_ANY);
        if (bss) {
            cfg80211_unlink_bss(wiphy, bss);
            cfg80211_put_bss(wiphy, bss);
        }
        if (!ap->hidden_ssid)
            continue;

        bss = cfg80211_get_bss(wiphy, channel, ap->bssid, NULL, 0,
                               IEEE80211_BSS_TYPE_ESS, IEEE80211_PRIVACY_ANY);
        if (bss) {
            cfg80211_unlink_bss(wiphy, bss);
            cfg80211_put_bss(wiphy, bss);
        }
    }
}

static void vwifi_csa_started(struct net_device *dev,
                              struct cfg80211_chan_def *chandef,
                              u8 count,
                              bool quiet)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
    cfg80211_ch_switch_started_notify(dev, chandef, count, quiet);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0) && \
    LINUX_VERSION_CODE < KERNEL_VERSION(6, 9, 0)
    cfg80211_ch_switch_started_notify(dev, chandef, 0, count, quiet, 0);
#else
    cfg80211_ch_switch_started_notify(dev, chandef, 0, count, quiet);
#endif
}

static void vwifi_csa_finished(struct net_device *dev,
                               struct cfg80211_chan_def *chandef)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 0, 0)
    cfg80211_ch_switch_notify(dev, chandef);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0) && \
    LINUX_VERSION_CODE < KERNEL_VERSION(6, 9, 0)
    cfg80211_ch_switch_notify(dev, chandef, 0, 0);
#else
    cfg80211_ch_switch_notify(dev, chandef, 0);
#endif
}

/* Never take another radio's wiphy mutex in a cfg80211 callback. Copy
 * the target to each client using only the client's own channel pointer.
 */
static void vwifi_csa_stations(struct vwifi_vif *ap, bool finished)
{
    struct vwifi_vif *sta;

    list_for_each_entry (sta, &ap->bss_list, bss_list) {
        struct vwifi_csa *csa = &sta->csa;

        /* cfg80211 has not received the new association yet. */
        if (sta->psk && sta->psk->bss)
            continue;
        csa->chandef = ap->csa.chandef;
        csa->chandef.chan = ieee80211_get_channel(
            sta->wdev.wiphy, ap->csa.chandef.chan->center_freq);
        if (!csa->chandef.chan)
            continue;
        if (!finished) {
            csa->starting = true;
            csa->count = ap->csa.count;
            csa->block_tx = ap->csa.block_tx;
        }
        csa->finishing = finished;
        vwifi_queue_csa(sta);
    }
}

static void vwifi_csa_work(struct work_struct *work)
{
    struct vwifi_vif *vif = container_of(work, struct vwifi_vif, csa.work);
    struct vwifi_csa *csa = &vif->csa;
    struct wiphy *wiphy = vif->wdev.wiphy;
    struct cfg80211_chan_def chandef;
    bool starting, finishing, quiet;
    u8 count;

    wiphy_lock(wiphy);
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 7, 0)
    mutex_lock(&vif->wdev.mtx);
#endif
    spin_lock_bh(&vif_list_lock);
    starting = csa->starting;
    finishing = csa->finishing;
    csa->starting = csa->finishing = false;
    chandef = csa->chandef;
    count = csa->count;
    quiet = csa->block_tx;
    if (finishing && csa->after) {
        vwifi_expire_ap(vif);
        vif->chandef = chandef;
        vif->beacon = *csa->after;
        kfree(csa->after);
        csa->after = NULL;
        vwifi_csa_stations(vif, true);
    }
    spin_unlock_bh(&vif_list_lock);

    /* CONNECT is also delivered asynchronously. A station may still be
     * waiting for cfg80211 to install its current BSS.
     */
    if (vwifi_is_client(vif) &&
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
        !vif->wdev.links[0].client.current_bss)
#else
        !vif->wdev.current_bss)
#endif
        goto out;
    if (starting)
        vwifi_csa_started(vif->ndev, &chandef, count, quiet);
    if (finishing) {
        vwifi_csa_finished(vif->ndev, &chandef);
        /* Replace the cached Probe Response from the old channel too. */
        spin_lock_bh(&vif_list_lock);
        if (vif->ap)
            cfg80211_put_bss(wiphy, vwifi_report_ap(vif, vif->ap, true));
        spin_unlock_bh(&vif_list_lock);
    }
out:
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 7, 0)
    mutex_unlock(&vif->wdev.mtx);
#endif
    wiphy_unlock(wiphy);
    dev_put(vif->ndev);
}

static int vwifi_get_channel(struct wiphy *wiphy,
                             struct wireless_dev *wdev,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
                             unsigned int link_id,
#endif
                             struct cfg80211_chan_def *chandef)
{
    struct vwifi_vif *vif = wdev_get_vwifi_vif(wdev);
    int err = 0;

    spin_lock_bh(&vif_list_lock);
    if (vif->ap_enabled) {
        *chandef = vif->chandef;
    } else if (vif->ap) {
        *chandef = vif->ap->chandef;
        chandef->chan =
            ieee80211_get_channel(wiphy, chandef->chan->center_freq);
        if (!chandef->chan)
            err = -ENODATA;
    } else if (!list_empty(&vif->ibss_list)) {
        *chandef = vif->ibss_chandef;
    } else {
        err = -ENODATA;
    }
    spin_unlock_bh(&vif_list_lock);
    return err;
}

static int vwifi_channel_switch(struct wiphy *wiphy,
                                struct net_device *ndev,
                                struct cfg80211_csa_settings *settings)
{
    struct vwifi_vif *ap = ndev_get_vwifi_vif(ndev);
    struct vwifi_csa *csa = &ap->csa;
    struct vwifi_beacon *after;
    int err;

    if (!ap->ap_enabled || READ_ONCE(vwifi_virtio_enabled) ||
        settings->radar_required)
        return -EOPNOTSUPP;
    if (csa->after)
        return -EBUSY;

    /* Both templates belong to the command. Prepare the post-switch
     * beacon before publishing the countdown on the old channel.
     */
    after = kmemdup(&ap->beacon, sizeof(*after), GFP_KERNEL);
    if (!after)
        return -ENOMEM;
    err = vwifi_set_beacon(ap, after, &settings->beacon_after);
    if (err)
        goto free;

    spin_lock_bh(&vif_list_lock);
    err = vwifi_set_beacon(ap, &ap->beacon, &settings->beacon_csa);
    if (err) {
        spin_unlock_bh(&vif_list_lock);
        goto free;
    }
    csa->after = after;
    csa->chandef = settings->chandef;
    csa->count = settings->count;
    csa->block_tx = settings->block_tx;
    vwifi_csa_stations(ap, false);
    if (!csa->count) {
        csa->finishing = true;
        vwifi_queue_csa(ap);
    }
    spin_unlock_bh(&vif_list_lock);
    vwifi_csa_started(ndev, &settings->chandef, settings->count,
                      settings->block_tx);
    return 0;
free:
    kfree(after);
    return err;
}

static void vwifi_virtio_disconnect_tx(struct vwifi_vif *vif);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 19, 2)
static int vwifi_stop_ap(struct wiphy *wiphy,
                         struct net_device *ndev,
                         unsigned int link_id)
#else
static int vwifi_stop_ap(struct wiphy *wiphy, struct net_device *ndev)
#endif
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(ndev);
    struct vwifi_vif *pos, *safe;
    struct bss_sta_entry *sta_ent;
    struct hlist_node *tmp;
    int bkt;

    hrtimer_cancel(&vif->beacon_timer);
    spin_lock_bh(&vif_list_lock);
    kfree(vif->csa.after);
    vif->csa.after = NULL;
    vif->csa.finishing = false;
    vif->ap_enabled = false;
    vif->n_pmkids = 0;
    list_del_init(&vif->ap_list);
    list_for_each_entry_safe (pos, safe, &vif->pending_stations, pending_list)
        vwifi_fail_connect(pos, -1);
    vwifi_expire_ap(vif);
    list_for_each_entry_safe (pos, safe, &vif->bss_list, bss_list)
        vwifi_disconnect_sta(pos, WLAN_REASON_DEAUTH_LEAVING, false);
    vwifi_flush_frames(vif);
    spin_unlock_bh(&vif_list_lock);
    netif_carrier_off(ndev);

    if (READ_ONCE(vwifi_virtio_enabled)) {
        vwifi_virtio_disconnect_tx(vif);
        hash_for_each_safe (vif->bss_sta_table, bkt, tmp, sta_ent, node) {
            hash_del(&sta_ent->node);
            kfree(sta_ent);
        }
        vif->bss_sta_table_entry_num = 0;
    }
    return 0;
}

static int vwifi_change_beacon(struct wiphy *wiphy,
                               struct net_device *ndev,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 7, 0)
                               struct cfg80211_ap_update *info
#else
                               struct cfg80211_beacon_data *info
#endif
)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(ndev);
    int err;

    if (vif->csa.after)
        return -EBUSY;
    spin_lock_bh(&vif_list_lock);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 7, 0)
    err = vwifi_set_beacon(vif, &vif->beacon, &info->beacon);
#else
    err = vwifi_set_beacon(vif, &vif->beacon, info);
#endif
    spin_unlock_bh(&vif_list_lock);
    return err;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
static int vwifi_add_key(struct wiphy *wiphy,
                         vwifi_sta_dev *ndev,
                         int link_id,
                         u8 key_idx,
                         bool pairwise,
                         const u8 *mac_addr,
                         struct key_params *params)
#else
static int vwifi_add_key(struct wiphy *wiphy,
                         vwifi_sta_dev *ndev,
                         u8 key_idx,
                         bool pairwise,
                         const u8 *mac_addr,
                         struct key_params *params)
#endif
{
    struct vwifi_vif *vif = vwifi_sta_vif(ndev);

    if (vif->wdev.iftype == NL80211_IFTYPE_ADHOC && !pairwise && !mac_addr &&
        key_idx < ARRAY_SIZE(vif->ibss_group_ciphers))
        vif->ibss_group_ciphers[key_idx] = params->cipher;
    return 0;
}

/* OWD queries the group transmit sequence before starting an IBSS
 * handshake. No packet numbers are consumed by the simulated cipher.
 */
static int vwifi_get_key(struct wiphy *wiphy,
                         vwifi_sta_dev *dev,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
                         int link_id,
#endif
                         u8 key_idx,
                         bool pairwise,
                         const u8 *mac_addr,
                         void *cookie,
                         void (*callback)(void *, struct key_params *))
{
    struct vwifi_vif *vif = vwifi_sta_vif(dev);
    static const u8 seq[6] = {};
    struct key_params params = {.seq = seq, .seq_len = sizeof(seq)};

    /* Only IBSS tracks keys. AP users fall back to a zero RSC when
     * the driver does not support reading the group key.
     */
    if (vif->wdev.iftype != NL80211_IFTYPE_ADHOC)
        return -EOPNOTSUPP;

    if (pairwise || mac_addr ||
        key_idx >= ARRAY_SIZE(vif->ibss_group_ciphers) ||
        !vif->ibss_group_ciphers[key_idx])
        return -ENOENT;

    params.cipher = vif->ibss_group_ciphers[key_idx];
    callback(cookie, &params);
    return 0;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
static int vwifi_del_key(struct wiphy *wiphy,
                         vwifi_sta_dev *ndev,
                         int link_id,
                         u8 key_idx,
                         bool pairwise,
                         const u8 *mac_addr)
#else
static int vwifi_del_key(struct wiphy *wiphy,
                         vwifi_sta_dev *ndev,
                         u8 key_idx,
                         bool pairwise,
                         const u8 *mac_addr)
#endif
{
    struct vwifi_vif *vif = vwifi_sta_vif(ndev);

    if (vif->wdev.iftype == NL80211_IFTYPE_ADHOC && !pairwise && !mac_addr &&
        key_idx < ARRAY_SIZE(vif->ibss_group_ciphers))
        vif->ibss_group_ciphers[key_idx] = 0;
    return 0;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
static int vwifi_set_default_key(struct wiphy *wiphy,
                                 struct net_device *ndev,
                                 int link_id,
                                 u8 key_idx,
                                 bool unicast,
                                 bool multicast)
#else
static int vwifi_set_default_key(struct wiphy *wiphy,
                                 struct net_device *ndev,
                                 u8 key_idx,
                                 bool unicast,
                                 bool multicast)
#endif
{
    return 0;
}

/* cfg80211 validates IGTK ciphers and lengths before add_key. As with data
 * keys, simulate selection without retaining keys or protecting frames.
 */
static int vwifi_set_default_mgmt_key(struct wiphy *wiphy,
                                      vwifi_sta_dev *dev,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
                                      int link_id,
#endif
                                      u8 key_idx)
{
    return key_idx == 4 || key_idx == 5 ? 0 : -EINVAL;
}

/* Beacon integrity keys (BIGTK) have their own key slots. */
static int vwifi_set_default_beacon_key(struct wiphy *wiphy,
                                        vwifi_sta_dev *dev,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
                                        int link_id,
#endif
                                        u8 key_idx)
{
    return key_idx == 6 || key_idx == 7 ? 0 : -EINVAL;
}

static void vwifi_virtio_sta_entry_request(struct vwifi_vif *vif,
                                           const u8 *bssid);
static void vwifi_virtio_sta_entry_response(struct vwifi_vif *vif,
                                            enum VWIFI_STA_ENTRY_CMD cmd,
                                            const u8 *sta);

static int vwifi_change_station(struct wiphy *wiphy,
                                vwifi_sta_dev *ndev,
                                const u8 *mac,
                                struct station_parameters *params)
{
    struct vwifi_vif *vif = vwifi_sta_vif(ndev);
    struct bss_sta_entry *sta_entry;
    u32 key;

    if (!READ_ONCE(vwifi_virtio_enabled)) {
        struct vwifi_vif *sta;
        bool authorized =
            params->sta_flags_set & BIT(NL80211_STA_FLAG_AUTHORIZED);

        spin_lock_bh(&vif_list_lock);
        if (vif->wdev.iftype == NL80211_IFTYPE_ADHOC) {
            struct vwifi_ibss_peer *peer = vwifi_find_ibss_peer(vif, mac);

            if (peer &&
                (params->sta_flags_mask & BIT(NL80211_STA_FLAG_AUTHORIZED)))
                peer->authorized = authorized;
            spin_unlock_bh(&vif_list_lock);
            return peer ? 0 : -ENOENT;
        }
        sta = vwifi_lookup_sta(vif, mac);
        if (!sta && vif->ap_enabled &&
            !(wiphy->flags & WIPHY_FLAG_HAVE_AP_SME)) {
            int ret = -ENOENT;

            sta = vwifi_find_ft_sta(vif, mac);
            if (sta && sta->ft->added) {
                ret = cfg80211_check_station_change(
                    wiphy, params, CFG80211_STA_AP_CLIENT_UNASSOC);
                if (!ret)
                    vwifi_ft_sta_flags(sta, params);
            }
            spin_unlock_bh(&vif_list_lock);
            return ret;
        }
        if (sta &&
            (params->sta_flags_mask & BIT(NL80211_STA_FLAG_AUTHORIZED))) {
            if (sta == vif) {
                if (!sta->psk || (!sta->psk->bss && !sta->psk->eap))
                    sta->sta_authorized = authorized;
            } else {
                sta->ap_authorized = authorized;
                if (authorized && sta->psk)
                    vwifi_psk_authorized(sta);
            }
        }
        spin_unlock_bh(&vif_list_lock);
        return sta ? 0 : -ENOENT;
    }

    /* For now, we only care about the authorized (802.1X) event. */
    if (!(params->sta_flags_set & BIT(NL80211_STA_FLAG_AUTHORIZED)))
        return 0;

    if (is_zero_ether_addr(mac))
        return 0;

    /* For AP, we broadcast an unsolicited `VWIFI_STA_ENTRY_RESPONSE`
     * which contains the newly connected STA's MAC, so that other
     * STAs know the existent of the STA.
     */
    if (vif->wdev.iftype == NL80211_IFTYPE_AP) {
        sta_entry = kmalloc(sizeof(struct bss_sta_entry), GFP_KERNEL);
        if (!sta_entry)
            return -ENOMEM;

        memcpy(sta_entry->mac, mac, ETH_ALEN);

        mutex_lock(&vif->bss_sta_table_lock);

        /* We use a very naive method here to map 6-bytes MAC
         * into a 8-bytes integer so that we could pass it
         * into hash_add() as a key. Please optimize it.
         */
        key = vwifi_mac_to_32(mac);
        hash_add(vif->bss_sta_table, &sta_entry->node, key);
        vif->bss_sta_table_entry_num++;

        mutex_unlock(&vif->bss_sta_table_lock);

        vwifi_virtio_sta_entry_response(vif, VWIFI_STA_ENTRY_ADD, mac);
    }
    /* For STA, we send a `VWIFI_STA_ENTRY_REQUEST` for the newly
     * conncted AP to ask about the STAs in the BSS.
     */
    else if (vif->wdev.iftype == NL80211_IFTYPE_STATION) {
        if (mutex_lock_interruptible(&vif->lock))
            return -ERESTARTSYS;

        memcpy(vif->ssid, vif->req_ssid, vif->ssid_len);
        memcpy(vif->bssid, mac, ETH_ALEN);
        vif->sme_state = SME_CONNECTED;
        vif->conn_time = jiffies;

        mutex_unlock(&vif->lock);

        vwifi_virtio_sta_entry_request(vif, mac);
    }

    return 0;
}

/* NETDEV_DOWN reclaims the scan request. Stop each producer before its
 * consumer and never hold vif->lock across cancel_work_sync().
 */
static void vwifi_abort_scan(struct vwifi_vif *vif)
{
    struct cfg80211_scan_info info = {.aborted = true};

    cancel_work_sync(&vif->ws_scan);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 84)
    timer_delete_sync(&vif->scan_timeout);
    timer_delete_sync(&vif->scan_complete);
#else
    del_timer_sync(&vif->scan_timeout);
    del_timer_sync(&vif->scan_complete);
#endif
    cancel_work_sync(&vif->ws_scan_timeout);
    if (vif->scan_request) {
        vwifi_scan_stop(vif);
        cfg80211_scan_done(vif->scan_request, &info);
        vif->scan_request = NULL;
    }
}

static void vwifi_cfg_abort_scan(struct wiphy *wiphy, struct wireless_dev *wdev)
{
    vwifi_abort_scan(wdev_get_vwifi_vif(wdev));
}

static void vwifi_delete_radio(struct vwifi_radio *radio)
{
    struct wiphy *wiphy = radio->wiphy;
    struct wireless_dev *wdev, *next;

    /* As in nl80211_del_interface, close netdevs outside the wiphy lock. */
    rtnl_lock();
    radio->ready = false;
    list_for_each_entry_safe (wdev, next, &wiphy->wdev_list, list) {
        if (wdev->netdev)
            dev_close(wdev->netdev);
        wiphy_lock(wiphy);
        vwifi_del_virtual_intf(wiphy, wdev);
        wiphy_unlock(wiphy);
    }
    rtnl_unlock();
    cancel_work_sync(&radio->sae_work);

    spin_lock_bh(&vif_list_lock);
    list_del(&radio->list);
    vwifi_remove_signals(radio);
    vwifi_purge_filters(radio);
    spin_unlock_bh(&vif_list_lock);

    wiphy_unregister(wiphy);
    wiphy_free(wiphy);
}

/* Set transmit power for the virtual interface */
static int vwifi_set_tx_power(struct wiphy *wiphy,
                              struct wireless_dev *wdev,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
                              int radio_idx,
#endif
                              enum nl80211_tx_power_setting type,
                              int mbm)
{
    struct vwifi_radio *radio = vwifi_get_radio(wiphy);
    int power = MBM_TO_DBM(mbm);
    switch (type) {
    case NL80211_TX_POWER_AUTOMATIC:
        /* Use default transmit power (11 dBm) */
        radio->tx_power = 11;
        break;

    case NL80211_TX_POWER_LIMITED:
        /* Restrict power limits to a specific value (0 ~ 18 dBm) */
        if (power < 0)
            radio->tx_power = 0;
        else if (power > 18)
            radio->tx_power = 18;
        else
            radio->tx_power = power;
        break;

    case NL80211_TX_POWER_FIXED:
        /* Set power freely */
        radio->tx_power = power;
        break;

    default:
        return -EINVAL; /* Invalid parameter */
    }

    return 0;
}

/* Get transmit power from the virtual interface */
static int vwifi_get_tx_power(struct wiphy *wiphy,
                              struct wireless_dev *wdev,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
                              int radio_idx,
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
                              unsigned int link_id,
#endif
                              int *dbm)
{
    struct vwifi_radio *radio = vwifi_get_radio(wiphy);

    *dbm = radio->tx_power;
    return 0;
}

/* Make the device join a specific IBSS. */
static int vwifi_join_ibss(struct wiphy *wiphy,
                           struct net_device *ndev,
                           struct cfg80211_ibss_params *params)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(ndev);
    struct cfg80211_bss *bss;
    struct vwifi_vif *peer;
    size_t head = 2 + params->ssid_len;

    if (!params->chandef.chan ||
        params->ie_len > sizeof(vif->beacon.ies) - head)
        return -EINVAL;

    spin_lock_bh(&vif_list_lock);
    if (!list_empty(&vif->ibss_list)) {
        spin_unlock_bh(&vif_list_lock);
        return -EALREADY;
    }

    memcpy(vif->ssid, params->ssid, params->ssid_len);
    vif->ssid_len = params->ssid_len;
    vif->ibss_chandef = params->chandef;
    vif->ibss_control_port = params->control_port;
    vif->ibss_beacon_int = params->beacon_interval ?: 100;
    vif->ibss_privacy =
        params->privacy ||
        cfg80211_find_ie(WLAN_EID_RSN, params->ie, params->ie_len);
    ether_addr_copy(vif->bssid, params->bssid ?: ndev->dev_addr);
    if (!params->bssid) {
        list_for_each_entry (peer, &vif->group->ibss_list, ibss_list) {
            if (peer->ssid_len == vif->ssid_len &&
                !memcmp(peer->ssid, vif->ssid, vif->ssid_len) &&
                peer->ibss_privacy == vif->ibss_privacy &&
                peer->ibss_chandef.chan->center_freq ==
                    vif->ibss_chandef.chan->center_freq &&
                !vwifi_blocked(peer, vif)) {
                ether_addr_copy(vif->bssid, peer->bssid);
                break;
            }
        }
    }

    /* JOIN_IBSS supplies only the extra elements. cfg80211 looks up the
     * local BSS when processing the join notification.
     */
    vif->beacon.ies[0] = WLAN_EID_SSID;
    vif->beacon.ies[1] = vif->ssid_len;
    memcpy(vif->beacon.ies + 2, vif->ssid, vif->ssid_len);
    if (params->ie_len)
        memcpy(vif->beacon.ies + head, params->ie, params->ie_len);
    vif->beacon.len = head + params->ie_len;
    bss = vwifi_report_ibss(vif, vif);
    if (!bss) {
        spin_unlock_bh(&vif_list_lock);
        return -ENOMEM;
    }
    list_add_tail(&vif->ibss_list, &vif->group->ibss_list);
    spin_unlock_bh(&vif_list_lock);

    cfg80211_ibss_joined(ndev, vif->bssid, params->chandef.chan, GFP_KERNEL);
    cfg80211_put_bss(wiphy, bss);
    netif_carrier_on(ndev);
    schedule_delayed_work(&vif->ibss_work,
                          usecs_to_jiffies(vif->ibss_beacon_int * 1024));
    return 0;
}

static int vwifi_leave_ibss(struct wiphy *wiphy, struct net_device *ndev)
{
    struct vwifi_vif *vif = ndev_get_vwifi_vif(ndev);
    struct vwifi_ibss_peer *peer, *tmp;

    cancel_delayed_work_sync(&vif->ibss_work);
    spin_lock_bh(&vif_list_lock);
    list_del_init(&vif->ibss_list);
    list_for_each_entry_safe (peer, tmp, &vif->ibss_peers, list) {
        cfg80211_del_sta(vwifi_sta_device(peer->vif), ndev->dev_addr,
                         GFP_ATOMIC);
        list_del(&peer->other->list);
        list_del(&peer->list);
        kfree(peer->other);
        kfree(peer);
    }
    vif->ibss_ready = false;
    memset(vif->ibss_group_ciphers, 0, sizeof(vif->ibss_group_ciphers));
    vwifi_flush_frames(vif);
    spin_unlock_bh(&vif_list_lock);
    netif_carrier_off(ndev);
    return 0;
}

static struct cfg80211_ops vwifi_cfg_ops = {
    .add_virtual_intf = vwifi_add_virtual_intf,
    .del_virtual_intf = vwifi_del_virtual_intf,
    .start_p2p_device = vwifi_start_p2p_device,
    .stop_p2p_device = vwifi_stop_p2p_device,
    .change_virtual_intf = vwifi_change_iface,
    .scan = vwifi_scan,
    .abort_scan = vwifi_cfg_abort_scan,
    .mgmt_tx = vwifi_mgmt_tx,
    .mgmt_tx_cancel_wait = vwifi_mgmt_tx_cancel_wait,
    .update_mgmt_frame_registrations = vwifi_update_mgmt_frame_registrations,
    .remain_on_channel = vwifi_remain_on_channel,
    .cancel_remain_on_channel = vwifi_cancel_remain_on_channel,
    .set_cqm_rssi_config = vwifi_set_cqm_rssi_config,
    .set_cqm_rssi_range_config = vwifi_set_cqm_rssi_range_config,
    .connect = vwifi_connect,
    .disconnect = vwifi_disconnect,
    .update_owe_info = vwifi_update_owe_info,
    .external_auth = vwifi_external_auth,
    .set_pmksa = vwifi_set_pmksa,
    .del_pmksa = vwifi_del_pmksa,
    .flush_pmksa = vwifi_flush_pmksa,
    .set_pmk = vwifi_set_pmk,
    .del_pmk = vwifi_del_pmk,
    .get_station = vwifi_get_station,
    .dump_station = vwifi_dump_station,
    .start_ap = vwifi_start_ap,
    .stop_ap = vwifi_stop_ap,
    .change_beacon = vwifi_change_beacon,
    .get_channel = vwifi_get_channel,
    .channel_switch = vwifi_channel_switch,
    .add_key = vwifi_add_key,
    .get_key = vwifi_get_key,
    .del_key = vwifi_del_key,
    .set_default_key = vwifi_set_default_key,
    .set_default_mgmt_key = vwifi_set_default_mgmt_key,
    .set_default_beacon_key = vwifi_set_default_beacon_key,
    .add_station = vwifi_add_station,
    .change_station = vwifi_change_station,
    .del_station = vwifi_del_station,
    .set_tx_power = vwifi_set_tx_power,
    .get_tx_power = vwifi_get_tx_power,
    .join_ibss = vwifi_join_ibss,
    .leave_ibss = vwifi_leave_ibss,
};

/* Macro for defining 2GHZ channel array */
#define CHAN_2GHZ(channel, freq)   \
    {                              \
        .band = NL80211_BAND_2GHZ, \
        .hw_value = (channel),     \
        .center_freq = (freq),     \
    }

/* Macro for defining 5GHZ channel array */
#define CHAN_5GHZ(channel)                     \
    {                                          \
        .band = NL80211_BAND_5GHZ,             \
        .hw_value = (channel),                 \
        .center_freq = 5000 + (5 * (channel)), \
    }

/* Macro for defining rate table */
#define RATE_ENT(_rate, _hw_value) \
    {                              \
        .bitrate = (_rate),        \
        .hw_value = (_hw_value),   \
    }

/* Array of "supported" channels in 2GHz band. It is required for wiphy. */
static const struct ieee80211_channel vwifi_supported_channels_2ghz[] = {
    CHAN_2GHZ(1, 2412),  CHAN_2GHZ(2, 2417),  CHAN_2GHZ(3, 2422),
    CHAN_2GHZ(4, 2427),  CHAN_2GHZ(5, 2432),  CHAN_2GHZ(6, 2437),
    CHAN_2GHZ(7, 2442),  CHAN_2GHZ(8, 2447),  CHAN_2GHZ(9, 2452),
    CHAN_2GHZ(10, 2457), CHAN_2GHZ(11, 2462), CHAN_2GHZ(12, 2467),
    CHAN_2GHZ(13, 2472), CHAN_2GHZ(14, 2484),
};

/* Array of "supported" channels in 5GHz band. It is required for wiphy. */
static const struct ieee80211_channel vwifi_supported_channels_5ghz[] = {
    CHAN_5GHZ(34),  CHAN_5GHZ(36),  CHAN_5GHZ(38),  CHAN_5GHZ(40),
    CHAN_5GHZ(42),  CHAN_5GHZ(44),  CHAN_5GHZ(46),  CHAN_5GHZ(48),
    CHAN_5GHZ(52),  CHAN_5GHZ(56),  CHAN_5GHZ(60),  CHAN_5GHZ(64),
    CHAN_5GHZ(100), CHAN_5GHZ(104), CHAN_5GHZ(108), CHAN_5GHZ(112),
    CHAN_5GHZ(116), CHAN_5GHZ(120), CHAN_5GHZ(124), CHAN_5GHZ(128),
    CHAN_5GHZ(132), CHAN_5GHZ(136), CHAN_5GHZ(140), CHAN_5GHZ(144),
    CHAN_5GHZ(149), CHAN_5GHZ(153), CHAN_5GHZ(157), CHAN_5GHZ(161),
    CHAN_5GHZ(165),
};

/* Array of supported rates, required to support those next rates
 * for 2GHz and 5GHz band.
 */
static const struct ieee80211_rate vwifi_supported_rates[] = {
    RATE_ENT(10, 0x1),    RATE_ENT(20, 0x2),    RATE_ENT(55, 0x4),
    RATE_ENT(110, 0x8),   RATE_ENT(60, 0x10),   RATE_ENT(90, 0x20),
    RATE_ENT(120, 0x40),  RATE_ENT(180, 0x80),  RATE_ENT(240, 0x100),
    RATE_ENT(360, 0x200), RATE_ENT(480, 0x400), RATE_ENT(540, 0x800),
};

/* cfg80211 modifies channel and rate flags when registering a wiphy. Each
 * radio owns its copies for the entire lifetime of the wiphy.
 */
struct vwifi_bands {
    struct vwifi_radio radio;
    u32 ciphers[ARRAY_SIZE(vwifi_ciphers)];
    struct ieee80211_iface_combination combination;
    struct ieee80211_iface_limit limits[3];
    struct ieee80211_supported_band band_2ghz, band_5ghz;
    struct ieee80211_channel
        channels_2ghz[ARRAY_SIZE(vwifi_supported_channels_2ghz)];
    struct ieee80211_channel
        channels_5ghz[ARRAY_SIZE(vwifi_supported_channels_5ghz)];
    struct ieee80211_rate rates_2ghz[ARRAY_SIZE(vwifi_supported_rates)];
    struct ieee80211_rate rates_5ghz[ARRAY_SIZE(vwifi_supported_rates) - 4];
};

static struct vwifi_radio *vwifi_get_radio(struct wiphy *wiphy)
{
    struct vwifi_bands *bands = wiphy_priv(wiphy);

    return &bands->radio;
}

/* Use two spatial streams for HT and VHT. Scan clients use the advertised
 * MCS sets to estimate throughput when ranking candidate access points.
 */
static const struct ieee80211_sta_ht_cap vwifi_ht_cap = {
    .ht_supported = true,
    .cap = IEEE80211_HT_CAP_SUP_WIDTH_20_40 | IEEE80211_HT_CAP_SGI_20 |
           IEEE80211_HT_CAP_SGI_40,
    .ampdu_factor = IEEE80211_HT_MAX_AMPDU_64K,
    .mcs =
        {
            .rx_mask = {0xff, 0xff},
            .tx_params = IEEE80211_HT_MCS_TX_DEFINED,
        },
};

static const struct ieee80211_sta_vht_cap vwifi_vht_cap = {
    .vht_supported = true,
    .cap = IEEE80211_VHT_CAP_SHORT_GI_80,
    .vht_mcs =
        {
            /* MCS 0-9 for NSS 1-2, NSS 3-8 unsupported. */
            .rx_mcs_map = cpu_to_le16(0xfffa),
            .tx_mcs_map = cpu_to_le16(0xfffa),
        },
};

static int __net_init vwifi_net_init(struct net *net)
{
    struct vwifi_group *group = vwifi_group(net);

    INIT_LIST_HEAD(&group->mgmt);
    init_waitqueue_head(&group->sae_wait);
    INIT_LIST_HEAD(&group->ap_list);
    INIT_LIST_HEAD(&group->ibss_list);
    INIT_LIST_HEAD(&group->signals);
    INIT_LIST_HEAD(&group->filters);
    INIT_LIST_HEAD(&group->mgmt_filters);
    INIT_LIST_HEAD(&group->frames);
    timer_setup(&group->delivery_timer, vwifi_deliver_frames, 0);
    return 0;
}

static void __net_exit vwifi_net_exit(struct net *net)
{
    struct vwifi_group *group = vwifi_group(net);
    struct vwifi_radio *radio, *tmp;

    /* Run before cfg80211 returns any visiting wiphys to init_net.
     * The control mutex excludes all writers to vwifi_radios. Deletion
     * takes vif_list_lock to unlink each radio and purge queued frames,
     * so packet delivery and timers cannot retain a freed vif.
     */
    mutex_lock(&vwifi_control_lock);
    list_for_each_entry_safe (radio, tmp, &vwifi_radios, list) {
        if (radio->group == group)
            vwifi_delete_radio(radio);
    }
    mutex_unlock(&vwifi_control_lock);
    vwifi_filters_exit(group);
}

static struct pernet_operations vwifi_net_ops = {
    .id = &vwifi_net_id,
    .size = sizeof(struct vwifi_group),
    .init = vwifi_net_init,
    .exit = vwifi_net_exit,
};

/* Radio creation and deletion are serialized by vwifi_control_lock once
 * the control file is published. vif_list_lock protects readers in softirq.
 */
static struct vwifi_radio *vwifi_find_radio(struct vwifi_group *group,
                                            const char *name)
{
    struct vwifi_radio *radio, *found = NULL;

    /* The control mutex stabilizes the list, RTNL excludes wiphy renames. */
    rtnl_lock();
    list_for_each_entry (radio, &vwifi_radios, list) {
        if (group && radio->group != group)
            continue;
        if (!strcmp(wiphy_name(radio->wiphy), name)) {
            found = radio;
            break;
        }
    }
    rtnl_unlock();
    return found;
}

static int vwifi_del_radio(struct vwifi_group *group, const char *name)
{
    struct vwifi_radio *radio;

    radio = vwifi_find_radio(group, name);
    if (!radio)
        return -ENODEV;

    vwifi_delete_radio(radio);
    return 0;
}

/* Parse options before registration. The default interface still needs
 * a usable type even if additional wdev-only modes are advertised.
 */
static int vwifi_set_capabilities(struct wiphy *wiphy, int argc, char **argv)
{
    struct vwifi_bands *bands = wiphy_priv(wiphy);
    char *iftypes = NULL, *ciphers = NULL, *features = NULL, *name;
    unsigned long disabled = 0;
    unsigned int i;

    while (argc--) {
        char *list = *argv++;
        char *key = strsep(&list, "=");

        if (!list)
            return -EINVAL;
        if (!iftypes && !strcmp(key, "iftype_disable"))
            iftypes = list;
        else if (!ciphers && !strcmp(key, "cipher_disable"))
            ciphers = list;
        else if (!features && !strcmp(key, "features"))
            features = list;
        else
            return -EINVAL;
    }

    while ((name = strsep(&features, ","))) {
        if (!strcmp(name, "fw_roam"))
            wiphy->flags |= WIPHY_FLAG_SUPPORTS_FW_ROAM;
        else if (!strcmp(name, "unprot_mlme"))
            bands->radio.unprot_mlme = true;
        else if (!strcmp(name, "pkt_loss"))
            bands->radio.pkt_loss = true;
        else if (!strcmp(name, "home_rx"))
            bands->radio.home_rx = true;
        else if (!strcmp(name, "sae_offload"))
            wiphy_ext_feature_set(wiphy, NL80211_EXT_FEATURE_SAE_OFFLOAD);
        else if (!strcmp(name, "psk_offload"))
            wiphy_ext_feature_set(wiphy,
                                  NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_PSK);
        else if (!strcmp(name, "1x_offload"))
            wiphy_ext_feature_set(wiphy,
                                  NL80211_EXT_FEATURE_4WAY_HANDSHAKE_STA_1X);
        else if (!strcmp(name, "ap_mlme")) {
            wiphy->flags &= ~WIPHY_FLAG_HAVE_AP_SME;
            wiphy->flags |= WIPHY_FLAG_REPORTS_OBSS;
            wiphy->features |= NL80211_FEATURE_FULL_AP_CLIENT_STATE;
        } else
            return -EINVAL;
    }

    while ((name = strsep(&iftypes, ","))) {
        for (i = 0; i < ARRAY_SIZE(vwifi_iftype_names); i++)
            if (vwifi_iftype_names[i] && !strcmp(name, vwifi_iftype_names[i]))
                break;
        if (i == ARRAY_SIZE(vwifi_iftype_names))
            return -EINVAL;
        wiphy->interface_modes &= ~BIT(i);
    }
    if (!(wiphy->interface_modes &
          (BIT(NL80211_IFTYPE_STATION) | BIT(NL80211_IFTYPE_AP) |
           BIT(NL80211_IFTYPE_ADHOC))))
        return -EINVAL;

    while ((name = strsep(&ciphers, ","))) {
        for (i = 0; i < ARRAY_SIZE(vwifi_ciphers); i++)
            if (!strcmp(name, vwifi_ciphers[i].name))
                break;
        if (i == ARRAY_SIZE(vwifi_ciphers))
            return -EINVAL;
        disabled |= BIT(i);
    }

    /* Advertise one independent group interface alongside the station
     * and the management-only discovery device.
     */
    if ((wiphy->interface_modes & BIT(NL80211_IFTYPE_STATION)) &&
        (wiphy->interface_modes & BIT(NL80211_IFTYPE_P2P_DEVICE)) &&
        (wiphy->interface_modes &
         (BIT(NL80211_IFTYPE_P2P_CLIENT) | BIT(NL80211_IFTYPE_P2P_GO)))) {
        bands->limits[0].types = BIT(NL80211_IFTYPE_STATION);
        bands->limits[1].types = BIT(NL80211_IFTYPE_P2P_DEVICE);
        bands->limits[2].types =
            wiphy->interface_modes &
            (BIT(NL80211_IFTYPE_P2P_CLIENT) | BIT(NL80211_IFTYPE_P2P_GO));
        for (i = 0; i < ARRAY_SIZE(bands->limits); i++)
            bands->limits[i].max = 1;
        bands->combination.limits = bands->limits;
        bands->combination.n_limits = ARRAY_SIZE(bands->limits);
        bands->combination.max_interfaces = ARRAY_SIZE(bands->limits);
        bands->combination.num_different_channels = 1;
        wiphy->iface_combinations = &bands->combination;
        wiphy->n_iface_combinations = 1;
    }
    wiphy->features |= NL80211_FEATURE_MAC_ON_CREATE | NL80211_FEATURE_SAE;
    if ((wiphy->interface_modes & BIT(NL80211_IFTYPE_STATION)) &&
        !wiphy_ext_feature_isset(wiphy, NL80211_EXT_FEATURE_SAE_OFFLOAD))
        wiphy->max_num_pmkids = VWIFI_MAX_PMKIDS;
    if ((wiphy->flags & WIPHY_FLAG_HAVE_AP_SME) &&
        (wiphy->interface_modes &
         (BIT(NL80211_IFTYPE_AP) | BIT(NL80211_IFTYPE_P2P_GO))))
        wiphy_ext_feature_set(wiphy, NL80211_EXT_FEATURE_AP_PMKSA_CACHING);

    wiphy->cipher_suites = bands->ciphers;
    for (i = 0; i < ARRAY_SIZE(vwifi_ciphers); i++) {
        if (disabled & BIT(i))
            continue;
        bands->ciphers[wiphy->n_cipher_suites++] = vwifi_ciphers[i].suite;
        if (vwifi_ciphers[i].management)
            wiphy_ext_feature_set(wiphy, NL80211_EXT_FEATURE_BEACON_PROTECTION);
    }
    return 0;
}

static int vwifi_add_radio(struct net *net,
                           const char *name,
                           const u8 *addr,
                           int argc,
                           char **argv)
{
    struct vwifi_group *group = vwifi_group(net);
    struct vwifi_bands *bands;
    struct vwifi_radio *radio;
    struct wiphy *wiphy;
    int err;

    if (vwifi_virtio_enabled)
        return -EOPNOTSUPP;
    if (!*name || strlen(name) > NL80211_WIPHY_NAME_MAXLEN ||
        strchr(name, '/') || !is_valid_ether_addr(addr))
        return -EINVAL;

    if (vwifi_find_radio(NULL, name))
        return -EEXIST;
    list_for_each_entry (radio, &vwifi_radios, list) {
        if (radio->group == group &&
            ether_addr_equal(radio->wiphy->perm_addr, addr))
            return -EEXIST;
    }

    wiphy = wiphy_new_nm(&vwifi_cfg_ops, sizeof(*bands), name);
    if (!wiphy)
        return -ENOMEM;

    set_wiphy_dev(wiphy, &vwifi_parent->dev);
    wiphy_net_set(wiphy, net);
    radio = vwifi_get_radio(wiphy);
    radio->group = group;
    radio->wiphy = wiphy;
    INIT_WORK(&radio->sae_work, vwifi_sae_work);
    ether_addr_copy(wiphy->perm_addr, addr);
    wiphy->interface_modes =
        BIT(NL80211_IFTYPE_STATION) | BIT(NL80211_IFTYPE_AP) |
        BIT(NL80211_IFTYPE_ADHOC) | BIT(NL80211_IFTYPE_P2P_DEVICE) |
        BIT(NL80211_IFTYPE_P2P_CLIENT) | BIT(NL80211_IFTYPE_P2P_GO);
    bands = wiphy_priv(wiphy);
    memcpy(bands->channels_2ghz, vwifi_supported_channels_2ghz,
           sizeof(bands->channels_2ghz));
    memcpy(bands->channels_5ghz, vwifi_supported_channels_5ghz,
           sizeof(bands->channels_5ghz));
    memcpy(bands->rates_2ghz, vwifi_supported_rates, sizeof(bands->rates_2ghz));
    /* The first four rates are CCK, only available on 2.4 GHz. */
    memcpy(bands->rates_5ghz, vwifi_supported_rates + 4,
           sizeof(bands->rates_5ghz));
    bands->band_2ghz.ht_cap = vwifi_ht_cap;
    bands->band_2ghz.ht_cap.cap |= IEEE80211_HT_CAP_DSSSCCK40;
    bands->band_5ghz.ht_cap = vwifi_ht_cap;
    bands->band_5ghz.vht_cap = vwifi_vht_cap;
    bands->band_2ghz.channels = bands->channels_2ghz;
    bands->band_2ghz.n_channels = ARRAY_SIZE(bands->channels_2ghz);
    bands->band_2ghz.bitrates = bands->rates_2ghz;
    bands->band_2ghz.n_bitrates = ARRAY_SIZE(bands->rates_2ghz);
    bands->band_5ghz.channels = bands->channels_5ghz;
    bands->band_5ghz.n_channels = ARRAY_SIZE(bands->channels_5ghz);
    bands->band_5ghz.bitrates = bands->rates_5ghz;
    bands->band_5ghz.n_bitrates = ARRAY_SIZE(bands->rates_5ghz);
    wiphy->bands[NL80211_BAND_2GHZ] = &bands->band_2ghz;
    wiphy->bands[NL80211_BAND_5GHZ] = &bands->band_5ghz;

    wiphy->mgmt_stypes = vwifi_mgmt_stypes;
    wiphy->max_remain_on_channel_duration = 5000;
    wiphy->flags |= WIPHY_FLAG_HAS_REMAIN_ON_CHANNEL | WIPHY_FLAG_OFFCHAN_TX;
    wiphy_ext_feature_set(wiphy, NL80211_EXT_FEATURE_MULTICAST_REGISTRATIONS);
    wiphy->features |= NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR;
    wiphy->max_scan_ssids = MAX_PROBED_SSIDS;
    wiphy->max_scan_ie_len = IE_MAX_LEN;
    wiphy->signal_type = CFG80211_SIGNAL_TYPE_MBM;
    wiphy->flags |= WIPHY_FLAG_NETNS_OK | WIPHY_FLAG_HAVE_AP_SME;
    wiphy->flags |= WIPHY_FLAG_HAS_CHANNEL_SWITCH;
    wiphy->max_num_csa_counters = 2;
    wiphy->flags |= WIPHY_FLAG_AP_PROBE_RESP_OFFLOAD;
    wiphy->probe_resp_offload = NL80211_PROBE_RESP_OFFLOAD_SUPPORT_WPS |
                                NL80211_PROBE_RESP_OFFLOAD_SUPPORT_WPS2;
    /* Only the station=N radios have no control command. */
    if (!argv && fw_roam)
        wiphy->flags |= WIPHY_FLAG_SUPPORTS_FW_ROAM;
    wiphy_ext_feature_set(wiphy, NL80211_EXT_FEATURE_CQM_RSSI_LIST);
    /* cfg80211 allows pairwise slots 0 and 1 and routes SET_TX through
     * add_key. Both operations use the same simulated key installation.
     */
    wiphy_ext_feature_set(wiphy, NL80211_EXT_FEATURE_EXT_KEY_ID);
    wiphy_ext_feature_set(wiphy, NL80211_EXT_FEATURE_CAN_REPLACE_PTK0);
    wiphy_ext_feature_set(wiphy, NL80211_EXT_FEATURE_RRM);

    err = vwifi_set_capabilities(wiphy, argc, argv);
    if (err)
        goto free_wiphy;
    if (wiphy->interface_modes & BIT(NL80211_IFTYPE_AP))
        wiphy->features |= NL80211_FEATURE_AP_SCAN;
    if (wiphy->interface_modes & BIT(NL80211_IFTYPE_ADHOC)) {
        wiphy->features |= NL80211_FEATURE_HT_IBSS;
        wiphy->flags |= WIPHY_FLAG_IBSS_RSN;
    }
    err = wiphy_register(wiphy);
    if (err)
        goto free_wiphy;

    /* cfg80211 can silently fall back to a generated phyN name. */
    rtnl_lock();
    err = strcmp(wiphy_name(wiphy), name) ? -EINVAL : 0;
    rtnl_unlock();
    if (!err)
        err = vwifi_interface_add(wiphy);
    if (!err)
        return 0;

    wiphy_unregister(wiphy);
free_wiphy:
    wiphy_free(wiphy);
    return err;
}

static void vwifi_virtio_scan_complete(struct timer_list *t)
{
    struct vwifi_vif *vif = container_of(t, struct vwifi_vif, scan_complete);
    struct cfg80211_scan_info info = {
        .aborted = false,
    };

    if (mutex_lock_interruptible(&vif->lock))
        return;

    vwifi_scan_stop(vif);
    cfg80211_scan_done(vif->scan_request, &info);

    vif->scan_request = NULL;

    mutex_unlock(&vif->lock);
}

static void vwifi_virtio_scan_request(struct vwifi_vif *vif)
{
    struct sk_buff *skb;
    struct ethhdr *eth;
    struct vwifi_virtio_header *vvh;
    struct vwifi_virtio_scan_req *scan_req;
    int len = ETH_HLEN + VWIFI_VIRTIO_HEADER_TYPE_BYTE +
              sizeof(struct vwifi_virtio_scan_req);
    bool wildcard_ssid = false;

    if (!vif->scan_request)
        return;

    skb = dev_alloc_skb(len);
    if (!skb)
        return;

    skb_put(skb, len);

    eth = (struct ethhdr *) skb->data;
    eth_broadcast_addr(eth->h_dest);
    ether_addr_copy(eth->h_source, vif->scan_addr);

    /* We treat our management frame as 802.3 type, so we put length here */
    eth->h_proto = htons(len);

    vvh = (struct vwifi_virtio_header *) (eth + 1);
    vvh->type = cpu_to_le16(VWIFI_SCAN_REQUEST);

    scan_req = (struct vwifi_virtio_scan_req *) ((u8 *) vvh +
                                                 VWIFI_VIRTIO_HEADER_TYPE_BYTE);

    if (!vif->scan_request->n_ssids || !vif->scan_request->ssids[0].ssid_len)
        wildcard_ssid = true;

    if (wildcard_ssid)
        scan_req->ssid_len = 0;
    else {
        scan_req->ssid_len = cpu_to_le32(vif->scan_request->ssids[0].ssid_len);
        memcpy(scan_req->ssid, vif->scan_request->ssids[0].ssid,
               vif->scan_request->ssids[0].ssid_len);
    }

    vwifi_virtio_tx(vif, skb);

    mod_timer(&vif->scan_timeout, jiffies + msecs_to_jiffies(2000));
}

static void vwifi_virtio_connect_request(struct vwifi_vif *vif)
{
    struct sk_buff *skb;
    struct ethhdr *eth;
    struct vwifi_virtio_header *vvh;
    struct vwifi_virtio_conn_req *conn_req;
    int len = ETH_HLEN + VWIFI_VIRTIO_HEADER_TYPE_BYTE +
              sizeof(struct vwifi_virtio_conn_req);

    skb = dev_alloc_skb(len);
    if (!skb)
        return;

    skb_put(skb, len);

    eth = (struct ethhdr *) skb->data;
    memcpy(eth->h_dest, vif->req_bssid, ETH_ALEN);
    memcpy(eth->h_source, vif->ndev->dev_addr, ETH_ALEN);

    /* We treat our management frame as 802.3 type, so we put length here */
    eth->h_proto = htons(len);

    vvh = (struct vwifi_virtio_header *) (eth + 1);
    vvh->type = cpu_to_le16(VWIFI_CONNECT_REQUEST);

    conn_req = (struct vwifi_virtio_conn_req *) ((u8 *) vvh +
                                                 VWIFI_VIRTIO_HEADER_TYPE_BYTE);
    memcpy(conn_req->bssid, vif->req_bssid, ETH_ALEN);
    conn_req->ssid_len = cpu_to_le32(vif->ssid_len);
    memcpy(conn_req->ssid, vif->req_ssid, vif->ssid_len);

    vwifi_virtio_tx(vif, skb);
}

static void vwifi_virtio_disconnect_tx(struct vwifi_vif *vif);

static void vwifi_virtio_disconnect(struct vwifi_vif *vif)
{
    vwifi_virtio_disconnect_tx(vif);

    cfg80211_disconnected(vif->ndev, vif->disconnect_reason_code, NULL, 0, true,
                          GFP_KERNEL);

    if (mutex_lock_interruptible(&vif->lock))
        return;

    vif->disconnect_reason_code = 0;
    vif->sme_state = SME_DISCONNECTED;
    memset(vif->bssid, 0, ETH_ALEN);

    mutex_unlock(&vif->lock);
}

static void vwifi_virtio_disconnect_tx(struct vwifi_vif *vif)
{
    struct sk_buff *skb;
    struct ethhdr *eth;
    struct vwifi_virtio_header *vvh;
    struct vwifi_virtio_disconn *disconn;
    int len = ETH_HLEN + VWIFI_VIRTIO_HEADER_TYPE_BYTE +
              sizeof(struct vwifi_virtio_disconn);

    skb = dev_alloc_skb(len);
    if (!skb)
        return;

    skb_put(skb, len);

    eth = (struct ethhdr *) skb->data;
    memcpy(eth->h_source, vif->ndev->dev_addr, ETH_ALEN);

    if (vif->wdev.iftype == NL80211_IFTYPE_STATION)
        memcpy(eth->h_dest, vif->bssid, ETH_ALEN);
    /* right now AP only sent disconnect frame when cfg80211->stop_ap() */
    else if (vif->wdev.iftype == NL80211_IFTYPE_AP)
        eth_broadcast_addr(eth->h_dest);
    else
        return;

    /* We treat our management frame as 802.3 type, so we put length here */
    eth->h_proto = htons(len);

    vvh = (struct vwifi_virtio_header *) (eth + 1);
    vvh->type = cpu_to_le16(VWIFI_DISCONNECT);

    disconn = (struct vwifi_virtio_disconn *) ((u8 *) vvh +
                                               VWIFI_VIRTIO_HEADER_TYPE_BYTE);
    memcpy(disconn->bssid, vif->bssid, ETH_ALEN);
    disconn->reason_code = cpu_to_le16(vif->disconnect_reason_code);

    vwifi_virtio_tx(vif, skb);
}

static void vwifi_virtio_sta_entry_request(struct vwifi_vif *vif,
                                           const u8 *bssid)
{
    struct sk_buff *skb;
    struct ethhdr *eth;
    struct vwifi_virtio_header *vvh;
    int len = ETH_HLEN + VWIFI_VIRTIO_HEADER_TYPE_BYTE;

    if (vif->wdev.iftype != NL80211_IFTYPE_STATION)
        return;

    skb = dev_alloc_skb(len);
    if (!skb)
        return;

    skb_put(skb, len);

    eth = (struct ethhdr *) skb->data;
    memcpy(eth->h_dest, bssid, ETH_ALEN);
    memcpy(eth->h_source, vif->ndev->dev_addr, ETH_ALEN);

    /* We treat our management frame as 802.3 type, so we put length here */
    eth->h_proto = htons(len);

    vvh = (struct vwifi_virtio_header *) (eth + 1);
    vvh->type = cpu_to_le16(VWIFI_STA_ENTRY_REQUEST);

    vwifi_virtio_tx(vif, skb);
}


static void vwifi_virtio_sta_entry_response(struct vwifi_vif *vif,
                                            enum VWIFI_STA_ENTRY_CMD cmd,
                                            const u8 *sta)
{
    struct sk_buff *skb;
    struct ethhdr *eth;
    struct vwifi_virtio_header *vvh;
    struct vwifi_virtio_sta_entry_resp *sta_ent_resp;
    struct bss_sta_entry *sta_ent;
    int len = ETH_HLEN + VWIFI_VIRTIO_HEADER_TYPE_BYTE +
              sizeof(struct vwifi_virtio_sta_entry_resp);
    u32 bkt;
    u8 *map_p;

    if (vif->wdev.iftype != NL80211_IFTYPE_AP)
        return;

    if (cmd == VWIFI_STA_ENTRY_ADD || cmd == VWIFI_STA_ENTRY_DEL)
        len += ETH_ALEN;
    else if (cmd == VWIFI_STA_ENTRY_ADD_ALL)
        len += vif->bss_sta_table_entry_num * ETH_ALEN;
    else
        return;

    /* Fix me. We should fragment the frame if the size of the
     * VWIFI_STA_ENTRY_RESPONSE frame exceeds the maximum Ethernet
     * frame length.
     */
    if (len > ETH_FRAME_LEN) {
        pr_info("%s: length %d exceeds ETH_FRAME_LEN, ignore.\n", __func__,
                len);
        return;
    }

    skb = dev_alloc_skb(len);
    if (!skb)
        return;

    skb_put(skb, len);

    eth = (struct ethhdr *) skb->data;
    memcpy(eth->h_source, vif->ndev->dev_addr, ETH_ALEN);

    if (cmd == VWIFI_STA_ENTRY_ADD || cmd == VWIFI_STA_ENTRY_DEL)
        eth_broadcast_addr(eth->h_dest);
    else if (cmd == VWIFI_STA_ENTRY_ADD_ALL)
        memcpy(eth->h_dest, sta, ETH_ALEN);
    else
        goto out_free_skb;

    /* We treat our management frame as 802.3 type, so we put length here */
    eth->h_proto = htons(len);

    vvh = (struct vwifi_virtio_header *) (eth + 1);
    vvh->type = cpu_to_le16(VWIFI_STA_ENTRY_RESPONSE);

    sta_ent_resp =
        (struct vwifi_virtio_sta_entry_resp *) ((u8 *) vvh +
                                                VWIFI_VIRTIO_HEADER_TYPE_BYTE);
    memcpy(sta_ent_resp->bssid, vif->ndev->dev_addr, ETH_ALEN);
    sta_ent_resp->cmd = cpu_to_le16(cmd);

    if (cmd == VWIFI_STA_ENTRY_ADD || cmd == VWIFI_STA_ENTRY_DEL) {
        sta_ent_resp->count = cpu_to_le32(1);
        memcpy(sta_ent_resp->macs, sta, ETH_ALEN);
    } else if (cmd == VWIFI_STA_ENTRY_ADD_ALL) {
        sta_ent_resp->count = cpu_to_le32(vif->bss_sta_table_entry_num);

        mutex_lock(&vif->bss_sta_table_lock);

        map_p = sta_ent_resp->macs;
        hash_for_each (vif->bss_sta_table, bkt, sta_ent, node) {
            memcpy(map_p, sta_ent->mac, ETH_ALEN);
            map_p += ETH_ALEN;
        }

        mutex_unlock(&vif->bss_sta_table_lock);
    } else
        goto out_free_skb;

    vwifi_virtio_tx(vif, skb);

    return;

out_free_skb:
    dev_kfree_skb(skb);
}

static void vwifi_virtio_mgmt_rx_sta_entry_response(
    struct vwifi_vif *vif,
    const u8 *src,
    struct vwifi_virtio_sta_entry_resp *sta_ent_resp)
{
    struct bss_sta_entry *sta_ent;
    int i;
    u32 key;
    u16 cmd = le16_to_cpu(sta_ent_resp->cmd);
    u8 *mac_p;

    if (vif->wdev.iftype != NL80211_IFTYPE_STATION)
        return;

    if (!ether_addr_equal(sta_ent_resp->bssid, vif->bssid))
        return;

    mutex_lock(&vif->bss_sta_table_lock);

    mac_p = sta_ent_resp->macs;
    for (i = 0; i < le32_to_cpu(sta_ent_resp->count); i++) {
        if (ether_addr_equal(mac_p, vif->ndev->dev_addr)) {
            mac_p += ETH_ALEN;
            continue;
        }

        if (cmd == VWIFI_STA_ENTRY_ADD || cmd == VWIFI_STA_ENTRY_ADD_ALL) {
            sta_ent = kmalloc(sizeof(struct bss_sta_entry), GFP_KERNEL);
            if (!sta_ent)
                goto out_unlock;

            memcpy(sta_ent->mac, mac_p, ETH_ALEN);
            key = vwifi_mac_to_32(sta_ent->mac);
            hash_add(vif->bss_sta_table, &sta_ent->node, key);
            vif->bss_sta_table_entry_num++;
        } else if (cmd == VWIFI_STA_ENTRY_DEL) {
            key = vwifi_mac_to_32(mac_p);
            hash_for_each_possible (vif->bss_sta_table, sta_ent, node, key) {
                if (ether_addr_equal(sta_ent->mac, mac_p)) {
                    hlist_del_init(&sta_ent->node);
                    kfree(sta_ent);
                    vif->bss_sta_table_entry_num--;
                    break;
                }
            }
        } else
            goto out_unlock;

        mac_p += ETH_ALEN;

        if (unlikely((unsigned long) mac_p -
                         ((unsigned long) sta_ent_resp -
                          VWIFI_VIRTIO_HEADER_TYPE_BYTE - ETH_HLEN) >
                     ETH_FRAME_LEN))
            goto out_unlock;
    }
out_unlock:
    mutex_unlock(&vif->bss_sta_table_lock);
}

static void vwifi_virtio_mgmt_rx_sta_entry_request(struct vwifi_vif *vif,
                                                   const u8 *src)
{
    if (vif->wdev.iftype != NL80211_IFTYPE_AP)
        return;

    vwifi_virtio_sta_entry_response(vif, VWIFI_STA_ENTRY_ADD_ALL, src);
}

static void vwifi_virtio_mgmt_rx_disconnect(
    struct vwifi_vif *vif,
    const u8 *src,
    struct vwifi_virtio_disconn *disconn)
{
    struct bss_sta_entry *tmp;
    u32 key;

    if (vif->wdev.iftype == NL80211_IFTYPE_STATION) {
        cfg80211_disconnected(vif->ndev, vif->disconnect_reason_code, NULL, 0,
                              true, GFP_KERNEL);

        if (mutex_lock_interruptible(&vif->lock))
            return;

        vif->disconnect_reason_code = 0;
        vif->sme_state = SME_DISCONNECTED;
        memset(vif->bssid, 0, ETH_ALEN);

        mutex_unlock(&vif->lock);
    } else if (vif->wdev.iftype == NL80211_IFTYPE_AP) {
        cfg80211_del_sta(vwifi_sta_device(vif), src, GFP_KERNEL);

        mutex_lock(&vif->bss_sta_table_lock);

        key = vwifi_mac_to_32(src);
        hash_for_each_possible (vif->bss_sta_table, tmp, node, key) {
            if (ether_addr_equal(tmp->mac, src)) {
                hlist_del_init(&tmp->node);
                kfree(tmp);
                break;
            }
        }

        mutex_unlock(&vif->bss_sta_table_lock);

        vwifi_virtio_sta_entry_response(vif, VWIFI_STA_ENTRY_DEL, src);
    }
}

static void vwifi_virtio_mgmt_rx_connect_response(
    struct vwifi_vif *vif,
    const u8 *src,
    struct vwifi_virtio_conn_resp *conn_resp)
{
    if (vif->wdev.iftype != NL80211_IFTYPE_STATION)
        return;

    cfg80211_connect_result(vif->ndev, vif->req_bssid, NULL, 0, NULL, 0,
                            le16_to_cpu(conn_resp->status_code), GFP_KERNEL);

    if (!(le16_to_cpu(conn_resp->capab_info) & WLAN_CAPABILITY_PRIVACY)) {
        if (mutex_lock_interruptible(&vif->lock))
            return;

        memcpy(vif->ssid, vif->req_ssid, vif->ssid_len);
        memcpy(vif->bssid, vif->req_bssid, ETH_ALEN);
        vif->sme_state = SME_CONNECTED;
        vif->conn_time = jiffies;

        mutex_unlock(&vif->lock);

        vwifi_virtio_sta_entry_request(vif, vif->bssid);
    }
    /* Otherwise we defer the AP info's update to cfg80211_ops->change_station()
     */
}

static void vwifi_virtio_mgmt_rx_connect_request(
    struct vwifi_vif *vif,
    const u8 *src,
    struct vwifi_virtio_conn_req *conn_req)
{
    struct sk_buff *skb;
    struct ethhdr *eth;
    struct vwifi_virtio_header *vvh;
    struct vwifi_virtio_conn_resp *conn_resp;
    struct bss_sta_entry *sta_ent;
    struct station_info *sinfo;
    int len = ETH_HLEN + VWIFI_VIRTIO_HEADER_TYPE_BYTE +
              sizeof(struct vwifi_virtio_conn_resp);
    u32 key;

    if (vif->wdev.iftype != NL80211_IFTYPE_AP)
        return;

    if (!ether_addr_equal(vif->ndev->dev_addr, conn_req->bssid) ||
        vif->ssid_len != le32_to_cpu(conn_req->ssid_len) ||
        memcmp(vif->ssid, conn_req->ssid, vif->ssid_len))
        return;

    /* Ignore the STA which has been connected */
    key = vwifi_mac_to_32(src);
    hash_for_each_possible (vif->bss_sta_table, sta_ent, node, key)
        if (ether_addr_equal(sta_ent->mac, src))
            return;

    sinfo = kzalloc(sizeof(struct station_info), GFP_KERNEL);
    if (!sinfo)
        return;

    skb = dev_alloc_skb(len);
    if (!skb)
        goto out_free_sinfo;

    skb_put(skb, len);

    eth = (struct ethhdr *) skb->data;
    memcpy(eth->h_dest, src, ETH_ALEN);
    memcpy(eth->h_source, vif->ndev->dev_addr, ETH_ALEN);

    /* We treat our management frame as 802.3 type, so we put length here */
    eth->h_proto = htons(len);

    vvh = (struct vwifi_virtio_header *) (eth + 1);
    vvh->type = cpu_to_le16(VWIFI_CONNECT_RESPONSE);

    conn_resp =
        (struct vwifi_virtio_conn_resp *) ((u8 *) vvh +
                                           VWIFI_VIRTIO_HEADER_TYPE_BYTE);
    conn_resp->status_code = cpu_to_le16(WLAN_STATUS_SUCCESS);
    conn_resp->capab_info = cpu_to_le16(WLAN_CAPABILITY_ESS);
    conn_resp->capab_info |=
        vif->privacy ? cpu_to_le16(WLAN_CAPABILITY_PRIVACY) : 0;

    vwifi_virtio_tx(vif, skb);

    if (!vif->privacy) {
        sta_ent = kmalloc(sizeof(struct bss_sta_entry), GFP_KERNEL);
        if (!sta_ent)
            goto out_free_sinfo;

        memcpy(sta_ent->mac, src, ETH_ALEN);

        mutex_lock(&vif->bss_sta_table_lock);

        hash_add(vif->bss_sta_table, &sta_ent->node, key);
        vif->bss_sta_table_entry_num++;

        mutex_unlock(&vif->bss_sta_table_lock);

        vwifi_virtio_sta_entry_response(vif, VWIFI_STA_ENTRY_ADD, src);
    }

    /* It is safe that we fake the association request IEs
     * by beacon IEs, since they both possibly have the WPA/RSN IE
     * which is what the upper user-space program (e.g. hostapd)
     * cares about.
     */
    sinfo->assoc_req_ies = vif->beacon.ies;
    sinfo->assoc_req_ies_len = vif->beacon.len;

    /* nl80211 will inform the user-space program (e.g. hostapd)
     * about the newly-associated station via generic netlink
     * command NL80211_CMD_NEW_STATION for latter processing
     * (e.g. 4-way handshake).
     */
    cfg80211_new_sta(vwifi_sta_device(vif), src, sinfo, GFP_KERNEL);

out_free_sinfo:
    kfree(sinfo);
}

static void vwifi_virtio_mgmt_rx_scan_response(
    struct vwifi_vif *vif,
    const u8 *src,
    struct vwifi_virtio_scan_resp *scan_resp)
{
    struct cfg80211_bss *bss;

    if (vif->wdev.iftype != NL80211_IFTYPE_STATION)
        return;

    struct ieee80211_channel rx_channel = {
        .band = NL80211_BAND_2GHZ,
        .center_freq = le32_to_cpu(scan_resp->channel),
    };
    struct cfg80211_inform_bss data = {
        .chan = &rx_channel,
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 7, 0)
        .scan_width = NL80211_BSS_CHAN_WIDTH_20,
#endif
        .signal = DBM_TO_MBM(rand_int_smooth(-100, -30, jiffies)),
    };

    bss = cfg80211_inform_bss_data(
        vif->wdev.wiphy, &data, CFG80211_BSS_FTYPE_UNKNOWN, scan_resp->bssid,
        le64_to_cpu(scan_resp->timestamp), le16_to_cpu(scan_resp->capab_info),
        100, scan_resp->beacon_ies, le32_to_cpu(scan_resp->beacon_ies_len),
        GFP_KERNEL);

    cfg80211_put_bss(vif->wdev.wiphy, bss);
}

static void vwifi_virtio_mgmt_rx_scan_request(
    struct vwifi_vif *vif,
    const u8 src[ETH_ALEN],
    struct vwifi_virtio_scan_req *scan_req)
{
    struct sk_buff *skb;
    struct ethhdr *eth;
    struct vwifi_virtio_header *vvh;
    struct vwifi_virtio_scan_resp *scan_resp;
    int len = ETH_HLEN + VWIFI_VIRTIO_HEADER_TYPE_BYTE +
              sizeof(struct vwifi_virtio_scan_resp) + vif->beacon.len;

    if (vif->wdev.iftype != NL80211_IFTYPE_AP)
        return;

    if (scan_req->ssid_len != 0 &&
        (le32_to_cpu(scan_req->ssid_len) != vif->ssid_len ||
         memcmp(scan_req->ssid, vif->ssid, vif->ssid_len)))
        return;

    skb = dev_alloc_skb(len);
    if (!skb)
        return;

    skb_put(skb, len);

    eth = (struct ethhdr *) skb->data;
    memcpy(eth->h_dest, src, ETH_ALEN);
    memcpy(eth->h_source, vif->ndev->dev_addr, ETH_ALEN);

    /* We treat our management frame as 802.3 type, so we put length here */
    eth->h_proto = htons(len);

    vvh = (struct vwifi_virtio_header *) (eth + 1);
    vvh->type = cpu_to_le16(VWIFI_SCAN_RESPONSE);

    scan_resp =
        (struct vwifi_virtio_scan_resp *) ((u8 *) vvh +
                                           VWIFI_VIRTIO_HEADER_TYPE_BYTE);
    memcpy(scan_resp->bssid, vif->bssid, ETH_ALEN);
    scan_resp->timestamp = cpu_to_le64(div_u64(ktime_get_boottime_ns(), 1000));
    scan_resp->beacon_int = cpu_to_le16(100);
    scan_resp->capab_info = cpu_to_le16(WLAN_CAPABILITY_ESS);
    scan_resp->capab_info |=
        vif->privacy ? cpu_to_le16(WLAN_CAPABILITY_PRIVACY) : 0;
    scan_resp->ssid_len = cpu_to_le32(vif->ssid_len);
    memcpy(scan_resp->ssid, vif->ssid, vif->ssid_len);
    scan_resp->channel = cpu_to_le32(
        vif->wdev.wiphy->bands[NL80211_BAND_2GHZ]->channels[0].center_freq);
    scan_resp->beacon_ies_len = cpu_to_le32(vif->beacon.len);
    memcpy(scan_resp->beacon_ies, vif->beacon.ies, vif->beacon.len);

    vwifi_virtio_tx(vif, skb);
}


static void vwifi_virtio_mgmt_rx(struct vwifi_vif *vif, struct sk_buff *skb)
{
    struct ethhdr *eth = (struct ethhdr *) skb->data;
    struct vwifi_virtio_header *vh = (struct vwifi_virtio_header *) (eth + 1);

    switch (le16_to_cpu(vh->type)) {
    case VWIFI_SCAN_REQUEST:
        vwifi_virtio_mgmt_rx_scan_request(
            vif, eth->h_source,
            (struct vwifi_virtio_scan_req *) ((u8 *) vh +
                                              VWIFI_VIRTIO_HEADER_TYPE_BYTE));
        break;
    case VWIFI_SCAN_RESPONSE:
        vwifi_virtio_mgmt_rx_scan_response(
            vif, eth->h_source,
            (struct vwifi_virtio_scan_resp *) ((u8 *) vh +
                                               VWIFI_VIRTIO_HEADER_TYPE_BYTE));
        break;
    case VWIFI_CONNECT_REQUEST:
        vwifi_virtio_mgmt_rx_connect_request(
            vif, eth->h_source,
            (struct vwifi_virtio_conn_req *) ((u8 *) vh +
                                              VWIFI_VIRTIO_HEADER_TYPE_BYTE));
        break;
    case VWIFI_CONNECT_RESPONSE:
        vwifi_virtio_mgmt_rx_connect_response(
            vif, eth->h_source,
            (struct vwifi_virtio_conn_resp *) ((u8 *) vh +
                                               VWIFI_VIRTIO_HEADER_TYPE_BYTE));
        break;
    case VWIFI_DISCONNECT:
        vwifi_virtio_mgmt_rx_disconnect(
            vif, eth->h_source,
            (struct vwifi_virtio_disconn *) ((u8 *) vh +
                                             VWIFI_VIRTIO_HEADER_TYPE_BYTE));
        break;
    case VWIFI_STA_ENTRY_REQUEST:
        vwifi_virtio_mgmt_rx_sta_entry_request(vif, eth->h_source);
        break;
    case VWIFI_STA_ENTRY_RESPONSE:
        vwifi_virtio_mgmt_rx_sta_entry_response(
            vif, eth->h_source,
            (struct vwifi_virtio_sta_entry_resp
                 *) ((u8 *) vh + VWIFI_VIRTIO_HEADER_TYPE_BYTE));
        break;
    default:
        break;
    }

    dev_kfree_skb(skb);
}

static void vwifi_virtio_data_rx(struct vwifi_vif *vif, struct sk_buff *skb)
{
    struct ethhdr *eth = (struct ethhdr *) skb->data;
    struct bss_sta_entry *sta_ent;
    bool same_bss = false;

    mutex_lock(&vif->bss_sta_table_lock);
    hash_for_each_possible (vif->bss_sta_table, sta_ent, node,
                            vwifi_mac_to_32(eth->h_source)) {
        if (ether_addr_equal(sta_ent->mac, eth->h_source)) {
            same_bss = true;
            break;
        }
    }
    mutex_unlock(&vif->bss_sta_table_lock);

    /* We allow EAPOL frames to enter even when the sender is
     * not in the STA entry table.
     */
    if (!same_bss && eth->h_proto != htons(ETH_P_PAE))
        return;

    skb->dev = vif->ndev;
    skb->protocol = eth_type_trans(skb, vif->ndev);
    skb->ip_summed = CHECKSUM_UNNECESSARY; /* don't check it */

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 18, 0)
    netif_rx_ni(skb);
#else
    netif_rx(skb);
#endif
}

static void vwifi_virtio_rx_switch(struct vwifi_vif *vif, struct sk_buff *skb)
{
    struct ethhdr *eth = (struct ethhdr *) skb->data;

    if (likely(eth_proto_is_802_3(eth->h_proto)))
        vwifi_virtio_data_rx(vif, skb);
    else
        vwifi_virtio_mgmt_rx(vif, skb);
}

static void vwifi_virtio_rx_work(struct work_struct *work)
{
    struct vwifi_vif *vif;
    struct sk_buff *skb;
    unsigned int len;
    unsigned long flags;

    spin_lock_irqsave(&vwifi_virtio_lock, flags);
    if (!vwifi_virtio_enabled)
        goto out_unlock;

    vif = list_first_entry(&vwifi_radios, struct vwifi_radio, list)->primary;
    skb = virtqueue_get_buf(vwifi_vqs[VWIFI_VQ_RX], &len);
    if (!skb)
        goto out_unlock;
    spin_unlock_irqrestore(&vwifi_virtio_lock, flags);

    skb_put(skb, len - vif->vnet_hdr_len);

    vwifi_virtio_rx_switch(vif, skb);

    vwifi_virtio_fill_vq(vwifi_vqs[VWIFI_VQ_RX], vif->vnet_hdr_len);

    schedule_work(&vwifi_virtio_rx);
    return;

out_unlock:
    spin_unlock_irqrestore(&vwifi_virtio_lock, flags);
}

static void vwifi_virtio_tx_done(struct virtqueue *vq)
{
    struct sk_buff *skb;
    unsigned long flags;
    unsigned int len;

    spin_lock_irqsave(&vwifi_virtio_lock, flags);
    while ((skb = virtqueue_get_buf(vq, &len)))
        dev_kfree_skb_irq(skb);
    spin_unlock_irqrestore(&vwifi_virtio_lock, flags);
}

static void vwifi_virtio_rx_done(struct virtqueue *vq)
{
    schedule_work(&vwifi_virtio_rx);
}

static netdev_tx_t vwifi_virtio_tx(struct vwifi_vif *vif, struct sk_buff *skb)
{
    struct virtio_net_hdr_mrg_rxbuf *hdr =
        (struct virtio_net_hdr_mrg_rxbuf *) skb->cb;
    struct scatterlist sg[2];
    int err;
    unsigned long flags;

    spin_lock_irqsave(&vwifi_virtio_lock, flags);
    if (!vwifi_virtio_enabled) {
        err = -ENODEV;
        goto out_free;
    }

    memset(hdr, 0, vif->vnet_hdr_len);
    hdr->hdr.gso_type = VIRTIO_NET_HDR_GSO_NONE;
    hdr->hdr.flags = VIRTIO_NET_HDR_F_DATA_VALID;

    sg_init_table(sg, 2);
    sg_set_buf(sg, hdr, vif->vnet_hdr_len);
    sg_set_buf(sg + 1, skb->data, skb->len);

    err = virtqueue_add_outbuf(vwifi_vqs[VWIFI_VQ_TX], sg, 2, skb, GFP_ATOMIC);

    if (err)
        goto out_free;
    if (!virtqueue_kick(vwifi_vqs[VWIFI_VQ_TX])) {
        pr_info("%s: virtqueue_kick fail\n", __func__);
        goto out_free;
    }

    spin_unlock_irqrestore(&vwifi_virtio_lock, flags);
    return NETDEV_TX_OK;

out_free:
    spin_unlock_irqrestore(&vwifi_virtio_lock, flags);
    dev_kfree_skb(skb);
    return err;
}

static int vwifi_virtio_init_vqs(struct virtio_device *vdev)
{
    vq_callback_t *callbacks[VWIFI_NUM_VQS] = {
        [VWIFI_VQ_RX] = vwifi_virtio_rx_done,
        [VWIFI_VQ_TX] = vwifi_virtio_tx_done,
    };
    const char *names[VWIFI_NUM_VQS] = {
        [VWIFI_VQ_RX] = "rx",
        [VWIFI_VQ_TX] = "tx",
    };

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 11, 0)
    struct virtqueue_info vqs_info[VWIFI_NUM_VQS];
    /* Set ctx to false to maintain compatibility with legacy
     * virtio_find_vqs() behavior, which implicitly passed NULL for ctx.
     */
    for (int i = 0; i < VWIFI_NUM_VQS; i++) {
        vqs_info[i].callback = callbacks[i];
        vqs_info[i].name = names[i];
        vqs_info[i].ctx = false;
    }

    return virtio_find_vqs(vdev, VWIFI_NUM_VQS, vwifi_vqs, vqs_info, NULL);

#else
    return virtio_find_vqs(vdev, VWIFI_NUM_VQS, vwifi_vqs, callbacks, names,
                           NULL);
#endif
}

static void vwifi_virtio_fill_vq(struct virtqueue *vq, u8 vnet_hdr_len)
{
    struct sk_buff *skb;
    struct scatterlist sg[2];
    unsigned long flags;
    int err;

    skb = dev_alloc_skb(ETH_FRAME_LEN + NET_IP_ALIGN);
    if (!skb)
        return;

    /* align IP address on 16B boundary */
    skb_reserve(skb, NET_IP_ALIGN);

    spin_lock_irqsave(&vwifi_virtio_lock, flags);
    if (!vwifi_virtio_enabled)
        goto out_free;

    sg_init_table(sg, 2);
    sg_set_buf(sg, skb->cb, vnet_hdr_len);
    sg_set_buf(sg + 1, skb->data, ETH_FRAME_LEN);

    err = virtqueue_add_inbuf(vq, sg, 2, skb, GFP_ATOMIC);
    if (err)
        goto out_free;

    if (!virtqueue_kick(vq))
        goto out_free;

    spin_unlock_irqrestore(&vwifi_virtio_lock, flags);
    return;

out_free:
    spin_unlock_irqrestore(&vwifi_virtio_lock, flags);
    dev_kfree_skb(skb);
}

static void vwifi_virtio_remove_vqs(struct virtio_device *vdev)
{
    int i;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 17, 0)
    virtio_reset_device(vdev);
#else
    vdev->config->reset(vdev);
#endif

    for (i = 0; i < ARRAY_SIZE(vwifi_vqs); i++) {
        struct virtqueue *vq = vwifi_vqs[i];
        struct sk_buff *skb;

        while ((skb = virtqueue_detach_unused_buf(vq)))
            dev_kfree_skb(skb);
    }

    vdev->config->del_vqs(vdev);
}

/* For now, we only support virtio when station=1 */
static int vwifi_virtio_probe_locked(struct virtio_device *vdev)
{
    struct vwifi_vif *vif;
    unsigned long flags;
    int err;

    spin_lock_irqsave(&vwifi_virtio_lock, flags);
    if (vwifi_virtio_enabled) {
        spin_unlock_irqrestore(&vwifi_virtio_lock, flags);
        return -EEXIST;
    }
    spin_unlock_irqrestore(&vwifi_virtio_lock, flags);

    if (station != 1) {
        pr_info("virtio not enabled, please reload module with station=1\n");
        return -EINVAL;
    }

    spin_lock_bh(&vif_list_lock);
    if (!list_is_singular(&vwifi_radios)) {
        spin_unlock_bh(&vif_list_lock);
        return -EINVAL;
    }
    vif = list_first_entry(&vwifi_radios, struct vwifi_radio, list)->primary;
    spin_unlock_bh(&vif_list_lock);
    if (!vif || vif->group != vwifi_group(&init_net))
        return -EINVAL;
    if (!list_is_singular(&vif->wdev.wiphy->wdev_list))
        return -EBUSY;

    /* We assum VIRTIO_NET_F_MRG_RXBUF feature is off on the device */
    if (virtio_has_feature(vdev, VIRTIO_F_VERSION_1))
        vif->vnet_hdr_len = sizeof(struct virtio_net_hdr_mrg_rxbuf);
    else
        vif->vnet_hdr_len = sizeof(struct virtio_net_hdr);

    err = vwifi_virtio_init_vqs(vdev);
    if (err)
        return err;

    /* Configuration may specify what MAC to use.  Otherwise random. */
    if (virtio_has_feature(vdev, VIRTIO_NET_F_MAC)) {
        u8 addr[ETH_ALEN];

        virtio_cread_bytes(vdev, offsetof(struct virtio_net_config, mac), addr,
                           ETH_ALEN);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
        eth_hw_addr_set(vif->ndev, addr);
#else
        memcpy(vif->ndev->dev_addr, addr, ETH_ALEN);
#endif
    } else
        eth_hw_addr_random(vif->ndev);

    virtio_device_ready(vdev);

    spin_lock_irqsave(&vwifi_virtio_lock, flags);
    vwifi_virtio_enabled = true;
    spin_unlock_irqrestore(&vwifi_virtio_lock, flags);

    return 0;
}

/* Serialize the single-interface check and enabling virtio with both
 * radio removal and interface changes under RTNL.
 */
static int vwifi_virtio_probe(struct virtio_device *vdev)
{
    int err;

    mutex_lock(&vwifi_control_lock);
    rtnl_lock();
    err = vwifi_virtio_probe_locked(vdev);
    rtnl_unlock();
    mutex_unlock(&vwifi_control_lock);
    return err;
}

static void vwifi_virtio_remove(struct virtio_device *vdev)
{
    unsigned long flags;

    mutex_lock(&vwifi_control_lock);
    /* Keep the primary interface alive until the RX worker has stopped. */
    rtnl_lock();
    spin_lock_irqsave(&vwifi_virtio_lock, flags);
    vwifi_virtio_enabled = false;
    spin_unlock_irqrestore(&vwifi_virtio_lock, flags);

    cancel_work_sync(&vwifi_virtio_rx);
    rtnl_unlock();

    vwifi_virtio_remove_vqs(vdev);
    mutex_unlock(&vwifi_control_lock);
}

/* vwifi virtio device id table */
static const struct virtio_device_id id_table[] = {
    {VIRTIO_ID_NET, VIRTIO_DEV_ANY_ID},
    {0},
};
MODULE_DEVICE_TABLE(virtio, id_table);

static unsigned int features[] = {
    VIRTIO_NET_F_MAC,
};

static struct virtio_driver virtio_vwifi = {
    .feature_table = features,
    .feature_table_size = ARRAY_SIZE(features),
    .driver.name = KBUILD_MODNAME,
    .driver.owner = THIS_MODULE,
    .id_table = id_table,
    .probe = vwifi_virtio_probe,
    .remove = vwifi_virtio_remove,
};

/* mgmt_filter SRC DST SUBTYPE COUNT [[OFFSET] HEX] [freq=MHZ] [action=ACTION]
 *             [delay=MS] [status_delay=MS]
 */
static int vwifi_set_mgmt_filter(struct vwifi_group *group,
                                 int argc,
                                 char **argv)
{
    struct vwifi_mgmt_filter filter = {.subtype = U8_MAX}, *rule, *new = NULL;
    int action = -1;

    while (argc > 5 && strchr(argv[argc - 1], '=')) {
        char *value = argv[--argc];
        const char *key = strsep(&value, "=");

        if (!filter.freq && !strcmp(key, "freq")) {
            if (kstrtou16(value, 10, &filter.freq) || !filter.freq)
                return -EINVAL;
        } else if (action < 0 && !strcmp(key, "action")) {
            action = match_string(vwifi_mgmt_actions,
                                  ARRAY_SIZE(vwifi_mgmt_actions), value);
            if (action < 0)
                return -EINVAL;
        } else if (!strcmp(key, "delay") || !strcmp(key, "status_delay")) {
            unsigned int *ms = !strcmp(key, "delay")
                                   ? &filter.verdict.delay_ms
                                   : &filter.verdict.status_delay_ms;

            if (*ms || kstrtouint(value, 10, ms) || !*ms || *ms > 60000)
                return -EINVAL;
        } else {
            return -EINVAL;
        }
    }
    if (action < 0)
        action = filter.verdict.delay_ms || filter.verdict.status_delay_ms
                     ? VWIFI_MGMT_PASS
                     : VWIFI_MGMT_DROP;
    if (filter.verdict.delay_ms && action != VWIFI_MGMT_PASS &&
        action != VWIFI_MGMT_DROP_ACK)
        return -EINVAL;
    filter.verdict.action = action;
    if (argc < 5 || argc > 7)
        return -EINVAL;
    if (strcmp(argv[1], "*")) {
        filter.src = vwifi_find_radio(group, argv[1]);
        if (!filter.src)
            return -ENODEV;
    }
    if (strcmp(argv[2], "*")) {
        filter.dst = vwifi_find_radio(group, argv[2]);
        if (!filter.dst)
            return -ENODEV;
        if (filter.src == filter.dst)
            return -EINVAL;
    }
    if (strcmp(argv[3], "*") && (kstrtou8(argv[3], 16, &filter.subtype) ||
                                 (filter.subtype & ~IEEE80211_FCTL_STYPE)))
        return -EINVAL;
    if (kstrtoint(argv[4], 10, &filter.count) || filter.count < -1)
        return -EINVAL;

    if (argc > 5) {
        const char *hex = argv[argc - 1];
        size_t len = strlen(hex);

        filter.offset = DOT11_MGMT_HDR_LEN;
        if (argc == 7 && kstrtou16(argv[5], 10, &filter.offset))
            return -EINVAL;
        if (!len || len % 2 || len / 2 > sizeof(filter.match) ||
            filter.offset + len / 2 > IEEE80211_MAX_FRAME_LEN ||
            hex2bin(filter.match, hex, len / 2))
            return -EINVAL;
        filter.len = len / 2;
    }

    if (filter.count) {
        new = kmemdup(&filter, sizeof(filter), GFP_KERNEL);
        if (!new)
            return -ENOMEM;
    }

    spin_lock_bh(&vif_list_lock);
    list_for_each_entry (rule, &group->mgmt_filters, list) {
        if (rule->src != filter.src || rule->dst != filter.dst ||
            rule->subtype != filter.subtype || rule->freq != filter.freq ||
            rule->offset != filter.offset || rule->len != filter.len ||
            memcmp(rule->match, filter.match, filter.len))
            continue;
        list_del(&rule->list);
        kfree(rule);
        break;
    }
    if (new)
        list_add(&new->list, &group->mgmt_filters);
    spin_unlock_bh(&vif_list_lock);
    return 0;
}

/* An injected frame has no TX cookie. If the transmitter is a simulated
 * peer, its radio's filters and signal still apply. Other transmitters can
 * only match rules with a wildcard source.
 */
static void vwifi_inject_mgmt(struct vwifi_mgmt_frame *frame)
{
    struct ieee80211_mgmt *hdr = (void *) frame->buf;
    struct vwifi_group *group = frame->receiver->group;
    struct vwifi_mgmt *peer;
    struct vwifi_vif *src = NULL;

    list_for_each_entry (peer, &group->mgmt, list) {
        if (!peer->running || !ether_addr_equal(wdev_address(peer->wdev),
                                                hdr->sa))
            continue;
        src = peer->vif;
        if (src->ap_enabled)
            break;
    }
    vwifi_mgmt_deliver(src, frame);
}

/* The simulated data link carries plaintext Ethernet frames. Decapsulate
 * each copy for the receiving station before applying the common controlled
 * port, forwarding and delay rules. Do not charge a peer for a transmission.
 */
static int vwifi_inject_data(struct vwifi_mgmt_frame *frame)
{
    struct ieee80211_hdr *hdr = (void *) frame->buf;
    struct vwifi_group *group = frame->receiver->group;
    struct vwifi_mgmt *dst;

    if (!ieee80211_has_fromds(hdr->frame_control) ||
        ieee80211_has_tods(hdr->frame_control) ||
        ieee80211_has_protected(hdr->frame_control) ||
        (ieee80211_is_data_qos(hdr->frame_control) &&
         (*ieee80211_get_qos_ctl(hdr) & IEEE80211_QOS_CTL_A_MSDU_PRESENT)))
        return 0;

    list_for_each_entry (dst, &group->mgmt, list) {
        struct vwifi_vif *sta = dst->vif;
        struct ieee80211_channel *chan;
        struct sk_buff *skb;

        if (sta->radio != frame->receiver || !dst->running || !sta->ap ||
            !sta->ap->ap_enabled || !ether_addr_equal(hdr->addr2, sta->bssid))
            continue;
        if (!is_multicast_ether_addr(hdr->addr1) &&
            !ether_addr_equal(hdr->addr1, sta->ndev->dev_addr))
            continue;
        chan = vwifi_mgmt_channel(dst);
        if (!chan || chan->center_freq != frame->chan->center_freq ||
            chan->center_freq != sta->ap->chandef.chan->center_freq)
            continue;
        /* dev_forward_skb() compares the sending and receiving netns. */
        skb = netdev_alloc_skb(sta->ap->ndev, frame->len);
        if (!skb)
            return -ENOMEM;
        skb_put_data(skb, frame->buf, frame->len);
        if (!ieee80211_data_to_8023(skb, sta->ndev->dev_addr,
                                    sta->wdev.iftype))
            vwifi_forward(sta->ap, sta, skb);
        consume_skb(skb);
    }
    return 0;
}

/* inject DST_PHY FREQ HEX [signal=DBM] */
static int vwifi_inject(struct vwifi_radio *radio, int argc, char **argv)
{
    struct vwifi_mgmt_frame *frame;
    struct ieee80211_hdr *hdr;
    int dbm = 0, ret = -EINVAL;
    unsigned int freq;
    size_t len;

    if ((argc != 4 && argc != 5) || kstrtouint(argv[2], 10, &freq) || !freq)
        return -EINVAL;
    if (argc == 5 && (strncmp(argv[4], "signal=", 7) ||
                      kstrtoint(argv[4] + 7, 10, &dbm) || dbm < -127 ||
                      dbm >= 0))
        return -EINVAL;
    len = strlen(argv[3]);
    if (len % 2 || len / 2 < DOT11_MGMT_HDR_LEN ||
        len / 2 > IEEE80211_MAX_FRAME_LEN)
        return -EINVAL;
    len /= 2;
    frame = kzalloc(struct_size(frame, buf, len), GFP_KERNEL);
    if (!frame)
        return -ENOMEM;
    hdr = (void *) frame->buf;
    if (hex2bin(frame->buf, argv[3], len) ||
        (hdr->frame_control & cpu_to_le16(IEEE80211_FCTL_VERS)) ||
        len < ieee80211_hdrlen(hdr->frame_control) ||
        ((ieee80211_is_beacon(hdr->frame_control) ||
          ieee80211_is_probe_resp(hdr->frame_control)) &&
         len < DOT11_MGMT_HDR_LEN + DOT11_BCN_PRB_FIXED_LEN) ||
        (!ieee80211_is_mgmt(hdr->frame_control) &&
         !ieee80211_is_data_present(hdr->frame_control)))
        goto out;

    frame->receiver = radio;
    frame->signal = dbm;
    frame->len = len;
    frame->chan = ieee80211_get_channel(radio->wiphy, freq);
    ret = 0;
    if (!frame->chan || ieee80211_is_frag(hdr))
        goto out;

    spin_lock_bh(&vif_list_lock);
    if (ieee80211_is_mgmt(hdr->frame_control))
        vwifi_inject_mgmt(frame);
    else
        ret = vwifi_inject_data(frame);
    spin_unlock_bh(&vif_list_lock);
out:
    kfree(frame);
    return ret;
}

/* Use wiphy names because interface names can repeat across namespaces. */
static int vwifi_control(struct net *net, int argc, char **argv)
{
    struct vwifi_group *group = vwifi_group(net);
    struct vwifi_radio *radio, *peer = NULL;
    struct vwifi_vif *vif;
    u8 mac[ETH_ALEN];
    u16 proto, reason;
    int value = 0;
    int err = -EINVAL;

    if (argc < 2)
        return -EINVAL;
    if (vwifi_virtio_enabled)
        return -EOPNOTSUPP;

    if (argc >= 3 && !strcmp(argv[0], "add")) {
        if (strlen(argv[2]) != 17 || !mac_pton(argv[2], mac))
            return -EINVAL;
        return vwifi_add_radio(net, argv[1], mac, argc - 3, argv + 3);
    }
    if (argc == 2 && !strcmp(argv[0], "del"))
        return vwifi_del_radio(group, argv[1]);
    if (!strcmp(argv[0], "mgmt_filter"))
        return vwifi_set_mgmt_filter(group, argc, argv);

    radio = vwifi_find_radio(group, argv[1]);
    if (!radio)
        return -ENODEV;
    if (!strcmp(argv[0], "inject"))
        return vwifi_inject(radio, argc, argv);
    if ((argc == 4 && !strcmp(argv[0], "signal")) ||
        (argc == 5 && !strcmp(argv[0], "filter"))) {
        peer = vwifi_find_radio(group, argv[2]);
        if (!peer)
            return -ENODEV;
    }

    spin_lock_bh(&vif_list_lock);
    vif = radio->primary;
    if ((argc == 3 || argc == 4) && !strcmp(argv[0], "roam")) {
        struct vwifi_psk *next = NULL;

        if (strlen(argv[2]) != 17 || !mac_pton(argv[2], mac))
            goto out;
        if (argc == 4 &&
            (kstrtoint(argv[3], 10, &value) || value < -1 || value > 60000))
            goto out;
        if (vif && vif->psk && vif->psk->akm == WLAN_AKM_SUITE_FT_PSK) {
            /* The radio is pinned by vwifi_control_lock, but userspace
             * may replace its interface while we allocate transforms.
             */
            spin_unlock_bh(&vif_list_lock);
            next = vwifi_psk_alloc(WLAN_AKM_SUITE_FT_PSK);
            if (IS_ERR(next))
                return PTR_ERR(next);
            spin_lock_bh(&vif_list_lock);
            vif = radio->primary;
        }
        err = vif ? vwifi_roam(vif, mac, value, &next) : -ENOTCONN;
        vwifi_psk_free(next);
    } else if (argc == 3 && !strcmp(argv[0], "disconnect")) {
        if (kstrtou16(argv[2], 10, &reason) || !reason)
            goto out;
        if (!vif || !vif->ap) {
            err = -ENOTCONN;
            goto out;
        }
        vwifi_disconnect_sta(vif, reason, false);
        err = 0;
    } else if (peer) {
        if (kstrtoint(argv[argc - 1], 10, &value))
            goto out;
        if (argc == 4)
            err = vwifi_set_signal(radio, peer, value);
        else if (!kstrtou16(argv[3], 0, &proto))
            err = vwifi_set_filter(radio, peer, proto, value);
    }
out:
    spin_unlock_bh(&vif_list_lock);
    return err;
}

static ssize_t vwifi_control_write(struct file *file,
                                   const char __user *buf,
                                   size_t len,
                                   loff_t *pos)
{
    char *command;
    char **argv;
    int argc, err;

    if (!capable(CAP_NET_ADMIN))
        return -EPERM;
    if (!len || len > 2 * IEEE80211_MAX_FRAME_LEN + 128)
        return -EINVAL;
    command = memdup_user_nul(buf, len);
    if (IS_ERR(command))
        return PTR_ERR(command);
    if (memchr(command, 0, len)) {
        kfree(command);
        return -EINVAL;
    }
    argv = argv_split(GFP_KERNEL, command, &argc);
    kfree(command);
    if (!argv)
        return -ENOMEM;
    mutex_lock(&vwifi_control_lock);
    err = vwifi_control(current->nsproxy->net_ns, argc, argv);
    mutex_unlock(&vwifi_control_lock);
    argv_free(argv);
    if (err)
        return err;
    return len;
}

static const char *vwifi_rule_phy(const struct vwifi_radio *radio)
{
    return radio ? wiphy_name(radio->wiphy) : "*";
}

static void vwifi_show_pmksas(struct seq_file *seq, struct vwifi_radio *radio)
{
    const char *phy = vwifi_rule_phy(radio);
    struct vwifi_pmksa_cache *cache;
    unsigned int i;
    ktime_t now;

    spin_lock_bh(&vif_list_lock);
    if (!radio->primary ||
        radio->primary->wdev.iftype != NL80211_IFTYPE_STATION)
        goto out;
    cache = &radio->primary->pmksa;
    if (!cache->sets)
        goto out;
    now = ktime_get_boottime();
    seq_printf(seq,
               "pmksa_stats %s sets=%u hits=%u deleted=%u expired=%u "
               "now_ms=%lld\n",
               phy, cache->sets, cache->hits, cache->deleted, cache->expired,
               ktime_to_ms(now));
    for (i = 0; i < cache->count; i++) {
        const struct vwifi_pmksa *p = &cache->entries[i];

        seq_printf(seq,
                   "pmksa %s %pM lifetime=%u threshold=%u eligible=%u "
                   "reauth_ms=%lld expires_ms=%lld\n",
                   phy, p->bssid, p->lifetime, p->threshold,
                   vwifi_pmksa_eligible(p, now),
                   p->reauth == KTIME_MAX ? 0 : ktime_to_ms(p->reauth),
                   p->expires == KTIME_MAX ? 0 : ktime_to_ms(p->expires));
    }
out:
    spin_unlock_bh(&vif_list_lock);
}

static int vwifi_control_show(struct seq_file *seq, void *unused)
{
    struct vwifi_group *group = vwifi_group(current->nsproxy->net_ns);
    struct vwifi_signal_override *signal;
    struct vwifi_mgmt_filter *rule;
    struct vwifi_filter *filter;
    struct vwifi_radio *radio;

    if (!capable(CAP_NET_ADMIN))
        return -EPERM;

    /* Control commands own the lists and RTNL protects wiphy names.
     * Snapshot each station's PMKSAs under vif_list_lock.
     */
    mutex_lock(&vwifi_control_lock);
    rtnl_lock();
    list_for_each_entry (radio, &vwifi_radios, list) {
        if (radio->group == group) {
            seq_printf(seq, "radio %s %pM\n", vwifi_rule_phy(radio),
                       radio->wiphy->perm_addr);
            vwifi_show_pmksas(seq, radio);
        }
    }
    list_for_each_entry (signal, &group->signals, list)
        seq_printf(seq, "signal %s %s %d\n", vwifi_rule_phy(signal->sta),
                   vwifi_rule_phy(signal->ap), signal->dbm);
    list_for_each_entry (filter, &group->filters, list)
        seq_printf(seq, "filter %s %s 0x%04x %d\n", vwifi_rule_phy(filter->src),
                   vwifi_rule_phy(filter->dst), ntohs(filter->proto),
                   filter->delay_ms);
    list_for_each_entry (rule, &group->mgmt_filters, list) {
        seq_printf(seq, "mgmt_filter %s %s ", vwifi_rule_phy(rule->src),
                   vwifi_rule_phy(rule->dst));
        if (rule->subtype == U8_MAX)
            seq_putc(seq, '*');
        else
            seq_printf(seq, "%02x", rule->subtype);
        seq_printf(seq, " %d", READ_ONCE(rule->count));
        if (rule->len)
            seq_printf(seq, " %u %*phN", rule->offset, rule->len, rule->match);
        if (rule->freq)
            seq_printf(seq, " freq=%u", rule->freq);
        seq_printf(seq, " action=%s", vwifi_mgmt_actions[rule->verdict.action]);
        if (rule->verdict.delay_ms)
            seq_printf(seq, " delay=%u", rule->verdict.delay_ms);
        if (rule->verdict.status_delay_ms)
            seq_printf(seq, " status_delay=%u", rule->verdict.status_delay_ms);
        seq_putc(seq, '\n');
    }
    rtnl_unlock();
    mutex_unlock(&vwifi_control_lock);
    return 0;
}

static int vwifi_control_open(struct inode *inode, struct file *file)
{
    return single_open(file, vwifi_control_show, NULL);
}

static const struct file_operations vwifi_control_fops = {
    .owner = THIS_MODULE,
    .open = vwifi_control_open,
    .release = single_release,
    .read = seq_read,
    .llseek = seq_lseek,
    .write = vwifi_control_write,
};

static struct dentry *vwifi_debugfs;

static void vwifi_debugfs_init(void)
{
    vwifi_debugfs = debugfs_create_dir("vwifi", NULL);
    debugfs_create_file("control", 0600, vwifi_debugfs, NULL,
                        &vwifi_control_fops);
    debugfs_create_file("sae", 0600, vwifi_debugfs, NULL, &vwifi_sae_fops);
}

static void vwifi_debugfs_exit(void)
{
    debugfs_remove_recursive(vwifi_debugfs);
}

/* One platform device represents the virtual adapter hosting the radios. */
static struct platform_driver vwifi_driver = {
    .driver.name = KBUILD_MODNAME,
};

static int __init vwifi_probe(struct platform_device *pdev)
{
    return 0;
}

static int __init vwifi_init(void)
{
    int err;

    if (station < 0)
        return -EINVAL;

    vwifi_parent =
        platform_create_bundle(&vwifi_driver, vwifi_probe, NULL, 0, NULL, 0);
    if (IS_ERR(vwifi_parent))
        return PTR_ERR(vwifi_parent);

    err = register_pernet_device(&vwifi_net_ops);
    if (err)
        goto unregister_parent;

    err = register_netdevice_notifier(&vwifi_netdev_notifier);
    if (err)
        goto unregister_pernet;

    mutex_lock(&vwifi_control_lock);
    for (int i = 0; i < station; i++) {
        char name[VWIFI_WIPHY_NAME_LEN];
        u8 addr[ETH_ALEN + 1] = {};

        /* Preserve the original 00:76:77:30:00:00 ("\0vw0") addresses. */
        snprintf(name, sizeof(name), VWIFI_WIPHY_PREFIX "%d", i);
        if (snprintf((char *) addr + 1, ETH_ALEN, NDEV_NAME, i) >= ETH_ALEN) {
            err = -EOVERFLOW;
            break;
        }
        err = vwifi_add_radio(&init_net, name, addr, 0, NULL);
        if (err)
            break;
    }
    mutex_unlock(&vwifi_control_lock);
    if (err)
        goto free_radios;

    nl_sk = netlink_kernel_create(&init_net, NETLINK_USERSOCK, &nl_config);
    if (!nl_sk) {
        pr_info("Error creating netlink socket\n");
        err = -EADDRINUSE;
        goto free_radios;
    }

    err = register_virtio_driver(&virtio_vwifi);
    if (err)
        goto release_netlink;

    vwifi_debugfs_init();
    return 0;

release_netlink:
    netlink_kernel_release(nl_sk);
free_radios:
    unregister_netdevice_notifier(&vwifi_netdev_notifier);
unregister_pernet:
    unregister_pernet_device(&vwifi_net_ops);
unregister_parent:
    platform_driver_unregister(&vwifi_driver);
    platform_device_unregister(vwifi_parent);
    return err;
}

static void __exit vwifi_exit(void)
{
    vwifi_debugfs_exit();

    unregister_virtio_driver(&virtio_vwifi);
    netlink_kernel_release(nl_sk);
    unregister_netdevice_notifier(&vwifi_netdev_notifier);
    unregister_pernet_device(&vwifi_net_ops);
    platform_driver_unregister(&vwifi_driver);
    platform_device_unregister(vwifi_parent);
}

module_init(vwifi_init);
module_exit(vwifi_exit);

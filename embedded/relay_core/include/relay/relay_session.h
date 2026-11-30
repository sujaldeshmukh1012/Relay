/* Session state machine (HELLO -> AUTH -> CAPABILITIES -> INVENTORY -> TRANSFER -> CLOSE) and BLE link glue. */
#ifndef RELAY_SESSION_H
#define RELAY_SESSION_H
#include "relay_node.h"
#include "relay_fabric.h"

#define RELAY_HELLO_MAX 448
#define RELAY_PEER_INV_MAX 64
#define RELAY_SCRATCH (RELAY_MAX_CONTROL_RECORD + 128)

typedef struct {
  int (*control)(void *u, const uint8_t *rec, size_t n);     /* signed control record (transfer-record encoding), unsegmented */
  int (*data)(void *u, const uint8_t *frame, size_t n);      /* Fabric frame, unsegmented */
  int (*status)(void *u, const uint8_t *v, size_t n);        /* Status/credit value, unsegmented */
  void (*event)(void *u, int what, int arg);                 /* optional: 0 state change(arg=state), 1 object stored, 2 error sent */
  void *u;
} relay_io;

typedef struct {
  uint8_t id[32]; uint16_t type; uint32_t size;
} relay_peer_entry;

typedef struct relay_session {
  relay_node *node; relay_io io; bool initiator; uint8_t state;
  uint64_t tx_seq, rx_seq; uint8_t last_oids[4][32]; uint8_t nlast, lastpos;
  uint8_t hello_i[RELAY_HELLO_MAX], hello_r[RELAY_HELLO_MAX]; size_t hello_i_n, hello_r_n;
  uint8_t my_nonce[32], peer_nonce[32], peer_id[32], px[32], py[32];
  uint8_t transcript[32], my_chal[32], my_chal_oid[32], ws[32];
  uint32_t session_id; bool peer_proven, sent_chal, answered, sent_caps, got_caps, have_hello_rx;
  uint32_t peer_roles; uint64_t peer_policy_epoch;
  relay_caps peer_caps; relay_limits eff; uint64_t now_s;
  /* inventory */
  uint32_t inv_tx_page, inv_rx_page; bool inv_tx_done, inv_rx_done, inv_started;
  relay_peer_entry peer_inv[RELAY_PEER_INV_MAX]; uint8_t n_peer_inv;
  /* requests we issued */
  uint8_t req[RELAY_REQUEST_IDS][32]; uint8_t nreq, req_pos; uint8_t want_pos; bool want_built; uint8_t want[RELAY_PEER_INV_MAX]; uint8_t nwant;
  /* serving */
  uint8_t serve[RELAY_REQUEST_IDS][32]; uint32_t serve_resume[RELAY_REQUEST_IDS]; uint8_t nserve, serve_pos; bool serving;
  uint8_t sent_oid[32]; bool awaiting_ack;
  relay_xfer_rx rx; relay_xfer_tx tx; uint8_t txbuf[RELAY_MAX_OBJECT_RECORD]; size_t txbuf_n;
  uint64_t tx_limit, tx_first_sent, rx_granted, rx_acc; uint32_t rx_mark; bool rx_mark_valid;   /* cumulative credit counters (s14.2) */
  uint8_t violations; uint32_t stored_count, rejected_count;
  uint8_t sa[RELAY_SCRATCH], sb[RELAY_SCRATCH + 2048]; uint8_t frame[RELAY_FRAME_MAX];
} relay_session;

void relay_session_init(relay_session *s, relay_node *n, const relay_io *io, bool initiator, uint64_t monotonic_s);
int  relay_session_start(relay_session *s);                       /* initiator: send HELLO */
int  relay_session_on_control(relay_session *s, const uint8_t *rec, size_t n);
int  relay_session_on_data(relay_session *s, const uint8_t *frame, size_t n);
int  relay_session_on_status(relay_session *s, const uint8_t *v, size_t n);
int  relay_session_poll(relay_session *s);
int  relay_session_tick(relay_session *s);                        /* call periodically: re-advertises selective ACK for a stalled inbound transfer */
int  relay_session_close(relay_session *s, uint16_t reason);
void relay_session_disconnect(relay_session *s);                  /* transport dropped: partial progress stays in the store */
bool relay_session_idle(const relay_session *s);

/* ---- BLE link: segmentation for the four GATT values; role decides which characteristic carries what ---- */
enum { RELAY_CH_CONTROL = 2, RELAY_CH_RX = 3, RELAY_CH_TX = 4, RELAY_CH_STATUS = 5 };
typedef struct {
  int (*emit)(void *u, int ch, const uint8_t *att_value, size_t n);   /* one ATT value (already segmented) */
  void *u;
} relay_link_io;
typedef struct {
  relay_session sess; relay_link_io lio; bool peripheral; size_t att;
  relay_seg_tx tx_ctl, tx_data, tx_status; relay_seg_rx rx_ctl, rx_data, rx_status;
  uint8_t b_ctl[RELAY_SCRATCH], b_data[RELAY_FRAME_MAX + 32], b_status[512];
} relay_link;
void relay_link_init(relay_link *l, relay_node *n, bool peripheral, bool initiator, size_t att_value_len, const relay_link_io *io, uint64_t monotonic_s);
int  relay_link_start(relay_link *l);
/* feed one received ATT value from characteristic ch (RELAY_CH_*). Returns 0 or a protocol error code. */
int  relay_link_on_value(relay_link *l, int ch, const uint8_t *v, size_t n);
void relay_link_set_att(relay_link *l, size_t att);
/* optional printf-style debug sink; NULL = silent. Set by the firmware to see why a session check fails. Never affects the wire or results. */
extern void (*relay_debug_hook)(const char *fmt, ...);
#endif

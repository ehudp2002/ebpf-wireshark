#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include "packet.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} missed SEC(".maps");

/* The loader sets max_entries to the number of possible CPUs. */
struct frame_slot {
    __u8 bytes[sizeof(packet_event_t) + MAX_CAPTURE_LEN];
} __attribute__((aligned(4)));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct frame_slot);
} staging SEC(".maps");

static void count_missed(void)
{
    __u32 key = 0;
    __u64 *count = bpf_map_lookup_elem(&missed, &key);

    if (count)
        __sync_fetch_and_add(count, 1);
}

static int capture_frame(struct __sk_buff *skb, __u32 direction)
{
    __u64 last = 0;
    __u64 len = 0;
    __u32 cpu = bpf_get_smp_processor_id();

    __u32 frame_len = skb->len;
    if (!frame_len) {
        count_missed();
        return TC_ACT_UNSPEC;
    }

    // Calculate frame length, making sure it's at least 1 for the verifier
    last = frame_len - 1;
    last = last < MAX_CAPTURE_LEN ? last : MAX_CAPTURE_LEN - 1;
    len = last + 1;

    // Getting staging pointer
    packet_event_t *event = bpf_map_lookup_elem(&staging, &cpu);
    if (!event) {
        count_missed();
        return TC_ACT_UNSPEC;
    }

    // Placing a sctucture contains packets headsrs and data in the staging buffer
    event->direction = direction;
    event->frame_len = frame_len;
    event->captured_len = len;
    if (bpf_skb_load_bytes(skb, 0, event->bytes, len)) {
        count_missed();
        return TC_ACT_UNSPEC;
    }

    // Writing staging buffer to ringbuffer for the userspace
    if (bpf_ringbuf_output(&events, event, sizeof(*event) + len, 0))
        count_missed();

    return TC_ACT_UNSPEC;
}

SEC("classifier")
int capture_ingress(struct __sk_buff *skb)
{
    return capture_frame(skb, PACKET_RX);
}

SEC("classifier")
int capture_egress(struct __sk_buff *skb)
{
    return capture_frame(skb, PACKET_TX);
}

char _license[] SEC("license") = "GPL";

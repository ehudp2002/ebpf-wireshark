#ifndef PACKET_CAPTURE_MAPS_H
#define PACKET_CAPTURE_MAPS_H

#include <linux/bpf.h>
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

#endif

#ifndef PACKET_H
#define PACKET_H

#include <linux/types.h>

#define MAX_CAPTURE_LEN 262144

enum packet_direction {
    PACKET_RX,
    PACKET_TX,
};

typedef struct {
    __u32 frame_len;
    __u32 captured_len;
    __u32 direction;
    __u8 bytes[];
} packet_event_t;

#endif

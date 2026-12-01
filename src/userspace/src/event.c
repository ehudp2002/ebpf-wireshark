#include "event.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <netinet/ip.h>
#include <stdbool.h>
#include <stdio.h>

#include "packet.h"
#include "pcap.h"

static bool valid_event(const packet_event_t *event, size_t size)
{
    if (size < sizeof(*event))
        return false;

    __u32 expected = event->frame_len;
    if (expected > MAX_CAPTURE_LEN)
        expected = MAX_CAPTURE_LEN;

    return expected && event->direction <= PACKET_TX &&
           event->captured_len == expected && size - sizeof(*event) == expected;
}

static void print_ipv4(const unsigned char *ip, size_t size)
{
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];

    if (size < sizeof(struct iphdr) || (ip[0] >> 4) != 4)
        return;

    size_t header_len = (ip[0] & 0x0f) * 4;
    if (header_len < sizeof(struct iphdr) || header_len > size)
        return;

    /* The Ethernet payload need not be aligned for a struct iphdr access. */
    if (inet_ntop(AF_INET, ip + offsetof(struct iphdr, saddr), src, sizeof(src)) &&
        inet_ntop(AF_INET, ip + offsetof(struct iphdr, daddr), dst, sizeof(dst)))
        printf(" IPv4 %s -> %s proto=%u", src, dst, ip[offsetof(struct iphdr, protocol)]);
}

static void print_frame(const packet_event_t *event)
{
    const unsigned char *bytes = event->bytes;
    size_t len = event->captured_len;

    printf("%s len=%u captured=%u", event->direction == PACKET_RX ? "RX" : "TX",
           event->frame_len, event->captured_len);
    if (len < event->frame_len)
        printf(" truncated");

    if (len >= ETH_HLEN) {
        unsigned int type = (bytes[ETH_HLEN - 2] << 8) | bytes[ETH_HLEN - 1];
        printf(" eth=0x%04x", type);
        if (type == ETH_P_IP)
            print_ipv4(bytes + ETH_HLEN, len - ETH_HLEN);
    }
    putchar('\n');
}

int handle_event(void *context, void *data, size_t size)
{
    const packet_event_t *event = data;
    FILE *file = context;

    if (!valid_event(event, size))
        return -EINVAL;

    if (file && !write_pcap_packet(file, event)) {
        perror("write capture");
        return -EIO;
    }

    print_frame(event);
    return 0;
}

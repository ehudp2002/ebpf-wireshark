#include "pcap.h"

#include <stdint.h>
#include <sys/time.h>

bool write_pcap_header(FILE *file)
{
    struct {
        uint32_t magic;
        uint16_t major, minor;
        uint32_t timezone, accuracy, snaplen, link_type;
    } header = { 0xa1b2c3d4, 2, 4, 0, 0, MAX_CAPTURE_LEN, 1 };

    return fwrite(&header, sizeof(header), 1, file) == 1;
}

bool write_pcap_packet(FILE *file, const packet_event_t *event)
{
    struct timeval now;

    /* The capture timestamp is taken when userspace consumes the event. */
    if (gettimeofday(&now, NULL))
        return false;

    uint32_t header[] = { now.tv_sec, now.tv_usec, event->captured_len, event->frame_len };
    return fwrite(header, sizeof(header), 1, file) == 1 &&
           fwrite(event->bytes, 1, event->captured_len, file) == event->captured_len;
}

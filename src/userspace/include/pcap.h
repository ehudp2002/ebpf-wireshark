#ifndef PACKET_CAPTURE_PCAP_H
#define PACKET_CAPTURE_PCAP_H

#include <stdbool.h>
#include <stdio.h>
#include "packet.h"

/* Write once at the start of an Ethernet capture. Returns true on success. */
bool write_pcap_header(FILE *file);

/* Append captured_len bytes and record frame_len as the original TC length. */
bool write_pcap_packet(FILE *file, const packet_event_t *event);

#endif

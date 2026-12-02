#ifndef PACKET_CAPTURE_EVENT_H
#define PACKET_CAPTURE_EVENT_H

#include <stddef.h>

/*
 * libbpf supplies one record per call. A NULL context enables display only;
 * otherwise the caller supplies an open PCAP stream and retains ownership.
 * A negative return stops polling on a malformed record or recording error.
 */
int handle_event(void *context, void *data, size_t size);

#endif

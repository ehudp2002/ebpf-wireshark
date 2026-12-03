CLANG ?= clang
BPFTOOL ?= bpftool
MULTIARCH := $(shell $(CC) -print-multiarch)
BUILD := build

USER_DIR := userspace
USER_SRC := $(addprefix $(USER_DIR)/src/,main.c event.c pcap.c)
USER_HEADERS := $(USER_DIR)/include/event.h $(USER_DIR)/include/pcap.h bpf/include/packet.h

.PHONY: all clean
.DELETE_ON_ERROR:
all: $(BUILD)/packet-capture

$(BUILD):
	mkdir -p $@

$(BUILD)/capture.o: bpf/src/capture.c bpf/include/maps.h bpf/include/packet.h | $(BUILD)
	$(CLANG) $(CPPFLAGS) -g -O2 -Wall -target bpf -Ibpf/include -I/usr/include/$(MULTIARCH) -c $< -o $@

$(BUILD)/capture.skel.h: $(BUILD)/capture.o
	$(BPFTOOL) gen skeleton $< > $@

$(BUILD)/packet-capture: $(USER_SRC) $(USER_HEADERS) $(BUILD)/capture.skel.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -O2 -Wall -Wextra -Ibpf/include -I$(USER_DIR)/include -I$(BUILD) $(USER_SRC) $(LDFLAGS) -lbpf -o $@

clean:
	rm -rf $(BUILD)

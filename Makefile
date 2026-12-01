CLANG ?= clang
BPFTOOL ?= bpftool
MULTIARCH := $(shell $(CC) -print-multiarch)
BUILD := build

USER_DIR := src/userspace
USER_SRC := $(addprefix $(USER_DIR)/src/,main.c event.c pcap.c)
USER_HEADERS := $(USER_DIR)/include/event.h $(USER_DIR)/include/pcap.h include/packet.h

.PHONY: all clean
.DELETE_ON_ERROR:
all: $(BUILD)/packet-capture

$(BUILD):
	mkdir -p $@

$(BUILD)/capture.o: src/bpf/capture.c include/packet.h | $(BUILD)
	$(CLANG) $(CPPFLAGS) -g -O2 -Wall -target bpf -Iinclude -I/usr/include/$(MULTIARCH) -c $< -o $@

$(BUILD)/capture.skel.h: $(BUILD)/capture.o
	$(BPFTOOL) gen skeleton $< > $@

$(BUILD)/packet-capture: $(USER_SRC) $(USER_HEADERS) $(BUILD)/capture.skel.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -O2 -Wall -Wextra -Iinclude -I$(USER_DIR)/include -I$(BUILD) $(USER_SRC) $(LDFLAGS) -lbpf -o $@

clean:
	rm -rf $(BUILD)

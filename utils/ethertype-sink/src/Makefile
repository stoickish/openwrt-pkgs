CFLAGS ?= -Os
CFLAGS += -std=c11 -Wall -Wextra -Werror

# OpenWrt copies src/ including any locally built host test binary.
.PHONY: ethertype-sink
ethertype-sink: ethertype-sink.c policy.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(LDFLAGS)

CC ?= gcc
CFLAGS ?= -O3 -Wall -Wextra
LDLIBS := -lssl -lcrypto -lpthread -lm

usage: usage.c
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

clean:
	rm -f usage

.PHONY: clean

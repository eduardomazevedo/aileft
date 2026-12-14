CC ?= gcc
CFLAGS ?= -O3 -Wall -Wextra
PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
  OPENSSL_PREFIX := $(shell brew --prefix openssl@3 2>/dev/null)
  ifneq ($(OPENSSL_PREFIX),)
    CPPFLAGS += -I$(OPENSSL_PREFIX)/include
    LDFLAGS += -L$(OPENSSL_PREFIX)/lib
  endif
endif

LDLIBS := -lssl -lcrypto -lpthread -lm

aileft: aileft.c
	$(CC) $(CFLAGS) $(CPPFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

install: aileft
	mkdir -p $(BINDIR)
	install -m 755 aileft $(BINDIR)/aileft

uninstall:
	rm -f $(BINDIR)/aileft

clean:
	rm -f aileft

.PHONY: install uninstall clean

# sysgather - build, test and install.
CC      ?= cc
CFLAGS  ?= -std=c11 -O2
WARN     = -Wall -Wextra -Wshadow -Wpointer-arith
HARDEN   = -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
LDFLAGS += -pie
CPPFLAGS += -D_GNU_SOURCE -Isrc

PREFIX ?= /usr/local
BINDIR  = $(PREFIX)/bin

SRC = $(wildcard src/*.c)
OBJ = $(SRC:.c=.o)
BIN = sysgather

.PHONY: all clean install uninstall test

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) $(WARN) $(HARDEN) $(LDFLAGS) $(OBJ) -o $@

src/%.o: src/%.c
	$(CC) $(CFLAGS) $(WARN) $(HARDEN) $(CPPFLAGS) -c $< -o $@

test: tests/test_sg
	./tests/test_sg

tests/test_sg: tests/test_sg.c src/node.c src/util.c
	$(CC) $(CFLAGS) $(WARN) $(CPPFLAGS) tests/test_sg.c src/node.c src/util.c -o $@

clean:
	rm -f $(OBJ) $(BIN) tests/test_sg

install: $(BIN)
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 $(BIN) $(DESTDIR)$(BINDIR)/$(BIN)

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(BIN)

CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -Wpedantic -D_POSIX_C_SOURCE=200809L -Iinclude -g

all: server client keygen

server: src/server.c src/net.c src/crypto.c include/net.h include/crypto.h
	$(CC) $(CFLAGS) -o $@ src/server.c src/net.c src/crypto.c

client: src/client.c src/net.c src/crypto.c include/net.h include/crypto.h
	$(CC) $(CFLAGS) -o $@ src/client.c src/net.c src/crypto.c

keygen: src/keygen.c src/net.c src/crypto.c include/net.h include/crypto.h
	$(CC) $(CFLAGS) -o $@ src/keygen.c src/net.c src/crypto.c

test: all
	sh tests/run.sh

clean:
	rm -f server client keygen
	rm -rf keys data recus tests/work

.PHONY: all test clean

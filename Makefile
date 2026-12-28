CC      ?= ftlc
CFLAGS  := -std=c23 -Wall -Wextra -O3
BINARY  := portwhat
SRC     := portwhat.c

.PHONY: all build run clean

all: build

build:
	$(CC) $(CFLAGS) -o $(BINARY) $(SRC)

run:
	$(CC) run -std=c23 $(SRC)

clean:
	rm -f $(BINARY)

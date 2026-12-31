CC       ?= ftlc
CXXFLAGS := -std=c++23 -Wall -Wextra -O3
BINARY   := portwhat
SRC      := portwhat.cpp

.PHONY: all build run clean

all: build

build:
	$(CC) $(CXXFLAGS) -o $(BINARY) $(SRC)

run:
	$(CC) run -std=c++23 $(SRC)

clean:
	rm -f $(BINARY)

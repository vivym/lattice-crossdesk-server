# Standalone PoP verifier test (no xmake, no spdlog/sqlite/websocketpp).
#
#   make -C tests          # build + run (default target)
#
# Requirements: g++ with C++17 and OpenSSL 3.x development headers
# (libssl-dev). nlohmann/json 3.11.3 is vendored under thirdparty/ so the
# verifier can be compiled and tested without the xmake package cache.

CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -pthread
BUILD_DIR := build
OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
OPENSSL_LIBS := $(shell pkg-config --libs openssl 2>/dev/null || echo -lcrypto)
INCLUDES := -I. -I../src -Ithirdparty $(OPENSSL_CFLAGS)
SOURCES := ticket_pop_test.cpp ../src/ticket_verifier.cpp ../src/bridge_rendezvous.cpp
BINARY := $(BUILD_DIR)/ticket_pop_test

.PHONY: check clean
.DEFAULT_GOAL := check

$(BINARY): $(SOURCES) thirdparty/nlohmann/json.hpp
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(SOURCES) -o $@ $(OPENSSL_LIBS)

check: $(BINARY)
	./$(BINARY)

clean:
	rm -rf $(BUILD_DIR)

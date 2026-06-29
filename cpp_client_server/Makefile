CXX := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -O2 -Iinclude
BUILD_DIR := build

all: $(BUILD_DIR)/vpn_server $(BUILD_DIR)/vpn_client

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/vpn_server: src/vpn_server.cpp include/vpn_common.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) src/vpn_server.cpp -o $(BUILD_DIR)/vpn_server -pthread

$(BUILD_DIR)/vpn_client: src/vpn_client.cpp include/vpn_common.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) src/vpn_client.cpp -o $(BUILD_DIR)/vpn_client

clean:
	rm -rf $(BUILD_DIR) vpn_audit.log

.PHONY: all clean

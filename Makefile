CXX = g++
CXXFLAGS = -std=c++17 -Wall -pthread
LIBS = -lcrypto -lpthread
TARGET = behavior_scanner

OBJ_DIR = obj
OBJS = $(OBJ_DIR)/main.o \
	$(OBJ_DIR)/permission_check.o \
	$(OBJ_DIR)/pattern_check.o \
	$(OBJ_DIR)/hash_check.o \

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(OBJS) $(LIBS)

$(OBJ_DIR)/main.o: main.cpp modules/permission_check.hpp modules/pattern_check.hpp modules/hash_check.hpp | $(OBJ_DIR)
	$(CXX) $(CXXFLAGS) -c main.cpp -o $@

$(OBJ_DIR)/permission_check.o: modules/permission_check.cpp modules/permission_check.hpp | $(OBJ_DIR)
	$(CXX) $(CXXFLAGS) -c modules/permission_check.cpp -o $@

$(OBJ_DIR)/pattern_check.o: modules/pattern_check.cpp modules/pattern_check.hpp | $(OBJ_DIR)
	$(CXX) $(CXXFLAGS) -c modules/pattern_check.cpp -o $@

$(OBJ_DIR)/hash_check.o: modules/hash_check.cpp modules/hash_check.hpp | $(OBJ_DIR)
	$(CXX) $(CXXFLAGS) -c modules/hash_check.cpp -o $@

$(OBJ_DIR):
	mkdir -p $(OBJ_DIR)

clean:
	rm -f $(OBJS) $(TARGET)


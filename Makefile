CXX = g++
CXXFLAGS = -std=c++17 -Wall -pthread
LIBS = -lcrypto -lpthread
TARGET = behavior_scanner
OBJS = main.o permission_check.o pattern_check.o hash_check.o

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(OBJS) $(LIBS)

main.o: main.cpp modules/permission_check.hpp modules/pattern_check.hpp modules/hash_check.hpp
	$(CXX) $(CXXFLAGS) -c main.cpp

permission_check.o: modules/permission_check.cpp modules/permission_check.hpp
	$(CXX) $(CXXFLAGS) -c modules/permission_check.cpp

pattern_check.o: modules/pattern_check.cpp modules/pattern_check.hpp
	$(CXX) $(CXXFLAGS) -c modules/pattern_check.cpp

hash_check.o: modules/hash_check.cpp modules/hash_check.hpp
	$(CXX) $(CXXFLAGS) -c modules/hash_check.cpp

clean:
	rm -f $(OBJS) $(TARGET)


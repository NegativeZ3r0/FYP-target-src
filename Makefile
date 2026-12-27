CC ?= gcc
CXX ?= g++
CFLAGS ?= -Wall -Wextra -Iinclude -c
CXXFLAGS ?= -std=c++17 -Wall -Wextra -Iinclude -c

C_OBJS = packet_parser.o session_mgr.o ring_buffer.o metrics_codec.o
CPP_OBJS = route_table.o policy_engine.o stream_aggregator.o connection_pool.o

all: $(C_OBJS) $(CPP_OBJS)

packet_parser.o: src/packet_parser.c include/proto_core.h
	$(CC) $(CFLAGS) src/packet_parser.c -o packet_parser.o

session_mgr.o: src/session_mgr.c include/proto_core.h
	$(CC) $(CFLAGS) src/session_mgr.c -o session_mgr.o

ring_buffer.o: src/ring_buffer.c include/proto_core.h
	$(CC) $(CFLAGS) src/ring_buffer.c -o ring_buffer.o

metrics_codec.o: src/metrics_codec.c include/proto_core.h
	$(CC) $(CFLAGS) src/metrics_codec.c -o metrics_codec.o

route_table.o: src/route_table.cpp include/gw_engine.hpp
	$(CXX) $(CXXFLAGS) src/route_table.cpp -o route_table.o

policy_engine.o: src/policy_engine.cpp include/gw_engine.hpp
	$(CXX) $(CXXFLAGS) src/policy_engine.cpp -o policy_engine.o

stream_aggregator.o: src/stream_aggregator.cpp include/gw_engine.hpp
	$(CXX) $(CXXFLAGS) src/stream_aggregator.cpp -o stream_aggregator.o

connection_pool.o: src/connection_pool.cpp include/gw_engine.hpp
	$(CXX) $(CXXFLAGS) src/connection_pool.cpp -o connection_pool.o

clean:
	rm -f *.o

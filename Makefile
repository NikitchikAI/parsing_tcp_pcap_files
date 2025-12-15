CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -I./include
TARGET = pcap_tcp_counter


SRCDIR = src
INCDIR = include
BUILDDIR = build

SRCS = $(SRCDIR)/main.cpp $(SRCDIR)/pcap_parser.cpp
OBJS = $(SRCS:$(SRCDIR)/%.cpp=$(BUILDDIR)/%.o)

LIBS = -lpcap


all: $(BUILDDIR) $(TARGET)

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(OBJS) $(LIBS)

$(BUILDDIR)/%.o: $(SRCDIR)/%.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

clean:
	rm -rf $(BUILDDIR) $(TARGET)


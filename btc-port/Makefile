# ECyc-SIS verifier port — Bitcoin Core-style build (release: -O2)
CXX ?= g++
CC ?= gcc
CXXFLAGS = -O2 -std=c++17 -Wall -Wextra -Wshadow -g
CFLAGS = -O2 -Wall

all: ecyc_sis_verify

blake3.o blake3_dispatch.o blake3_portable.o: %.o: %.c blake3.h blake3_impl.h
	$(CC) $(CFLAGS) -c $< -o $@

blake3_sse2.o: blake3_sse2.c blake3_impl.h
	$(CC) $(CFLAGS) -msse2 -c $< -o $@

blake3_sse41.o: blake3_sse41.c blake3_impl.h
	$(CC) $(CFLAGS) -msse4.1 -c $< -o $@

blake3_avx2.o: blake3_avx2.c blake3_impl.h
	$(CC) $(CFLAGS) -mavx2 -c $< -o $@

blake3_avx512.o: blake3_avx512.c blake3_impl.h
	$(CC) $(CFLAGS) -mavx512f -mavx512vl -c $< -o $@

BLAKE3_OBJS = blake3.o blake3_dispatch.o blake3_portable.o blake3_sse2.o blake3_sse41.o blake3_avx2.o blake3_avx512.o

ecyc_sis_verify: src/ecyc_sis.cpp $(BLAKE3_OBJS) blake3.h
	$(CXX) $(CXXFLAGS) -I. src/ecyc_sis.cpp $(BLAKE3_OBJS) -o $@

check: all
	./ecyc_sis_verify selftest

clean:
	rm -f ecyc_sis_verify *.o

.PHONY: all check clean

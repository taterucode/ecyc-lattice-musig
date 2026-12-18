Command line used to find this crash:

/tmp/AFLplusplus-4.31c/afl-fuzz -i /home/z/my-project/ecyc-one/btc-port/fuzz/corpus -o /home/z/my-project/ecyc-one/btc-port/fuzz/out/20261211T153439Z -m none -t 3000+ -- /home/z/my-project/ecyc-one/btc-port/fuzz/harness_verify @@

If you can't reproduce a bug outside of afl-fuzz, be sure to set the same
memory limit. The limit used for this fuzzing session was 0 B.

Need a tool to minimize test cases before investigating the crashes or sending
them to a vendor? Check out the afl-tmin that comes with the fuzzer!

Found any cool bugs in open-source tools using afl-fuzz? If yes, please post
to https://github.com/AFLplusplus/AFLplusplus/issues/286 once the issues
 are fixed :)


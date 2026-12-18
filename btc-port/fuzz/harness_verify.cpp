// AFL++ fuzz harness — drives the REAL btc-port CLI path end to end:
// testcase bytes -> tmpfs transcript file -> the shipped `verify`
// subcommand (file read, hand-rolled JSON parse, transcript decode,
// full ECyc-SIS same-ring verify). No stubs, no copies of logic.
//
// Build + campaign driver: ../fuzz/run_campaign.sh
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern int ecyc_sis_main(int argc, char** argv);

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <transcript-bytes>\n", argv[0]);
        return 2;
    }
    FILE* in = fopen(argv[1], "rb");
    if (!in) return 2;
    static unsigned char buf[1 << 20];
    size_t n = fread(buf, 1, sizeof buf, in);
    fclose(in);

    // tmpfs drop so the real file-reading path is exercised verbatim
    const char* path = "/dev/shm/ecyc-fuzz-transcript.json";
    FILE* out = fopen(path, "wb");
    if (!out) { fprintf(stderr, "cannot open tmpfs drop\n"); return 2; }
    if (n) fwrite(buf, 1, n, out);
    fclose(out);

    static char a0[] = "ecyc_sis_verify";
    static char a1[] = "verify";
    char* av[3] = {a0, a1, const_cast<char*>(path)};
    // The verdict (ACCEPT/REJECT) is irrelevant to the harness: any
    // crash, abort, ASan/UBSan report, or hang IS the finding. The
    // return value only maps ACCEPT/REJECT, both healthy.
    ecyc_sis_main(3, av);
    return 0;
}

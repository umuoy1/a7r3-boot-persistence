struct staged_prerequisite {const char*path;unsigned bytes,uid,gid,mode;unsigned char hash[32];};
static const struct staged_prerequisite prerequisites[]={
{"/usr/bin/a7r-boot-guard.elf",52756,0,0,0555,{90,9,221,79,181,108,52,67,154,76,9,40,44,48,98,31,228,99,58,228,127,76,141,118,174,118,65,21,58,119,243,126}},
{"/tmp/profile",181,0,0,0444,{235,72,94,42,170,187,174,75,240,106,78,141,204,156,194,190,13,181,217,164,35,62,215,40,240,28,48,175,142,189,87,155}},
{"/usr/lib/liba7r_boot_owner.so",72396,0,0,0555,{28,1,111,237,152,215,51,109,248,140,121,11,231,242,243,33,76,219,71,23,215,252,186,18,7,139,234,129,2,77,104,106}},
{"/usr/lib/liba7r_exit_bridge.so",2368,0,0,0555,{57,18,246,133,102,240,194,220,26,182,228,99,5,105,35,38,124,28,40,251,133,141,106,4,247,210,48,43,249,185,145,22}},
};
#define SOURCE_NAME "libIMDB.a7r-candidate-00112233445566778899aabbccddeeff.so"
#define RETAINED_ORIGINAL "libIMDB.a7r-original-00112233445566778899aabbccddeeff.so"

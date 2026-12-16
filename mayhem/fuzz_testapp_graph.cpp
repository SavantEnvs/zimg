// libFuzzer harness for the bundled testapp's `graph` command (port of the legacy file-input
// target `testapp graph @@`).
//
// The input is a JSON graph spec. It is written to a scratch file and handed to the testapp's own
// entry point, graph_main(), exactly like `testapp graph --times 1 --threads 1 <spec>`: the JSON
// parser (src/testcommon/json.cpp), the spec decoder (src/testapp/graphapp.cpp) and a full run of the
// built graph (GraphBuilder, including filters the C API does not expose, e.g. "unresize").
// --times 1 --threads 1 pins it to one run on one thread (the default loops 100x over 1..nproc
// threads). graph_main catches every exception itself and returns an error code.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

#include "apps.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const char *tmpdir = std::getenv("TMPDIR");
	std::string path = std::string(tmpdir && *tmpdir ? tmpdir : "/tmp") + "/zimg-graph-XXXXXX";
	int fd = mkstemp(&path[0]);
	if (fd < 0)
		return 0;
	FILE *f = fdopen(fd, "wb");
	if (!f) {
		close(fd);
		unlink(path.c_str());
		return 0;
	}
	if (size)
		fwrite(data, 1, size, f);
	fclose(f);

	// A spec's "cpu" key selects an ISA that zimg then runs without checking the CPU. On a host that
	// lacks any ISA the spec can name (up to avx512_clx), `--cpu auto` overrides it so the input
	// cannot die with SIGILL; on a host that has them all, the spec keeps control of the CPU type.
	__builtin_cpu_init();
	static const bool all_isas = __builtin_cpu_supports("avx2") && __builtin_cpu_supports("fma") &&
	                             __builtin_cpu_supports("f16c") && __builtin_cpu_supports("avx512f") &&
	                             __builtin_cpu_supports("avx512cd") && __builtin_cpu_supports("avx512vl") &&
	                             __builtin_cpu_supports("avx512bw") && __builtin_cpu_supports("avx512dq") &&
	                             __builtin_cpu_supports("avx512vnni");

	char arg0[] = "graph", times[] = "--times", one_a[] = "1", threads[] = "--threads", one_b[] = "1";
	char cpu_opt[] = "--cpu", cpu_auto[] = "auto";
	char *argv[] = { arg0, times, one_a, threads, one_b, cpu_opt, cpu_auto, &path[0], nullptr };
	if (all_isas) {
		argv[5] = &path[0];
		argv[6] = nullptr;
		graph_main(6, argv);
	} else {
		graph_main(8, argv);
	}

	unlink(path.c_str());
	return 0;
}

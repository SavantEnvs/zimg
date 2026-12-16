// libFuzzer harness for the bundled testapp's BMP input path (`testapp resize bmp@<file> ...`).
//
// Input layout: byte 0 = output width - 1, byte 1 = output height - 1, byte 2 selects the working
// pixel format (byte/word/half/float; word reaches the u16 resizers) and the CPU type
// (none/auto/avx2/avx512); the rest is the .bmp file. It is written to a scratch file and handed to
// the testapp's own entry point, resize_main(), as
//   resize --format <fmt> --cpu <cpu> bmp@<in> <out> <w> <h>
// which parses the bitmap (src/testcommon/win32_bitmap.cpp, over mmap), unpacks it into planes
// (src/testapp/frame.cpp) and runs the resize kernels. resize_main catches every exception itself.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include "apps.h"

namespace {

std::string scratch_path(const char *tag)
{
	const char *tmpdir = std::getenv("TMPDIR");
	return std::string(tmpdir && *tmpdir ? tmpdir : "/tmp") + "/zimg-" + tag + "-XXXXXX";
}

int32_t le32(const uint8_t *p)
{
	return static_cast<int32_t>(static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
	                            (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24));
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char *formats[] = { "byte", "word", "half", "float" };
	static const char *cpus[] = { "none", "auto", "avx2", "avx512" };

	if (size < 3)
		return -1;
	unsigned w_out = 1u + data[0];
	unsigned h_out = 1u + data[1];
	const char *fmt = formats[data[2] & 3];
	const char *cpu = cpus[(data[2] >> 2) & 3];
	// The testapp (like zimg) runs an explicitly named ISA's kernels without checking the CPU, so an
	// ISA the host lacks falls back to "auto" rather than dying with SIGILL.
	__builtin_cpu_init();
	if (std::strcmp(cpu, "avx2") == 0 && !(__builtin_cpu_supports("avx2") && __builtin_cpu_supports("fma") && __builtin_cpu_supports("f16c")))
		cpu = "auto";
	if (std::strcmp(cpu, "avx512") == 0 && !(__builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512cd") &&
	                                       __builtin_cpu_supports("avx512vl") && __builtin_cpu_supports("avx512bw") &&
	                                       __builtin_cpu_supports("avx512dq")))
		cpu = "auto";
	const uint8_t *bmp = data + 3;
	size_t bmp_size = size - 3;

	// The testapp allocates full planar frames of the header's width x height before it reads a
	// single pixel. Frames above 4 Mpx only exhaust the fuzzer's memory limit, so they are skipped
	// (BITMAPINFOHEADER biWidth/biHeight at offsets 18/22).
	if (bmp_size >= 26) {
		int64_t w = le32(bmp + 18), h = le32(bmp + 22);
		if (w < 0) w = -w;
		if (h < 0) h = -h;
		if (w * h > (int64_t{ 1 } << 22))
			return -1;
	}

	std::string in = scratch_path("bmp-in");
	int fd = mkstemp(&in[0]);
	if (fd < 0)
		return 0;
	FILE *f = fdopen(fd, "wb");
	if (!f) {
		close(fd);
		unlink(in.c_str());
		return 0;
	}
	if (bmp_size)
		fwrite(bmp, 1, bmp_size, f);
	fclose(f);

	std::string out = scratch_path("bmp-out");
	int ofd = mkstemp(&out[0]);
	if (ofd < 0) {
		unlink(in.c_str());
		return 0;
	}
	close(ofd);

	std::string inspec = "bmp@" + in;
	std::string ws = std::to_string(w_out), hs = std::to_string(h_out);
	char arg0[] = "resize", fmt_opt[] = "--format", cpu_opt[] = "--cpu";
	char *argv[] = { arg0, fmt_opt, const_cast<char *>(fmt), cpu_opt, const_cast<char *>(cpu),
	                 &inspec[0], &out[0], &ws[0], &hs[0], nullptr };
	resize_main(9, argv);

	unlink(in.c_str());
	unlink(out.c_str());
	return 0;
}

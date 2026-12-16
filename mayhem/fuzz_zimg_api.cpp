// libFuzzer harness for zimg's public C API: zimg_filter_graph_build + zimg_filter_graph_process.
//
// The input picks a source and a destination zimg_image_format (size, pixel type, depth, range,
// color family, subsampling, matrix/transfer/primaries, field parity, chroma location, active
// region, alpha) and the graph builder params (resample filters + params, dither type incl. error
// diffusion, CPU type: C, SSE2, AVX2, AVX-512, auto), then the rest of the input fills the source
// planes. Every value is handed to zimg unchecked; zimg's own validation rejects bad formats.
//
// Only the image size is bounded (1..256 per side): buffers are allocated for the requested size,
// and bigger frames only cost memory/time without reaching other code.
//
// Each plane is allocated as exactly stride*height bytes with a 64-byte aligned start and a stride
// rounded to 64 bytes -- the alignment zimg's API requires (zimg.h, zimg_image_buffer) -- so a
// SIMD kernel reading or writing past the end of a plane hits ASan's redzone.
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>
#include "zimg.h"

namespace {

const unsigned kCpu[] = {
	ZIMG_CPU_NONE, ZIMG_CPU_AUTO, ZIMG_CPU_AUTO_64B, ZIMG_CPU_X86_SSE, ZIMG_CPU_X86_SSE2,
	ZIMG_CPU_X86_AVX, ZIMG_CPU_X86_F16C, ZIMG_CPU_X86_AVX2, ZIMG_CPU_X86_AVX512F,
	ZIMG_CPU_X86_AVX512_SKX, ZIMG_CPU_X86_AVX512_CLX,
};

// zimg trusts an explicit cpu_type and runs that ISA's kernels unconditionally (only the AUTO
// values query the CPU), so selecting an ISA the host lacks is a caller error, not a library bug.
// Explicit types the host does not support fall back to ZIMG_CPU_AUTO.
unsigned host_supported(unsigned cpu)
{
	__builtin_cpu_init();
	bool avx512 = __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512cd") &&
	              __builtin_cpu_supports("avx512vl") && __builtin_cpu_supports("avx512bw") &&
	              __builtin_cpu_supports("avx512dq");
	bool ok = true;
	switch (cpu) {
	case ZIMG_CPU_X86_AVX: ok = __builtin_cpu_supports("avx"); break;
	case ZIMG_CPU_X86_F16C: ok = __builtin_cpu_supports("avx") && __builtin_cpu_supports("f16c"); break;
	case ZIMG_CPU_X86_AVX2: ok = __builtin_cpu_supports("avx2") && __builtin_cpu_supports("fma") && __builtin_cpu_supports("f16c"); break;
	case ZIMG_CPU_X86_AVX512F:
	case ZIMG_CPU_X86_AVX512_SKX: ok = avx512; break;
	case ZIMG_CPU_X86_AVX512_CLX: ok = avx512 && __builtin_cpu_supports("avx512vnni"); break;
	default: break;
	}
	return ok ? cpu : static_cast<unsigned>(ZIMG_CPU_AUTO);
}

double consume_param(FuzzedDataProvider &p)
{
	switch (p.ConsumeIntegralInRange<int>(0, 3)) {
	case 0: return NAN;                                       // "use default"
	case 1: return p.ConsumeIntegralInRange<int>(-8, 16);     // small integers (e.g. lanczos taps)
	case 2: return p.ConsumeFloatingPointInRange<double>(-2.0, 2.0);
	default: return p.ConsumeFloatingPoint<double>();
	}
}

double consume_region(FuzzedDataProvider &p, double extent)
{
	switch (p.ConsumeIntegralInRange<int>(0, 2)) {
	case 0: return NAN;
	case 1: return p.ConsumeFloatingPointInRange<double>(-extent, 2.0 * extent);
	default: return p.ConsumeFloatingPoint<double>();
	}
}

void consume_format(FuzzedDataProvider &p, zimg_image_format &f)
{
	zimg_image_format_default(&f, ZIMG_API_VERSION);
	f.width = p.ConsumeIntegralInRange<unsigned>(1, 256);
	f.height = p.ConsumeIntegralInRange<unsigned>(1, 256);
	f.pixel_type = static_cast<zimg_pixel_type_e>(p.ConsumeIntegralInRange<int>(0, 3));
	f.subsample_w = p.ConsumeIntegralInRange<unsigned>(0, 2);
	f.subsample_h = p.ConsumeIntegralInRange<unsigned>(0, 2);
	f.color_family = static_cast<zimg_color_family_e>(p.ConsumeIntegralInRange<int>(0, 2));
	f.matrix_coefficients = static_cast<zimg_matrix_coefficients_e>(p.ConsumeIntegralInRange<int>(0, 17));
	f.transfer_characteristics = static_cast<zimg_transfer_characteristics_e>(p.ConsumeIntegralInRange<int>(1, 18));
	f.color_primaries = static_cast<zimg_color_primaries_e>(p.ConsumeIntegralInRange<int>(1, 22));
	f.depth = p.ConsumeIntegralInRange<unsigned>(0, 32);
	f.pixel_range = static_cast<zimg_pixel_range_e>(p.ConsumeIntegralInRange<int>(0, 1));
	f.field_parity = static_cast<zimg_field_parity_e>(p.ConsumeIntegralInRange<int>(0, 2));
	f.chroma_location = static_cast<zimg_chroma_location_e>(p.ConsumeIntegralInRange<int>(0, 5));
	f.alpha = static_cast<zimg_alpha_type_e>(p.ConsumeIntegralInRange<int>(0, 2));
	if (p.ConsumeBool()) {
		f.active_region.left = consume_region(p, f.width);
		f.active_region.top = consume_region(p, f.height);
		f.active_region.width = consume_region(p, f.width);
		f.active_region.height = consume_region(p, f.height);
	}
}

unsigned pixel_size(zimg_pixel_type_e type)
{
	switch (type) {
	case ZIMG_PIXEL_BYTE: return 1;
	case ZIMG_PIXEL_WORD: return 2;
	case ZIMG_PIXEL_HALF: return 2;
	default: return 4;
	}
}

struct Planes {
	void *data[4] = {};
	ptrdiff_t stride[4] = {};
	size_t size[4] = {};

	Planes(const zimg_image_format &f)
	{
		unsigned planes = f.color_family == ZIMG_COLOR_GREY ? 1 : 3;
		for (unsigned i = 0; i < 4; ++i) {
			bool present = i < planes || (i == 3 && f.alpha != ZIMG_ALPHA_NONE);
			if (!present)
				continue;
			bool chroma = i == 1 || i == 2;
			unsigned w = chroma ? f.width >> f.subsample_w : f.width;
			unsigned h = chroma ? f.height >> f.subsample_h : f.height;
			size_t row = static_cast<size_t>(w) * pixel_size(f.pixel_type);
			stride[i] = static_cast<ptrdiff_t>((row + 63) & ~static_cast<size_t>(63));
			size[i] = static_cast<size_t>(stride[i]) * h;
			data[i] = size[i] ? std::aligned_alloc(64, size[i]) : nullptr;
			if (data[i])
				std::memset(data[i], 0, size[i]);
		}
	}

	~Planes()
	{
		for (void *p : data)
			std::free(p);
	}
};

} // namespace


extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	FuzzedDataProvider p(data, size);

	zimg_image_format src_format, dst_format;
	zimg_graph_builder_params params;

	consume_format(p, src_format);
	consume_format(p, dst_format);

	zimg_graph_builder_params_default(&params, ZIMG_API_VERSION);
	params.resample_filter = static_cast<zimg_resample_filter_e>(p.ConsumeIntegralInRange<int>(0, 6));
	params.filter_param_a = consume_param(p);
	params.filter_param_b = consume_param(p);
	params.resample_filter_uv = static_cast<zimg_resample_filter_e>(p.ConsumeIntegralInRange<int>(0, 6));
	params.filter_param_a_uv = consume_param(p);
	params.filter_param_b_uv = consume_param(p);
	params.dither_type = static_cast<zimg_dither_type_e>(p.ConsumeIntegralInRange<int>(0, 3));
	params.cpu_type = static_cast<zimg_cpu_type_e>(host_supported(p.PickValueInArray(kCpu)));
	if (p.ConsumeBool())
		params.nominal_peak_luminance = p.ConsumeFloatingPointInRange<double>(-100.0, 20000.0);
	params.allow_approximate_gamma = p.ConsumeBool();
	params.scene_referred = p.ConsumeBool();
	params.chromatic_adaptation = p.ConsumeBool();

	// The last error is thread-local library state; reset it so each input starts clean.
	zimg_clear_last_error();

	zimg_filter_graph *graph = zimg_filter_graph_build(&src_format, &dst_format, &params);
	if (!graph) {
		zimg_clear_last_error();
		return 0;
	}

	size_t tmp_size = 0;
	if (zimg_filter_graph_get_tmp_size(graph, &tmp_size) == ZIMG_ERROR_SUCCESS) {
		Planes src(src_format), dst(dst_format);
		void *tmp = std::aligned_alloc(64, ((tmp_size ? tmp_size : 1) + 63) & ~static_cast<size_t>(63));

		// Fill the source planes with the remaining input bytes (repeated) so pixel values are fuzzed.
		std::vector<uint8_t> rest = p.ConsumeRemainingBytes<uint8_t>();
		for (unsigned i = 0; i < 4; ++i) {
			if (!src.data[i] || rest.empty())
				continue;
			uint8_t *d = static_cast<uint8_t *>(src.data[i]);
			for (size_t off = 0; off < src.size[i]; off += rest.size())
				std::memcpy(d + off, rest.data(), std::min(rest.size(), src.size[i] - off));
		}

		zimg_image_buffer_const src_buf = { ZIMG_API_VERSION };
		zimg_image_buffer dst_buf = { ZIMG_API_VERSION };
		for (unsigned i = 0; i < 4; ++i) {
			src_buf.plane[i].data = src.data[i];
			src_buf.plane[i].stride = src.stride[i];
			src_buf.plane[i].mask = ZIMG_BUFFER_MAX;
			dst_buf.plane[i].data = dst.data[i];
			dst_buf.plane[i].stride = dst.stride[i];
			dst_buf.plane[i].mask = ZIMG_BUFFER_MAX;
		}

		if (tmp)
			zimg_filter_graph_process(graph, &src_buf, &dst_buf, tmp, nullptr, nullptr, nullptr, nullptr);
		std::free(tmp);
	}

	zimg_filter_graph_free(graph);
	zimg_clear_last_error();
	return 0;
}

// clang --target=wasm32 -O2 -nostdlib -Wl,--no-entry -Wl,--export-memory \
//   -o filter.wasm filter.c
// Each hook gets a fresh instance; no guest deallocator is needed.
#include <stdint.h>

static char input[65536];

__attribute__((export_name("qora_alloc")))
char *allocate(uint32_t size) {
    return size <= sizeof input ? input : 0;
}

#define JSON_RESULT(s) (((uint64_t)(uintptr_t)(s) << 32) | (sizeof(s) - 1))

__attribute__((export_name("qora_request_v1")))
uint64_t request(const char *json, uint32_t size) {
    // For non-constant decisions parse json[0..size] with a JSON library.
    return JSON_RESULT("{\"set\":{\"x-via\":\"qora-wasm\"},\"context\":\"seen\"}");
}

__attribute__((export_name("qora_response_v1")))
uint64_t response(const char *json, uint32_t size) {
    return JSON_RESULT("{\"set\":{\"x-filter\":\"v1\"}}");
}

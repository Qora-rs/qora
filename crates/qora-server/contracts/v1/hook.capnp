@0xdfd513ef5a3c9ff4;

# Both byte strings carry the same UTF-8 JSON as the WASM v1 ABI.
interface Middleware {
  invoke @0 (input :Data) -> (output :Data);
}

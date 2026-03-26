fn main() {
    cc::Build::new()
        .file("c-src/signature_engine.c")
        .compile("signature_engine");
}

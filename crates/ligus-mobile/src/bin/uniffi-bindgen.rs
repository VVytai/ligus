//! `cargo run -p ligus-mobile --features bindgen --bin uniffi-bindgen --
//! generate --library <lib> --language kotlin --out-dir <dir>`.
fn main() {
    uniffi::uniffi_bindgen_main()
}

// The provider program links libesdm_es_ext; meson names its build directory.
// The library target and its unit tests link nothing of the ESDM.
//
// The declarations of the API come from its header through bindgen, so that
// a change of struct esdm_es_ext_plugin cannot go unnoticed here.
use std::env;
use std::error::Error;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-env-changed=ESDM_ES_EXT_LIB_DIR");
    if let Ok(dir) = env::var("ESDM_ES_EXT_LIB_DIR") {
        println!("cargo:rustc-link-arg-bins=-L{dir}");
    }
    println!("cargo:rustc-link-arg-bins=-lesdm_es_ext");

    // In the tree the header is one directory up; an installed one is named
    println!("cargo:rerun-if-env-changed=ESDM_ES_EXT_INCLUDE_DIR");
    let include = match env::var("ESDM_ES_EXT_INCLUDE_DIR") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => PathBuf::from(env::var("CARGO_MANIFEST_DIR")?).join(".."),
    };
    let header = include.join("esdm_es_ext.h");
    println!("cargo:rerun-if-changed={}", header.display());

    let bindings = bindgen::Builder::default()
        .header(header.to_str().ok_or("path of the header is not UTF-8")?)
        .allowlist_type("esdm_es_ext_plugin")
        .allowlist_function("esdm_es_ext_provider_main")
        .allowlist_var("ESDM_ES_EXT_.*")
        .generate()?;
    let out = PathBuf::from(env::var("OUT_DIR")?).join("esdm_es_ext.rs");
    bindings.write_to_file(out)?;
    Ok(())
}

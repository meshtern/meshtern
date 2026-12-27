fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = tonic_prost_build::Config::new();
    config.type_attribute(
        "meshtern.control.v1.Scope",
        "#[derive(serde::Serialize,serde::Deserialize)]",
    );
    config.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    tonic_prost_build::configure()
        .build_server(cfg!(feature = "center"))
        .compile_with_config(config, &["../../proto/control.proto"], &["../../proto"])?;
    println!("cargo:rerun-if-changed=../../proto/control.proto");
    Ok(())
}

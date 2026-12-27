mod edge;

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "meshtern-agent", version, about = "MeshTern edge agent")]
struct Options {
    /// Device state directory.
    #[arg(
        long,
        env = "MESHTERN_HOME",
        default_value = ".meshtern",
        global = true
    )]
    home: PathBuf,
    #[command(subcommand)]
    command: edge::Command,
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    meshtern::client::configure_tls();
    let options = Options::parse();
    options.command.run(options.home).await
}

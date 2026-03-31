use aysnmp::discover::device_from_discovered_ip;
use clap::Parser;

/// Create an initial aycallhome-format JSON file from a list of IP addresses.
#[derive(Parser)]
#[command(name = "make-snmp-bootstrap")]
struct Cli {
    /// IP addresses to include in the bootstrap file
    #[arg(required = true)]
    addresses: Vec<String>,

    /// Output file path (defaults to stdout)
    #[arg(short, long)]
    output: Option<String>,
}

fn main() {
    let cli = Cli::parse();

    let devices: Vec<aycallhome::Device> = cli
        .addresses
        .iter()
        .map(|ip| device_from_discovered_ip(ip))
        .collect();

    let json = serde_json::to_string_pretty(&devices).expect("failed to serialize devices");

    if let Some(path) = &cli.output {
        std::fs::write(path, &json).expect("failed to write output file");
    } else {
        println!("{json}");
    }
}

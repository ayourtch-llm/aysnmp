use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use clap::{Parser, Subcommand};
use tokio::sync::Semaphore;
use tracing::{info, warn};

use aysnmp::discover::{device_from_discovered_ip, extract_new_neighbor_ips, probe_ips};
use aysnmp::status::get_device_interface_status;
use aysnmp::types::{
    AuthAlgorithm, DeviceStatus, PrivAlgorithm, SnmpCredential, SnmpCredentialProvider,
    SnmpVersion,
};
use aysnmp::walk::snmp_walk;

// ─── Credential args (shared across subcommands) ─────────────────────────────

#[derive(clap::Args, Debug, Clone)]
struct CredentialArgs {
    /// SNMPv2c community string (required unless --v3-user is provided)
    #[arg(long)]
    community: Option<String>,

    /// SNMPv3 username (if set, v3 is used and --community is ignored)
    #[arg(long)]
    v3_user: Option<String>,

    /// SNMPv3 authentication algorithm (MD5, SHA1)
    #[arg(long)]
    v3_auth_algo: Option<AuthAlgorithm>,

    /// SNMPv3 authentication password
    #[arg(long)]
    v3_auth_pass: Option<String>,

    /// SNMPv3 privacy algorithm (DES, AES-128)
    #[arg(long)]
    v3_priv_algo: Option<PrivAlgorithm>,

    /// SNMPv3 privacy password
    #[arg(long)]
    v3_priv_pass: Option<String>,
}

impl CredentialArgs {
    /// Build an `SnmpVersion` from these args, or exit with an error message.
    fn to_snmp_version(&self) -> SnmpVersion {
        if let Some(ref user) = self.v3_user {
            SnmpVersion::V3 {
                user: user.clone(),
                auth_algorithm: self.v3_auth_algo.clone(),
                auth_password: self.v3_auth_pass.clone(),
                priv_algorithm: self.v3_priv_algo.clone(),
                priv_password: self.v3_priv_pass.clone(),
            }
        } else if let Some(ref community) = self.community {
            SnmpVersion::V2c {
                community: community.clone(),
            }
        } else {
            eprintln!("error: either --community or --v3-user must be provided");
            std::process::exit(1);
        }
    }
}

// ─── CLI definition ───────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(name = "aysnmp", about = "SNMP querier CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Perform an SNMP walk on a single device and print results
    Walk {
        /// Target IP address
        #[arg(long)]
        target: String,

        /// Starting OID for the walk
        #[arg(long)]
        oid: String,

        /// SNMP timeout in milliseconds
        #[arg(long, default_value = "5000")]
        timeout: u64,

        #[command(flatten)]
        creds: CredentialArgs,
    },

    /// Get device interface status and print as JSON
    Status {
        /// Target IP address
        #[arg(long)]
        target: String,

        /// SNMP timeout in milliseconds
        #[arg(long, default_value = "5000")]
        timeout: u64,

        /// Also discover IP addresses assigned to interfaces
        #[arg(long, default_value_t = false)]
        include_addresses: bool,

        #[command(flatten)]
        creds: CredentialArgs,
    },

    /// Bulk-poll a fleet of devices and save results to a URL
    Bulk {
        /// Source URL(s) containing Vec<Device> JSON (repeatable)
        #[arg(long = "source-url", required = true)]
        source_urls: Vec<String>,

        /// Output URL to write Vec<DeviceStatus> JSON
        #[arg(long)]
        output_url: String,

        /// Number of parallel device polls
        #[arg(long, default_value_t = 10)]
        parallel: usize,

        /// IP version selection policy (v4-only, prefer-v4, prefer-v6, v6-only)
        #[arg(long, default_value = "prefer-v6")]
        ip_policy: String,

        /// Timeout (ms) for the initial SYS_NAME probe
        #[arg(long, default_value_t = 200)]
        start_timeout: u64,

        /// Timeout (ms) for subsequent walks after probe succeeds
        #[arg(long, default_value_t = 500)]
        main_timeout: u64,

        /// Also discover IP addresses assigned to interfaces
        #[arg(long, default_value_t = false)]
        include_addresses: bool,

        /// Enable network discovery: after each polling round, probe neighbor
        /// IPs found via CDP/LLDP and add responsive ones to the next round.
        /// The growing device list is written to this URL after each round.
        #[arg(long)]
        discover: Option<String>,

        #[command(flatten)]
        creds: CredentialArgs,
    },
}

// ─── CLI SnmpCredentialProvider ───────────────────────────────────────────────

/// A credential provider that returns the same credential for every target,
/// caching it internally.
struct CliCredentialProvider {
    version: SnmpVersion,
    main_timeout: Duration,
    cache: RwLock<HashMap<String, SnmpCredential>>,
}

impl CliCredentialProvider {
    fn new(version: SnmpVersion, main_timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            version,
            main_timeout,
            cache: RwLock::new(HashMap::new()),
        })
    }
}

impl SnmpCredentialProvider for CliCredentialProvider {
    fn get_snmp_credential(&self, target: &str) -> Option<SnmpCredential> {
        // Check cache first
        {
            let cache = self.cache.read().expect("cache read lock poisoned");
            if let Some(cred) = cache.get(target) {
                return Some(cred.clone());
            }
        }
        // Build a new credential and cache it
        let mut cred = SnmpCredential::new(self.version.clone());
        cred.timeout = self.main_timeout;
        {
            let mut cache = self.cache.write().expect("cache write lock poisoned");
            cache.insert(target.to_string(), cred.clone());
        }
        Some(cred)
    }
}

// ─── IP version selection ─────────────────────────────────────────────────────

/// Attempt a SYS_NAME probe against `ip` with the given timeout.
/// Returns `Some(sys_name)` if the probe succeeds (where `sys_name` may be
/// empty if the value is not a string), `None` on failure.
async fn probe_sys_name(ip: &str, version: &SnmpVersion, timeout_ms: u64) -> Option<String> {
    let mut cred = SnmpCredential::new(version.clone());
    cred.timeout = Duration::from_millis(timeout_ms);

    match snmp_walk(ip, &cred, aysnmp::oids::SYS_NAME).await {
        Ok(map) => {
            // Extract the sysName string from the first entry, if available.
            let name = map.values().next().and_then(|v| {
                use aysnmp::types::SnmpValue;
                match v {
                    SnmpValue::Bytes(b) => Some(String::from_utf8_lossy(b).into_owned()),
                    SnmpValue::Oid(o) => Some(o.to_string()),
                    SnmpValue::IpAddress(s) => Some(s.clone()),
                    _ => None,
                }
            }).unwrap_or_default();
            Some(name)
        }
        Err(e) => {
            warn!(ip = ip, "SYS_NAME probe failed: {}", e);
            None
        }
    }
}

/// Given a device and an IP policy, return `(ip, sys_name)` to use (or None to skip).
/// Performs sequential probes as described in spec.
/// The returned `sys_name` is the value retrieved during the probe.
async fn select_ip(
    device: &aycallhome::Device,
    ip_policy: &str,
    version: &SnmpVersion,
    start_timeout_ms: u64,
) -> Option<(String, String)> {
    let v4 = device.last_ipv4.as_deref();
    let v6 = device.last_ipv6.as_deref();

    match ip_policy {
        "v4-only" => {
            let ip = v4?;
            probe_sys_name(ip, version, start_timeout_ms)
                .await
                .map(|name| (ip.to_string(), name))
        }
        "v6-only" => {
            let ip = v6?;
            probe_sys_name(ip, version, start_timeout_ms)
                .await
                .map(|name| (ip.to_string(), name))
        }
        "prefer-v4" => {
            if let Some(ip4) = v4 {
                if let Some(name) = probe_sys_name(ip4, version, start_timeout_ms).await {
                    return Some((ip4.to_string(), name));
                }
            }
            if let Some(ip6) = v6 {
                if let Some(name) = probe_sys_name(ip6, version, start_timeout_ms).await {
                    return Some((ip6.to_string(), name));
                }
            }
            None
        }
        "prefer-v6" => {
            if let Some(ip6) = v6 {
                if let Some(name) = probe_sys_name(ip6, version, start_timeout_ms).await {
                    return Some((ip6.to_string(), name));
                }
            }
            if let Some(ip4) = v4 {
                if let Some(name) = probe_sys_name(ip4, version, start_timeout_ms).await {
                    return Some((ip4.to_string(), name));
                }
            }
            None
        }
        other => {
            warn!("unknown ip-policy '{}', treating as v4-only", other);
            let ip = v4?;
            probe_sys_name(ip, version, start_timeout_ms)
                .await
                .map(|name| (ip.to_string(), name))
        }
    }
}

// ─── Entry point ──────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    ayurl::init_tracing();
    let cli = Cli::parse();

    match cli.command {
        // ── walk ──────────────────────────────────────────────────────────────
        Commands::Walk { target, oid, timeout, creds } => {
            let version = creds.to_snmp_version();
            let mut credential = SnmpCredential::new(version);
            credential.timeout = Duration::from_millis(timeout);

            match snmp_walk(&target, &credential, &oid).await {
                Ok(map) => {
                    for (k, v) in &map {
                        println!("{} = {}", k, v);
                    }
                }
                Err(e) => {
                    eprintln!("walk error: {}", e);
                    std::process::exit(1);
                }
            }
        }

        // ── status ────────────────────────────────────────────────────────────
        Commands::Status { target, timeout, include_addresses, creds } => {
            let version = creds.to_snmp_version();
            let mut credential = SnmpCredential::new(version);
            credential.timeout = Duration::from_millis(timeout);

            match get_device_interface_status(&target, &credential, None, include_addresses).await {
                Ok(status) => {
                    let json = serde_json::to_string_pretty(&status)
                        .expect("serialization failed");
                    println!("{}", json);
                }
                Err(e) => {
                    eprintln!("status error: {}", e);
                    std::process::exit(1);
                }
            }
        }

        // ── bulk ──────────────────────────────────────────────────────────────
        Commands::Bulk {
            source_urls,
            output_url,
            parallel,
            ip_policy,
            start_timeout,
            main_timeout,
            include_addresses,
            discover,
            creds,
        } => {
            let version = creds.to_snmp_version();
            let provider =
                CliCredentialProvider::new(version.clone(), Duration::from_millis(main_timeout));

            // ── Fetch all devices from source URLs ────────────────────────────
            let mut all_devices: Vec<aycallhome::Device> = Vec::new();
            for url in &source_urls {
                info!("fetching devices from {}", url);
                match ayurl::get(url).await {
                    Ok(response) => match response.bytes().await {
                        Ok(bytes) => {
                            match serde_json::from_slice::<Vec<aycallhome::Device>>(&bytes) {
                                Ok(devices) => {
                                    info!("loaded {} devices from {}", devices.len(), url);
                                    all_devices.extend(devices);
                                }
                                Err(e) => {
                                    warn!("failed to parse devices from {}: {}", url, e);
                                }
                            }
                        }
                        Err(e) => {
                            warn!("failed to read response from {}: {}", url, e);
                        }
                    },
                    Err(e) => {
                        warn!("failed to fetch {}: {}", url, e);
                    }
                }
            }

            info!("total devices loaded: {}", all_devices.len());

            // ── Deduplicate by target IP address (after IP version selection).
            //    Per spec: determine candidate IP for each device based on
            //    ip_policy, skip devices with no matching IP, then keep the
            //    entry with the most recent last_seen timestamp for the
            //    selected address family. ─────────────────────────────────────

            /// Determine the candidate IP for a device based on the policy,
            /// without probing. Returns (ip, is_v4) or None if no IP is available.
            fn candidate_ip(
                device: &aycallhome::Device,
                ip_policy: &str,
            ) -> Option<(String, bool)> {
                let v4 = device.last_ipv4.as_deref();
                let v6 = device.last_ipv6.as_deref();
                match ip_policy {
                    "v4-only" => v4.map(|ip| (ip.to_string(), true)),
                    "v6-only" => v6.map(|ip| (ip.to_string(), false)),
                    "prefer-v4" => {
                        if let Some(ip) = v4 {
                            Some((ip.to_string(), true))
                        } else {
                            v6.map(|ip| (ip.to_string(), false))
                        }
                    }
                    "prefer-v6" | _ => {
                        if let Some(ip) = v6 {
                            Some((ip.to_string(), false))
                        } else {
                            v4.map(|ip| (ip.to_string(), true))
                        }
                    }
                }
            }

            // Deduplicate: key = candidate IP, value = (device, last_seen_for_family)
            fn dedup_devices(
                devices: Vec<aycallhome::Device>,
                ip_policy: &str,
            ) -> Vec<aycallhome::Device> {
                let mut by_ip: HashMap<String, aycallhome::Device> = HashMap::new();
                for device in devices {
                    let Some((ip, is_v4)) = candidate_ip(&device, ip_policy) else {
                        continue;
                    };
                    let new_ts = if is_v4 {
                        device.last_seen_ipv4
                    } else {
                        device.last_seen_ipv6
                    };
                    let entry = by_ip.entry(ip).or_insert_with(|| device.clone());
                    let existing_ts = if is_v4 {
                        entry.last_seen_ipv4
                    } else {
                        entry.last_seen_ipv6
                    };
                    if new_ts > existing_ts {
                        *entry = device;
                    }
                }
                by_ip.into_values().collect()
            }

            /// Poll a batch of devices and return their DeviceStatus results.
            async fn poll_devices(
                devices: Vec<aycallhome::Device>,
                ip_policy: &str,
                version: &SnmpVersion,
                provider_arc: Arc<dyn SnmpCredentialProvider>,
                parallel: usize,
                start_timeout: u64,
                main_timeout: u64,
                include_addresses: bool,
            ) -> Vec<DeviceStatus> {
                let semaphore = Arc::new(Semaphore::new(parallel));
                let mut tasks = Vec::new();

                for device in devices {
                    let sem = semaphore.clone();
                    let prov = provider_arc.clone();
                    let policy = ip_policy.to_string();
                    let ver = version.clone();
                    let start_to = start_timeout;
                    let main_to = main_timeout;
                    let incl_addrs = include_addresses;

                    let task = tokio::spawn(async move {
                        let _permit = sem.acquire().await.expect("semaphore closed");

                        let (ip, probed_sys_name) =
                            match select_ip(&device, &policy, &ver, start_to).await {
                                Some(pair) => pair,
                                None => {
                                    warn!(
                                        serial = %device.serial,
                                        "no reachable IP found, skipping"
                                    );
                                    return None;
                                }
                            };

                        let credential = match prov.get_snmp_credential(&ip) {
                            Some(mut c) => {
                                c.timeout = Duration::from_millis(main_to);
                                c
                            }
                            None => {
                                warn!(ip = %ip, "no credential available, skipping");
                                return None;
                            }
                        };

                        let sys_name_opt = if probed_sys_name.is_empty() {
                            None
                        } else {
                            Some(probed_sys_name)
                        };

                        match get_device_interface_status(
                            &ip,
                            &credential,
                            sys_name_opt,
                            incl_addrs,
                        )
                        .await
                        {
                            Ok(status) => {
                                info!(ip = %ip, "polled successfully");
                                Some(status)
                            }
                            Err(e) => {
                                warn!(ip = %ip, "polling failed: {}", e);
                                None
                            }
                        }
                    });

                    tasks.push(task);
                }

                let mut results = Vec::new();
                for task in tasks {
                    match task.await {
                        Ok(Some(status)) => results.push(status),
                        Ok(None) => {}
                        Err(e) => {
                            warn!("task join error: {}", e);
                        }
                    }
                }
                results
            }

            let provider_arc: Arc<dyn SnmpCredentialProvider> = provider;

            if let Some(ref discover_url) = discover {
                // ── Discovery mode ────────────────────────────────────────────
                // Track all IPs we've ever attempted (to avoid re-probing).
                let mut known_ips: HashSet<String> = HashSet::new();
                // Accumulate all DeviceStatus results across rounds.
                let mut all_results: Vec<DeviceStatus> = Vec::new();
                // The growing device list (starts with initial load).
                let mut discovery_devices = all_devices;

                let mut round = 0usize;
                loop {
                    round += 1;

                    let batch = dedup_devices(discovery_devices.clone(), &ip_policy);
                    let batch_size = batch.len();
                    info!("Discovery round {}: polling {} devices", round, batch_size);

                    // Record all IPs in this batch as known/attempted.
                    for device in &batch {
                        if let Some(ref ip) = device.last_ipv4 {
                            known_ips.insert(ip.clone());
                        }
                        if let Some(ref ip) = device.last_ipv6 {
                            known_ips.insert(ip.clone());
                        }
                    }

                    let round_results = poll_devices(
                        batch,
                        &ip_policy,
                        &version,
                        provider_arc.clone(),
                        parallel,
                        start_timeout,
                        main_timeout,
                        include_addresses,
                    )
                    .await;

                    let results_count = round_results.len();

                    // Extract new neighbor IPs from this round's results.
                    let new_neighbor_ips =
                        extract_new_neighbor_ips(&round_results, &known_ips);
                    let neighbor_count = new_neighbor_ips.len();

                    // Probe new neighbor IPs to find responsive devices.
                    let responsive = probe_ips(
                        &new_neighbor_ips,
                        &version,
                        start_timeout,
                        parallel,
                    )
                    .await;
                    let responsive_count = responsive.len();

                    info!(
                        "Discovery round {}: polled {} devices, found {} new neighbors, {} responded",
                        round, results_count, neighbor_count, responsive_count
                    );

                    // Accumulate results.
                    all_results.extend(round_results);

                    // Sort all accumulated results by IP.
                    all_results.sort_by(|a, b| {
                        let a_ip: std::net::IpAddr = a.ip.parse().unwrap_or(
                            std::net::IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)),
                        );
                        let b_ip: std::net::IpAddr = b.ip.parse().unwrap_or(
                            std::net::IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)),
                        );
                        a_ip.cmp(&b_ip)
                    });

                    // Write accumulated results to output URL.
                    match serde_json::to_string_pretty(&all_results) {
                        Ok(json) => {
                            match ayurl::put(&output_url).text(json).await {
                                Ok(_) => info!("results written to {}", output_url),
                                Err(e) => warn!("failed to write output: {}", e),
                            }
                        }
                        Err(e) => warn!("serialization failed: {}", e),
                    }

                    if responsive_count == 0 {
                        info!("Discovery complete after {} rounds", round);
                        break;
                    }

                    // Create Device entries for responsive newly discovered IPs.
                    let new_devices: Vec<aycallhome::Device> = responsive
                        .iter()
                        .map(|(ip, _sys_name)| device_from_discovered_ip(ip))
                        .collect();

                    // Add new devices to the growing list and mark their IPs as known.
                    for device in &new_devices {
                        if let Some(ref ip) = device.last_ipv4 {
                            known_ips.insert(ip.clone());
                        }
                        if let Some(ref ip) = device.last_ipv6 {
                            known_ips.insert(ip.clone());
                        }
                    }
                    discovery_devices.extend(new_devices);

                    // Write updated device list to discover URL.
                    match serde_json::to_string_pretty(&discovery_devices) {
                        Ok(json) => {
                            match ayurl::put(discover_url).text(json).await {
                                Ok(_) => info!("device list written to {}", discover_url),
                                Err(e) => warn!("failed to write device list: {}", e),
                            }
                        }
                        Err(e) => warn!("device list serialization failed: {}", e),
                    }

                    // The next batch is only the newly discovered devices.
                    discovery_devices = discovery_devices
                        .iter()
                        .filter(|d| {
                            d.serial.starts_with("discovered-")
                                && (d.last_ipv4.as_ref().map(|ip| {
                                    all_results.iter().all(|r| &r.ip != ip)
                                }).unwrap_or(false)
                                || d.last_ipv6.as_ref().map(|ip| {
                                    all_results.iter().all(|r| &r.ip != ip)
                                }).unwrap_or(false))
                        })
                        .cloned()
                        .collect();

                    // If somehow no unpolled devices remain, stop.
                    if discovery_devices.is_empty() {
                        info!("Discovery complete after {} rounds (no unpolled devices)", round);
                        break;
                    }
                }
            } else {
                // ── Standard (non-discovery) bulk mode ────────────────────────
                let devices = dedup_devices(all_devices, &ip_policy);
                info!("after deduplication: {} unique devices", devices.len());

                let mut results = poll_devices(
                    devices,
                    &ip_policy,
                    &version,
                    provider_arc,
                    parallel,
                    start_timeout,
                    main_timeout,
                    include_addresses,
                )
                .await;

                // Sort by IP
                results.sort_by(|a, b| {
                    let a_ip: std::net::IpAddr = a.ip.parse().unwrap_or(
                        std::net::IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)),
                    );
                    let b_ip: std::net::IpAddr = b.ip.parse().unwrap_or(
                        std::net::IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)),
                    );
                    a_ip.cmp(&b_ip)
                });

                info!("collected {} results", results.len());

                match serde_json::to_string_pretty(&results) {
                    Ok(json) => {
                        match ayurl::put(&output_url).text(json).await {
                            Ok(_) => {
                                info!("results written to {}", output_url);
                            }
                            Err(e) => {
                                eprintln!("failed to write output: {}", e);
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("serialization failed: {}", e);
                        std::process::exit(1);
                    }
                }
            }
        }
    }
}

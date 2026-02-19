/// OA SIP — Passive VoIP Recorder
/// Main entry point: reads config.ini, initializes pcap capture, spawns async processing loops.
use configparser::ini::Ini;
use log::{error, info, warn};
use oa_sip::call_manager::{self, SharedState};
use oa_sip::packet_parser;
use pcap::{Capture, Device};
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time;

/// Channel buffer size for captured packets
const PACKET_CHANNEL_SIZE: usize = 4096;

// ===========================================================================
// Application Config (read from config.ini at runtime)
// ===========================================================================

#[derive(Debug, Clone)]
struct AppConfig {
    // [network]
    interface: Option<String>,
    bpf_filter: String,
    // [sip]
    sip_port: u16,
    // [audio]
    codec: String,
    sample_rate: u32,
    // [recording]
    output_dir: String,
    filename_format: String,
    // [timeout]
    rtp_timeout_secs: u64,
    check_interval_secs: u64,
    // [logging]
    log_level: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            interface: None,
            bpf_filter: "udp".to_string(),
            sip_port: 5060,
            codec: "auto".to_string(),
            sample_rate: 8000,
            output_dir: "recordings".to_string(),
            filename_format: "{timestamp}_{from}_{to}.wav".to_string(),
            rtp_timeout_secs: 10,
            check_interval_secs: 1,
            log_level: "info".to_string(),
        }
    }
}

impl AppConfig {
    /// Load config from an INI file, falling back to defaults for missing values.
    fn load(path: &str) -> Self {
        let mut config = AppConfig::default();
        let mut ini = Ini::new();

        if let Err(e) = ini.load(path) {
            warn!(
                "Could not load config from '{}': {}. Using defaults.",
                path, e
            );
            return config;
        }

        info!("📄 Config loaded from: {}", path);

        // [network]
        if let Some(v) = ini.get("network", "interface") {
            let v = v.trim().to_string();
            if !v.is_empty() {
                config.interface = Some(v);
            }
        }
        if let Some(v) = ini.get("network", "bpf_filter") {
            let v = v.trim().to_string();
            if !v.is_empty() {
                config.bpf_filter = v;
            }
        }

        // [sip]
        if let Some(v) = ini.get("sip", "sip_port") {
            if let Ok(port) = v.trim().parse() {
                config.sip_port = port;
            }
        }

        // [audio]
        if let Some(v) = ini.get("audio", "codec") {
            let v = v.trim().to_lowercase();
            if !v.is_empty() {
                config.codec = v;
            }
        }
        if let Some(v) = ini.get("audio", "sample_rate") {
            if let Ok(sr) = v.trim().parse() {
                config.sample_rate = sr;
            }
        }

        // [recording]
        if let Some(v) = ini.get("recording", "output_dir") {
            let v = v.trim().to_string();
            if !v.is_empty() {
                config.output_dir = v;
            }
        }
        if let Some(v) = ini.get("recording", "filename_format") {
            let v = v.trim().to_string();
            if !v.is_empty() {
                config.filename_format = v;
            }
        }

        // [timeout]
        if let Some(v) = ini.get("timeout", "rtp_timeout_secs") {
            if let Ok(t) = v.trim().parse() {
                config.rtp_timeout_secs = t;
            }
        }
        if let Some(v) = ini.get("timeout", "check_interval_secs") {
            if let Ok(t) = v.trim().parse() {
                config.check_interval_secs = t;
            }
        }

        // [logging]
        if let Some(v) = ini.get("logging", "log_level") {
            let v = v.trim().to_lowercase();
            if !v.is_empty() {
                config.log_level = v;
            }
        }

        config
    }
}

// ===========================================================================
// Main
// ===========================================================================

#[tokio::main]
async fn main() {
    // Determine config file path from CLI args
    let config_path = find_config_path();

    // Load config first (need log_level before initializing logger)
    let config = AppConfig::load(&config_path);

    // Initialize logger with level from config
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(&config.log_level))
        .format_timestamp_millis()
        .init();

    info!("=== OA SIP — Passive VoIP Recorder ===");
    info!("Config: {:?}", config);

    // Create output directory
    let output_dir = PathBuf::from(&config.output_dir);
    if let Err(e) = std::fs::create_dir_all(&output_dir) {
        error!("Failed to create output directory {:?}: {}", output_dir, e);
        std::process::exit(1);
    }

    // Initialize shared state
    let state = SharedState::new(output_dir);

    // Find and select the capture interface
    let device = select_capture_device(&config);

    info!("Capturing on: {} ({:?})", device.name, device.desc);

    // Create packet channel (pcap is blocking, so we bridge to async via channel)
    let (tx, rx) = mpsc::channel::<Vec<u8>>(PACKET_CHANNEL_SIZE);

    // Spawn the pcap capture thread (blocking — runs in a dedicated OS thread)
    let device_name = device.name.clone();
    let bpf_filter = config.bpf_filter.clone();
    let capture_handle = std::thread::spawn(move || {
        run_capture_loop(&device_name, &bpf_filter, tx);
    });

    // Spawn the timeout checker
    let state_timeout = state.clone();
    let timeout_secs = config.rtp_timeout_secs;
    let check_interval = config.check_interval_secs;
    let timeout_handle = tokio::spawn(async move {
        run_timeout_checker(state_timeout, timeout_secs, check_interval).await;
    });

    // Run the main packet processing loop
    let sip_port = config.sip_port;
    run_processing_loop(rx, state, sip_port).await;

    // Cleanup (unreachable in normal operation, but good practice)
    timeout_handle.abort();
    let _ = capture_handle.join();
}

/// Find config.ini path. Priority:
///   1. --config <path> CLI argument
///   2. config.ini in the same directory as the executable
///   3. config.ini in the current working directory
fn find_config_path() -> String {
    let args: Vec<String> = std::env::args().collect();

    // Check for --config flag
    for i in 0..args.len() {
        if args[i] == "--config" && i + 1 < args.len() {
            return args[i + 1].clone();
        }
    }

    // Try next to the executable
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            let ini_path = exe_dir.join("config.ini");
            if ini_path.exists() {
                return ini_path.to_string_lossy().to_string();
            }
        }
    }

    // Fallback: current directory
    "config.ini".to_string()
}

// ===========================================================================
// Device Selection
// ===========================================================================

/// Select the network interface to capture on.
fn select_capture_device(config: &AppConfig) -> Device {
    // Config file override
    if let Some(ref iface) = config.interface {
        if let Some(dev) = find_device_by_name(iface) {
            info!("Using interface from config: {}", iface);
            return dev;
        } else {
            error!("Interface '{}' from config not found!", iface);
            list_all_devices();
            std::process::exit(1);
        }
    }

    // Auto-detect: find NIC without IP address
    let devices = Device::list().unwrap_or_else(|e| {
        error!(
            "Failed to list network devices: {}. Is Npcap/libpcap installed?",
            e
        );
        std::process::exit(1);
    });

    // Try to find a device with no addresses (the silent sniffer NIC)
    for dev in &devices {
        if dev.addresses.is_empty() && !dev.name.contains("loopback") && !dev.name.contains("lo") {
            info!(
                "Auto-selected NIC with no IP: {} ({:?})",
                dev.name, dev.desc
            );
            return dev.clone();
        }
    }

    // If auto-detect fails, show list and use the first non-loopback device
    warn!("Could not auto-detect sniffer NIC. Listing all devices:");
    list_all_devices();

    for dev in &devices {
        if !dev.name.contains("loopback") && !dev.name.contains("lo") {
            warn!("Falling back to first non-loopback device: {}", dev.name);
            return dev.clone();
        }
    }

    error!("No suitable network device found!");
    std::process::exit(1);
}

fn find_device_by_name(name: &str) -> Option<Device> {
    let devices = Device::list().ok()?;
    devices.into_iter().find(|d| d.name == name)
}

fn list_all_devices() {
    match Device::list() {
        Ok(devices) => {
            info!("Available network devices:");
            for (i, dev) in devices.iter().enumerate() {
                let addrs: Vec<String> = dev
                    .addresses
                    .iter()
                    .map(|a| format!("{}", a.addr))
                    .collect();
                let addr_str = if addrs.is_empty() {
                    "NO IP".to_string()
                } else {
                    addrs.join(", ")
                };
                info!(
                    "  [{}] {} — {:?} — Addresses: {}",
                    i, dev.name, dev.desc, addr_str
                );
            }
        }
        Err(e) => {
            error!("Failed to list devices: {}", e);
        }
    }
}

// ===========================================================================
// Capture Loop (Blocking Thread)
// ===========================================================================

/// Run the pcap capture loop on a dedicated thread.
fn run_capture_loop(device_name: &str, bpf_filter: &str, tx: mpsc::Sender<Vec<u8>>) {
    let mut cap = match Capture::from_device(device_name)
        .expect("Failed to open capture device")
        .promisc(true)
        .snaplen(65535)
        .timeout(1000)
        .open()
    {
        Ok(c) => c,
        Err(e) => {
            error!(
                "Failed to open capture: {}. Is Npcap installed? Are you running as admin?",
                e
            );
            std::process::exit(1);
        }
    };

    // Apply BPF filter from config
    if let Err(e) = cap.filter(bpf_filter, true) {
        error!("Failed to set BPF filter '{}': {}", bpf_filter, e);
        std::process::exit(1);
    }

    info!(
        "📡 Capture started (BPF: '{}', promiscuous mode)",
        bpf_filter
    );

    loop {
        match cap.next_packet() {
            Ok(packet) => {
                let data = packet.data.to_vec();
                if tx.blocking_send(data).is_err() {
                    error!("Packet channel closed, stopping capture");
                    break;
                }
            }
            Err(pcap::Error::TimeoutExpired) => {
                continue;
            }
            Err(e) => {
                warn!("Capture error: {}", e);
                continue;
            }
        }
    }
}

// ===========================================================================
// Async Processing Loop
// ===========================================================================

/// Main async packet processing loop.
async fn run_processing_loop(mut rx: mpsc::Receiver<Vec<u8>>, state: SharedState, sip_port: u16) {
    let mut packet_count: u64 = 0;
    let mut sip_count: u64 = 0;
    let mut rtp_count: u64 = 0;

    info!("🔄 Processing loop started (SIP port: {})", sip_port);

    while let Some(raw_data) = rx.recv().await {
        packet_count += 1;

        // Parse Ethernet/IP/UDP layers
        let udp_info = match packet_parser::parse_udp_packet(&raw_data) {
            Some(info) => info,
            None => continue,
        };

        // Try SIP first (configured SIP port or looks like SIP)
        if udp_info.src_port == sip_port
            || udp_info.dst_port == sip_port
            || packet_parser::is_sip_packet(udp_info.payload)
        {
            if let Some(sip_msg) = packet_parser::parse_sip(udp_info.payload) {
                sip_count += 1;
                call_manager::handle_sip_message(&state, &sip_msg);
                continue;
            }
        }

        // Try RTP: check if the port is in our active tracking
        if state.port_index.contains_key(&udp_info.dst_port)
            || state.port_index.contains_key(&udp_info.src_port)
        {
            if let Some(rtp_hdr) = packet_parser::parse_rtp_header(udp_info.payload) {
                if let Some(rtp_payload) = packet_parser::extract_rtp_payload(udp_info.payload) {
                    rtp_count += 1;
                    call_manager::handle_rtp_packet(
                        &state,
                        udp_info.src_port,
                        udp_info.dst_port,
                        rtp_payload,
                        rtp_hdr.sequence_number,
                        rtp_hdr.timestamp,
                    );
                }
            }
        }

        // Log stats periodically
        if packet_count % 10000 == 0 {
            info!(
                "📊 Stats: {} packets, {} SIP, {} RTP, {} active calls",
                packet_count,
                sip_count,
                rtp_count,
                state.active_calls.len()
            );
        }
    }

    info!("Processing loop ended");
}

// ===========================================================================
// Timeout Checker
// ===========================================================================

/// Periodically check for stale calls.
async fn run_timeout_checker(state: SharedState, timeout_secs: u64, check_interval: u64) {
    let mut interval = time::interval(Duration::from_secs(check_interval));

    loop {
        interval.tick().await;
        call_manager::check_timeouts(&state, timeout_secs);
    }
}

//! Pure-Rust Offline PCAP Reader, Writer, and VoIP Telemetry Analyzer.
//!
//! Parses classic libpcap files (microsecond/nanosecond, little/big endian)
//! across Ethernet (`1`), Raw IP (`101`), and Linux SLL (`113`) link types
//! without requiring native `libpcap` or `Npcap` system libraries.

use crate::packet_parser::{self, UdpPacketInfo};
use crate::telemetry::{
    self, EModelParams, QualityEstimate, RtpStreamTracker, StreamTelemetrySummary,
};
use etherparse::{NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

const PCAP_GLOBAL_HEADER_LEN: usize = 24;
const PCAP_PACKET_HEADER_LEN: usize = 16;

/// Classic microsecond/nanosecond PCAP magic numbers.
const MAGIC_LE_US: u32 = 0xa1b2_c3d4;
const MAGIC_BE_US: u32 = 0xd4c3_b2a1;
const MAGIC_LE_NS: u32 = 0xa1b2_3c4d;
const MAGIC_BE_NS: u32 = 0x4d3c_b2a1;

/// Errors returned while reading or writing PCAP streams.
#[derive(Debug)]
pub enum PcapError {
    Io(std::io::Error),
    InvalidHeader(&'static str),
    UnsupportedLinkType(u32),
    TruncatedPacket,
    PacketBuild(String),
}

impl fmt::Display for PcapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {}", e),
            Self::InvalidHeader(msg) => write!(f, "invalid PCAP header: {}", msg),
            Self::UnsupportedLinkType(lt) => write!(f, "unsupported PCAP link type: {}", lt),
            Self::TruncatedPacket => write!(f, "truncated PCAP packet record"),
            Self::PacketBuild(msg) => write!(f, "packet build error: {}", msg),
        }
    }
}

impl std::error::Error for PcapError {}

impl From<std::io::Error> for PcapError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// A single decoded packet frame from a PCAP capture.
#[derive(Debug, Clone)]
pub struct PcapRecord<'a> {
    pub timestamp_secs: f64,
    pub link_type: u32,
    pub data: &'a [u8],
}

/// Per-SSRC telemetry and perceptual quality estimate from an offline capture.
#[derive(Debug, Clone, PartialEq)]
pub struct AnalyzedStream {
    pub telemetry: StreamTelemetrySummary,
    pub quality: QualityEstimate,
}

/// Aggregate VoIP signaling and RTP quality report for a PCAP capture.
#[derive(Debug, Clone, PartialEq)]
pub struct PcapAnalysisReport {
    pub total_packets: usize,
    pub udp_packets: usize,
    pub sip_call_ids: Vec<String>,
    pub streams: Vec<AnalyzedStream>,
}

#[derive(Debug, Clone, Copy)]
struct EndianFormat {
    big_endian: bool,
    nanoseconds: bool,
}

impl EndianFormat {
    fn from_magic(magic_bytes: [u8; 4]) -> Option<Self> {
        let le = u32::from_le_bytes(magic_bytes);
        match le {
            MAGIC_LE_US => Some(Self {
                big_endian: false,
                nanoseconds: false,
            }),
            MAGIC_BE_US => Some(Self {
                big_endian: true,
                nanoseconds: false,
            }),
            MAGIC_LE_NS => Some(Self {
                big_endian: false,
                nanoseconds: true,
            }),
            MAGIC_BE_NS => Some(Self {
                big_endian: true,
                nanoseconds: true,
            }),
            _ => None,
        }
    }

    fn read_u32(self, bytes: [u8; 4]) -> u32 {
        if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    }
}

fn slice_4(buf: &[u8], offset: usize) -> Option<[u8; 4]> {
    let end = offset.checked_add(4)?;
    let s = buf.get(offset..end)?;
    s.try_into().ok()
}

/// Parse all packet records from a classic `.pcap` byte buffer.
pub fn read_pcap_records(data: &[u8]) -> Result<Vec<PcapRecord<'_>>, PcapError> {
    if data.len() < PCAP_GLOBAL_HEADER_LEN {
        return Err(PcapError::InvalidHeader("file shorter than 24 bytes"));
    }

    let magic = slice_4(data, 0).ok_or(PcapError::InvalidHeader("missing magic bytes"))?;
    let fmt = EndianFormat::from_magic(magic)
        .ok_or(PcapError::InvalidHeader("unrecognized magic number"))?;

    let link_type_raw =
        slice_4(data, 20).ok_or(PcapError::InvalidHeader("missing network link type"))?;
    let link_type = fmt.read_u32(link_type_raw);
    if !matches!(link_type, 1 | 101 | 113) {
        return Err(PcapError::UnsupportedLinkType(link_type));
    }

    let mut records = Vec::new();
    let mut offset = PCAP_GLOBAL_HEADER_LEN;

    while offset < data.len() {
        if offset + PCAP_PACKET_HEADER_LEN > data.len() {
            return Err(PcapError::TruncatedPacket);
        }
        let ts_sec = fmt.read_u32(slice_4(data, offset).ok_or(PcapError::TruncatedPacket)?);
        let ts_sub = fmt.read_u32(slice_4(data, offset + 4).ok_or(PcapError::TruncatedPacket)?);
        let incl_len =
            fmt.read_u32(slice_4(data, offset + 8).ok_or(PcapError::TruncatedPacket)?) as usize;
        offset += PCAP_PACKET_HEADER_LEN;

        let end = offset
            .checked_add(incl_len)
            .ok_or(PcapError::TruncatedPacket)?;
        if end > data.len() {
            return Err(PcapError::TruncatedPacket);
        }

        let frac = if fmt.nanoseconds {
            f64::from(ts_sub) / 1_000_000_000.0
        } else {
            f64::from(ts_sub) / 1_000_000.0
        };

        records.push(PcapRecord {
            timestamp_secs: f64::from(ts_sec) + frac,
            link_type,
            data: &data[offset..end],
        });
        offset = end;
    }

    Ok(records)
}

fn extract_udp_from_sliced<'a>(sliced: &SlicedPacket<'a>) -> Option<UdpPacketInfo<'a>> {
    let (src_ip, dst_ip) = match &sliced.net {
        Some(NetSlice::Ipv4(ipv4)) => (ipv4.header().source(), ipv4.header().destination()),
        _ => return None,
    };
    match &sliced.transport {
        Some(TransportSlice::Udp(udp)) => Some(UdpPacketInfo {
            src_ip,
            dst_ip,
            src_port: udp.source_port(),
            dst_port: udp.destination_port(),
            payload: udp.payload(),
        }),
        _ => None,
    }
}

/// Extract IPv4/UDP packet metadata for Ethernet (`1`), Raw IP (`101`), or Linux SLL (`113`).
pub fn extract_udp_for_link(link_type: u32, frame: &[u8]) -> Option<UdpPacketInfo<'_>> {
    match link_type {
        1 => packet_parser::parse_udp_packet(frame),
        101 => {
            let sliced = SlicedPacket::from_ip(frame).ok()?;
            extract_udp_from_sliced(&sliced)
        }
        113 => {
            // Linux cooked capture v1 has a 16-byte header with EtherType at [14..16].
            if frame.len() < 16 || frame[14] != 0x08 || frame[15] != 0x00 {
                return None;
            }
            let sliced = SlicedPacket::from_ip(&frame[16..]).ok()?;
            extract_udp_from_sliced(&sliced)
        }
        _ => None,
    }
}

/// Analyze a `.pcap` byte slice and compute per-SSRC RFC 3550 & G.107 MOS metrics.
pub fn analyze_pcap_bytes(
    data: &[u8],
    params: EModelParams,
) -> Result<PcapAnalysisReport, PcapError> {
    let records = read_pcap_records(data)?;
    let total_packets = records.len();
    let mut udp_packets = 0usize;
    let mut call_ids = BTreeSet::new();
    let mut trackers: BTreeMap<u32, RtpStreamTracker> = BTreeMap::new();

    for rec in records {
        let Some(udp) = extract_udp_for_link(rec.link_type, rec.data) else {
            continue;
        };
        udp_packets += 1;

        if packet_parser::is_sip_packet(udp.payload) {
            if let Some(sip) = packet_parser::parse_sip(udp.payload) {
                call_ids.insert(sip.call_id);
            }
            continue;
        }

        if let Some(rtp) = packet_parser::parse_rtp_header(udp.payload) {
            let tracker = trackers
                .entry(rtp.ssrc)
                .or_insert_with(|| RtpStreamTracker::new(rtp.ssrc, 8000));
            tracker.observe(rtp.sequence_number, rtp.timestamp, rec.timestamp_secs);
        }
    }

    let streams = trackers
        .into_values()
        .map(|t| {
            let summary = t.summary();
            let quality =
                telemetry::estimate_mos(summary.packet_loss_pct, summary.jitter_ms, params);
            AnalyzedStream {
                telemetry: summary,
                quality,
            }
        })
        .collect();

    Ok(PcapAnalysisReport {
        total_packets,
        udp_packets,
        sip_call_ids: call_ids.into_iter().collect(),
        streams,
    })
}

/// Read and analyze a `.pcap` file from disk.
pub fn analyze_pcap_file(
    path: &Path,
    params: EModelParams,
) -> Result<PcapAnalysisReport, PcapError> {
    let bytes = fs::read(path)?;
    analyze_pcap_bytes(&bytes, params)
}

/// Deterministic classic little-endian Ethernet PCAP builder for test fixtures.
#[derive(Debug, Default)]
pub struct PcapWriter {
    buf: Vec<u8>,
}

impl PcapWriter {
    /// Initialize a new writer with a 24-byte Ethernet PCAP global header.
    pub fn new() -> Self {
        let mut buf = Vec::with_capacity(4096);
        buf.extend_from_slice(&MAGIC_LE_US.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes()); // major version
        buf.extend_from_slice(&4u16.to_le_bytes()); // minor version
        buf.extend_from_slice(&0i32.to_le_bytes()); // thiszone
        buf.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
        buf.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
        buf.extend_from_slice(&1u32.to_le_bytes()); // linktype Ethernet
        Self { buf }
    }

    /// Append a synthetic Ethernet/IPv4/UDP packet at timestamp `timestamp_secs`.
    pub fn write_udp_ipv4(
        &mut self,
        timestamp_secs: f64,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Result<(), PcapError> {
        let builder = PacketBuilder::ethernet2([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2])
            .ipv4(src_ip, dst_ip, 64)
            .udp(src_port, dst_port);

        let mut frame = Vec::with_capacity(builder.size(payload.len()));
        builder
            .write(&mut frame, payload)
            .map_err(|e| PcapError::PacketBuild(e.to_string()))?;

        let clamped = timestamp_secs.max(0.0);
        let secs = clamped.floor() as u32;
        let usecs = ((clamped - f64::from(secs)) * 1_000_000.0).round() as u32;
        let len = frame.len() as u32;

        self.buf.extend_from_slice(&secs.to_le_bytes());
        self.buf.extend_from_slice(&usecs.to_le_bytes());
        self.buf.extend_from_slice(&len.to_le_bytes());
        self.buf.extend_from_slice(&len.to_le_bytes());
        self.buf.extend_from_slice(&frame);
        Ok(())
    }

    /// Consume the writer and return the complete `.pcap` byte buffer.
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

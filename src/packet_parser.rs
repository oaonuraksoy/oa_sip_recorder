/// Packet Parser Module
/// Handles Ethernet/IP/UDP parsing, SIP message detection/parsing, SDP extraction, and RTP identification.
/// Uses regex for clean SIP/SDP header extraction.
use etherparse::SlicedPacket;
use log::{debug, warn};
use regex::Regex;
use std::sync::OnceLock;

// ===========================================================================
// Compiled Regex (lazily initialized, thread-safe)
// ===========================================================================

fn re_call_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?im)^(?:Call-ID|i)\s*:\s*(.+?)\s*$").unwrap())
}

fn re_from() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?im)^(?:From|f)\s*:\s*(.+?)\s*$").unwrap())
}

fn re_to() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?im)^(?:To|t)\s*:\s*(.+?)\s*$").unwrap())
}

fn re_sip_uri_user() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[Ss][Ii][Pp]:([^@>;\s]+)").unwrap())
}

fn re_sdp_connection() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)^c=IN IP4\s+(\S+)").unwrap())
}

fn re_sdp_media() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)^m=audio\s+(\d+)\s+RTP/AVP\s+(.+)$").unwrap())
}

// ===========================================================================
// Data Structures
// ===========================================================================

/// Parsed UDP packet info (source/dest IP:port + payload)
#[derive(Debug)]
pub struct UdpPacketInfo<'a> {
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// SIP message types we care about
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SipMethod {
    Invite,
    Ack,
    Bye,
    Response200Ok,
    Other,
}

/// Key SIP headers extracted from a message
#[derive(Debug, Clone)]
pub struct SipMessage {
    pub method: SipMethod,
    pub call_id: String,
    pub from: String,
    pub to: String,
    pub sdp: Option<SdpInfo>,
}

/// Extracted SDP (Session Description Protocol) info
#[derive(Debug, Clone)]
pub struct SdpInfo {
    pub audio_ip: String,
    pub audio_port: u16,
    pub codec: SdpCodec,
}

/// Supported codecs as identified from SDP
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdpCodec {
    PCMA, // G.711 A-law, payload type 8
    PCMU, // G.711 U-law, payload type 0
}

/// Parsed RTP header info
#[derive(Debug)]
pub struct RtpHeader {
    pub payload_type: u8,
    pub sequence_number: u16,
    pub timestamp: u32,
    pub ssrc: u32,
}

// ===========================================================================
// Packet Parsing
// ===========================================================================

/// Parse raw captured bytes into structured UDP packet info.
/// Returns None if the packet is not a valid Ethernet/IPv4/UDP packet.
pub fn parse_udp_packet(data: &[u8]) -> Option<UdpPacketInfo<'_>> {
    let sliced = SlicedPacket::from_ethernet(data).ok()?;

    // Extract IPv4 source/dest
    let (src_ip, dst_ip) = match &sliced.net {
        Some(etherparse::NetSlice::Ipv4(ipv4)) => {
            let src = ipv4.header().source();
            let dst = ipv4.header().destination();
            (src, dst)
        }
        _ => return None, // Only IPv4, skip IPv6
    };

    // Extract UDP src/dst ports and payload from TransportSlice
    match &sliced.transport {
        Some(etherparse::TransportSlice::Udp(udp)) => Some(UdpPacketInfo {
            src_ip,
            dst_ip,
            src_port: udp.source_port(),
            dst_port: udp.destination_port(),
            payload: udp.payload(),
        }),
        _ => None, // Must be UDP
    }
}

// ===========================================================================
// SIP Parsing
// ===========================================================================

/// Check if the payload looks like a SIP message (text-based protocol)
pub fn is_sip_packet(payload: &[u8]) -> bool {
    if payload.len() < 4 {
        return false;
    }
    let start = &payload[..std::cmp::min(payload.len(), 12)];
    let start_str = std::str::from_utf8(start).unwrap_or("");
    start_str.starts_with("INVITE ")
        || start_str.starts_with("ACK ")
        || start_str.starts_with("BYE ")
        || start_str.starts_with("SIP/")
        || start_str.starts_with("REGISTER ")
        || start_str.starts_with("CANCEL ")
        || start_str.starts_with("OPTIONS ")
}

/// Parse a SIP message from raw payload bytes using regex.
pub fn parse_sip(payload: &[u8]) -> Option<SipMessage> {
    let text = std::str::from_utf8(payload).ok()?;

    let method = detect_sip_method(text)?;

    // We only care about INVITE, 200 OK, ACK, BYE
    if method == SipMethod::Other {
        return None;
    }

    let call_id = re_call_id()
        .captures(text)
        .map(|c| c[1].trim().to_string())?;

    let from_raw = re_from()
        .captures(text)
        .map(|c| c[1].to_string())
        .unwrap_or_default();

    let to_raw = re_to()
        .captures(text)
        .map(|c| c[1].to_string())
        .unwrap_or_default();

    // Parse SDP only for INVITE and 200 OK (they carry SDP body)
    let sdp = if method == SipMethod::Invite || method == SipMethod::Response200Ok {
        parse_sdp_from_sip(text)
    } else {
        None
    };

    debug!(
        "SIP {:?} Call-ID={} From={} To={}",
        method, call_id, from_raw, to_raw
    );

    Some(SipMessage {
        method,
        call_id,
        from: extract_sip_user(&from_raw),
        to: extract_sip_user(&to_raw),
        sdp,
    })
}

/// Detect the SIP method / response code
fn detect_sip_method(text: &str) -> Option<SipMethod> {
    let first_line = text.lines().next()?;

    if first_line.starts_with("INVITE ") {
        Some(SipMethod::Invite)
    } else if first_line.starts_with("ACK ") {
        Some(SipMethod::Ack)
    } else if first_line.starts_with("BYE ") {
        Some(SipMethod::Bye)
    } else if first_line.starts_with("SIP/2.0 200") {
        Some(SipMethod::Response200Ok)
    } else {
        Some(SipMethod::Other)
    }
}

/// Extract just the user part from a SIP URI using regex.
/// Input: "John Doe" <sip:1234@10.0.0.1>;tag=abc → Output: "1234"
fn extract_sip_user(raw: &str) -> String {
    re_sip_uri_user()
        .captures(raw)
        .map(|c| c[1].to_string())
        .unwrap_or_else(|| {
            // Fallback: just clean up any tag params
            raw.split(';').next().unwrap_or(raw).trim().to_string()
        })
}

// ===========================================================================
// SDP Parsing (regex-based)
// ===========================================================================

/// Parse SDP body from a SIP message to extract audio port, IP, and codec.
fn parse_sdp_from_sip(sip_text: &str) -> Option<SdpInfo> {
    // SDP body comes after the blank line (double CRLF or LF)
    let sdp_body = sip_text
        .split("\r\n\r\n")
        .nth(1)
        .or_else(|| sip_text.split("\n\n").nth(1))?;

    // Extract connection IP: c=IN IP4 x.x.x.x
    let audio_ip = re_sdp_connection()
        .captures(sdp_body)
        .map(|c| c[1].to_string())?;

    // Extract media line: m=audio <port> RTP/AVP <payload_types...>
    let media_caps = re_sdp_media().captures(sdp_body)?;
    let audio_port: u16 = media_caps[1].parse().ok()?;
    let payload_types_str = &media_caps[2];

    // Scan payload types for supported codecs
    let mut codec = None;
    for pt_str in payload_types_str.split_whitespace() {
        match pt_str.trim() {
            "8" => {
                codec = Some(SdpCodec::PCMA);
                break; // PCMA preferred
            }
            "0" => {
                codec = Some(SdpCodec::PCMU);
            }
            _ => {}
        }
    }

    let codec = match codec {
        Some(c) => c,
        None => {
            warn!(
                "SDP m=audio found but no supported codec in: {}",
                payload_types_str
            );
            return None;
        }
    };

    debug!(
        "SDP: audio_ip={}, audio_port={}, codec={:?}",
        audio_ip, audio_port, codec
    );

    Some(SdpInfo {
        audio_ip,
        audio_port,
        codec,
    })
}

// ===========================================================================
// RTP Parsing
// ===========================================================================

/// Minimum RTP packet size (12 byte header + at least 1 byte payload)
const MIN_RTP_SIZE: usize = 13;

/// RTP header is always 12 bytes (without CSRC/extension)
pub const RTP_HEADER_SIZE: usize = 12;

/// Validate and parse an RTP header.
/// Returns None if the packet doesn't look like valid RTP.
pub fn parse_rtp_header(payload: &[u8]) -> Option<RtpHeader> {
    if payload.len() < MIN_RTP_SIZE {
        return None;
    }

    // Byte 0: V(2) P(1) X(1) CC(4)
    let version = (payload[0] >> 6) & 0x03;
    if version != 2 {
        return None;
    }

    // Byte 1: M(1) PT(7)
    let payload_type = payload[1] & 0x7F;

    // We only accept G.711 payload types
    if payload_type != 0 && payload_type != 8 {
        return None;
    }

    let sequence_number = u16::from_be_bytes([payload[2], payload[3]]);
    let timestamp = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let ssrc = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);

    Some(RtpHeader {
        payload_type,
        sequence_number,
        timestamp,
        ssrc,
    })
}

/// Extract RTP audio payload (skip the 12-byte header).
/// Also handles CSRC list and extension header if present.
pub fn extract_rtp_payload(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < MIN_RTP_SIZE {
        return None;
    }

    let cc = (packet[0] & 0x0F) as usize;
    let has_extension = (packet[0] >> 4) & 0x01 != 0;

    let mut offset = RTP_HEADER_SIZE + (cc * 4);

    if has_extension {
        if packet.len() < offset + 4 {
            return None;
        }
        let ext_length = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset += 4 + (ext_length * 4);
    }

    if offset >= packet.len() {
        return None;
    }

    let has_padding = (packet[0] >> 5) & 0x01 != 0;
    let end = if has_padding {
        let pad_len = packet[packet.len() - 1] as usize;
        if pad_len > packet.len() - offset {
            return None;
        }
        packet.len() - pad_len
    } else {
        packet.len()
    };

    if offset >= end {
        return None;
    }

    Some(&packet[offset..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_sip_invite() {
        let text = "INVITE sip:100@10.0.0.1 SIP/2.0\r\n";
        assert_eq!(detect_sip_method(text), Some(SipMethod::Invite));
    }

    #[test]
    fn test_detect_sip_bye() {
        let text = "BYE sip:100@10.0.0.1 SIP/2.0\r\n";
        assert_eq!(detect_sip_method(text), Some(SipMethod::Bye));
    }

    #[test]
    fn test_detect_sip_200ok() {
        let text = "SIP/2.0 200 OK\r\n";
        assert_eq!(detect_sip_method(text), Some(SipMethod::Response200Ok));
    }

    #[test]
    fn test_extract_sip_user() {
        assert_eq!(
            extract_sip_user("\"John\" <sip:1234@10.0.0.1>;tag=abc"),
            "1234"
        );
        assert_eq!(extract_sip_user("sip:5678@10.0.0.2"), "5678");
        assert_eq!(extract_sip_user("<sip:9999@host>"), "9999");
    }

    #[test]
    fn test_regex_call_id() {
        let text = "INVITE sip:100@10.0.0.1 SIP/2.0\r\nCall-ID: abc123@host\r\nFrom: <sip:200@10.0.0.2>\r\n";
        let caps = re_call_id().captures(text).unwrap();
        assert_eq!(&caps[1].trim(), &"abc123@host");
    }

    #[test]
    fn test_regex_sdp_connection() {
        let sdp = "v=0\r\nc=IN IP4 192.168.1.100\r\nm=audio 10000 RTP/AVP 8\r\n";
        let caps = re_sdp_connection().captures(sdp).unwrap();
        assert_eq!(&caps[1], "192.168.1.100");
    }

    #[test]
    fn test_regex_sdp_media() {
        let sdp = "v=0\r\nm=audio 20000 RTP/AVP 8 0 101\r\n";
        let caps = re_sdp_media().captures(sdp).unwrap();
        assert_eq!(&caps[1], "20000");
        assert!(caps[2].contains("8"));
    }

    #[test]
    fn test_rtp_header_parse() {
        let mut pkt = vec![0u8; 13];
        pkt[0] = 0x80; // V=2
        pkt[1] = 8; // PT=8 (PCMA)
        pkt[2] = 0;
        pkt[3] = 1; // seq=1
        pkt[4] = 0;
        pkt[5] = 0;
        pkt[6] = 0;
        pkt[7] = 160; // ts=160
        pkt[8] = 0;
        pkt[9] = 0;
        pkt[10] = 0x30;
        pkt[11] = 0x39; // ssrc=12345
        pkt[12] = 0xD5; // 1 byte payload

        let hdr = parse_rtp_header(&pkt).unwrap();
        assert_eq!(hdr.payload_type, 8);
        assert_eq!(hdr.sequence_number, 1);
        assert_eq!(hdr.ssrc, 12345);
    }
}

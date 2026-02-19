/// Call Manager Module
/// Manages active call sessions, handles SIP state transitions, RTP audio accumulation
/// with TIMESTAMP-BASED MIXING for stereo synchronization, timeout detection, and WAV writing.
///
/// ## Timestamp-Based Mixing
/// Both caller and callee channels share a common timeline anchored to the call start.
/// RTP timestamps determine where each audio chunk is placed on that timeline.
/// Gaps (silence) are automatically zero-padded so both channels stay perfectly aligned.
use crate::audio_processor::{self, G711Codec};
use crate::packet_parser::{SdpCodec, SipMessage, SipMethod};
use chrono::Local;
use dashmap::DashMap;
use log::{debug, error, info, warn};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

// ===========================================================================
// Data Structures
// ===========================================================================

/// Tracks a single audio stream's timeline position
#[derive(Debug)]
struct AudioStream {
    /// PCM sample buffer
    buffer: Vec<i16>,
    /// First RTP timestamp seen for this stream (anchor point)
    base_rtp_ts: Option<u32>,
    /// Last RTP sequence number (for gap detection logging)
    last_seq: Option<u16>,
}

impl AudioStream {
    fn new() -> Self {
        Self {
            buffer: Vec::with_capacity(8000 * 60), // Pre-alloc ~1 min
            base_rtp_ts: None,
            last_seq: None,
        }
    }

    /// Place decoded samples at the correct timeline position based on RTP timestamp.
    /// If there's a gap, zero-fill it first, so the timeline stays continuous.
    fn place_samples(&mut self, rtp_timestamp: u32, samples: &[i16]) {
        let base = match self.base_rtp_ts {
            Some(b) => b,
            None => {
                // First packet for this stream — anchor the timeline
                self.base_rtp_ts = Some(rtp_timestamp);
                self.buffer.extend_from_slice(samples);
                return;
            }
        };

        // Calculate the sample offset from the timeline start.
        // RTP timestamp for G.711 increments by 1 per sample (8 kHz clock).
        // Handle u32 wraparound with wrapping_sub.
        let offset = rtp_timestamp.wrapping_sub(base) as usize;

        // If the offset is beyond our current buffer length, fill gap with silence
        if offset > self.buffer.len() {
            let gap = offset - self.buffer.len();
            if gap < 8000 * 300 {
                // Sanity: max 5 min gap
                self.buffer.resize(offset, 0i16);
            } else {
                // Unreasonably large gap — probably a timestamp reset
                debug!("RTP timestamp gap too large ({}), resetting base", gap);
                self.base_rtp_ts = Some(rtp_timestamp);
                // Don't resize, just append
            }
        }

        // Place samples: if offset < buffer.len(), it's a late/duplicate — overwrite
        if offset + samples.len() > self.buffer.len() {
            // Extend buffer to fit
            let needed = (offset + samples.len()) - self.buffer.len();
            self.buffer.reserve(needed);
            if offset < self.buffer.len() {
                // Partially overlapping: overwrite existing, extend for new
                let overlap = self.buffer.len() - offset;
                self.buffer[offset..offset + overlap].copy_from_slice(&samples[..overlap]);
                self.buffer.extend_from_slice(&samples[overlap..]);
            } else {
                self.buffer.extend_from_slice(samples);
            }
        } else {
            // Fully within existing buffer (late packet) — overwrite
            self.buffer[offset..offset + samples.len()].copy_from_slice(samples);
        }
    }
}

/// Represents an active call session
#[derive(Debug)]
pub struct CallSession {
    /// SIP Call-ID
    pub call_id: String,
    /// Caller number/identifier
    pub from: String,
    /// Callee number/identifier
    pub to: String,
    /// When the call was initiated (wall clock)
    pub start_time: chrono::DateTime<Local>,
    /// Last RTP packet received timestamp (for timeout detection)
    pub last_packet_time: Instant,
    /// Audio codec used
    pub codec: G711Codec,
    /// Caller (source) audio stream — Left channel (timestamp-aligned)
    caller_stream: AudioStream,
    /// Callee (destination) audio stream — Right channel (timestamp-aligned)
    callee_stream: AudioStream,
    /// Caller's RTP port (from INVITE SDP)
    pub caller_rtp_port: u16,
    /// Caller's RTP IP
    pub caller_rtp_ip: String,
    /// Callee's RTP port (from 200 OK SDP)
    pub callee_rtp_port: Option<u16>,
    /// Callee's RTP IP
    pub callee_rtp_ip: Option<String>,
    /// Whether the call is fully established (ACK received)
    pub established: bool,
}

/// Thread-safe active calls map: Call-ID → CallSession
pub type ActiveCalls = Arc<DashMap<String, CallSession>>;

/// Thread-safe port-to-CallID lookup: RTP port → Call-ID
pub type PortIndex = Arc<DashMap<u16, String>>;

/// Shared state for the entire application
#[derive(Clone)]
pub struct SharedState {
    pub active_calls: ActiveCalls,
    pub port_index: PortIndex,
    pub output_dir: PathBuf,
}

impl SharedState {
    pub fn new(output_dir: PathBuf) -> Self {
        Self {
            active_calls: Arc::new(DashMap::new()),
            port_index: Arc::new(DashMap::new()),
            output_dir,
        }
    }
}

// ===========================================================================
// SIP Event Handling
// ===========================================================================

/// Handle an incoming SIP message and update call state accordingly.
pub fn handle_sip_message(state: &SharedState, msg: &SipMessage) {
    match msg.method {
        SipMethod::Invite => handle_invite(state, msg),
        SipMethod::Response200Ok => handle_200ok(state, msg),
        SipMethod::Ack => handle_ack(state, msg),
        SipMethod::Bye => handle_bye(state, msg),
        SipMethod::Other => {}
    }
}

/// Handle INVITE: create a new call session
fn handle_invite(state: &SharedState, msg: &SipMessage) {
    let sdp = match &msg.sdp {
        Some(s) => s,
        None => {
            warn!("INVITE without SDP, ignoring. Call-ID={}", msg.call_id);
            return;
        }
    };

    let codec = match sdp.codec {
        SdpCodec::PCMA => G711Codec::ALaw,
        SdpCodec::PCMU => G711Codec::ULaw,
    };

    let session = CallSession {
        call_id: msg.call_id.clone(),
        from: msg.from.clone(),
        to: msg.to.clone(),
        start_time: Local::now(),
        last_packet_time: Instant::now(),
        codec,
        caller_stream: AudioStream::new(),
        callee_stream: AudioStream::new(),
        caller_rtp_port: sdp.audio_port,
        caller_rtp_ip: sdp.audio_ip.clone(),
        callee_rtp_port: None,
        callee_rtp_ip: None,
        established: false,
    };

    // Register caller's RTP port in the index
    state.port_index.insert(sdp.audio_port, msg.call_id.clone());

    info!(
        "📞 INVITE: Call-ID={} From={} To={} CallerPort={}",
        msg.call_id, msg.from, msg.to, sdp.audio_port
    );

    state.active_calls.insert(msg.call_id.clone(), session);
}

/// Handle 200 OK: update callee's RTP info
fn handle_200ok(state: &SharedState, msg: &SipMessage) {
    let sdp = match &msg.sdp {
        Some(s) => s,
        None => {
            debug!("200 OK without SDP for Call-ID={}", msg.call_id);
            return;
        }
    };

    if let Some(mut session) = state.active_calls.get_mut(&msg.call_id) {
        session.callee_rtp_port = Some(sdp.audio_port);
        session.callee_rtp_ip = Some(sdp.audio_ip.clone());
        session.last_packet_time = Instant::now();

        state.port_index.insert(sdp.audio_port, msg.call_id.clone());

        info!(
            "✅ 200 OK: Call-ID={} CalleePort={}",
            msg.call_id, sdp.audio_port
        );
    } else {
        debug!(
            "200 OK for unknown Call-ID={}, might be re-INVITE",
            msg.call_id
        );
    }
}

/// Handle ACK: mark call as established
fn handle_ack(state: &SharedState, msg: &SipMessage) {
    if let Some(mut session) = state.active_calls.get_mut(&msg.call_id) {
        session.established = true;
        session.last_packet_time = Instant::now();
        info!("🔗 ACK: Call-ID={} — Call established", msg.call_id);
    }
}

/// Handle BYE: close the call and save WAV
fn handle_bye(state: &SharedState, msg: &SipMessage) {
    info!("📴 BYE: Call-ID={}", msg.call_id);
    close_call(state, &msg.call_id);
}

// ===========================================================================
// RTP Handling — Timestamp-Based Mixing
// ===========================================================================

/// Handle an incoming RTP packet: decode audio and place at the correct
/// position on the timeline using the RTP timestamp.
///
/// This ensures both channels (caller/callee) stay perfectly synchronized
/// even when one side is silent and sends no packets.
pub fn handle_rtp_packet(
    state: &SharedState,
    src_port: u16,
    dst_port: u16,
    rtp_payload: &[u8],
    seq_num: u16,
    rtp_timestamp: u32,
) {
    // Look up which call this port belongs to
    let call_id = if let Some(cid) = state.port_index.get(&dst_port) {
        cid.clone()
    } else if let Some(cid) = state.port_index.get(&src_port) {
        cid.clone()
    } else {
        return; // Not a tracked RTP stream
    };

    if let Some(mut session) = state.active_calls.get_mut(&call_id) {
        session.last_packet_time = Instant::now();

        let decoded = audio_processor::decode_g711(rtp_payload, session.codec);

        // Determine direction:
        // If src_port matches caller's RTP port → caller audio (left channel)
        // If dst_port matches caller's RTP port → callee audio (right channel)
        let is_caller = src_port == session.caller_rtp_port
            || (session.callee_rtp_port.is_some() && dst_port == session.callee_rtp_port.unwrap());

        if is_caller {
            session.caller_stream.place_samples(rtp_timestamp, &decoded);
            session.caller_stream.last_seq = Some(seq_num);
        } else {
            session.callee_stream.place_samples(rtp_timestamp, &decoded);
            session.callee_stream.last_seq = Some(seq_num);
        }
    }
}

// ===========================================================================
// Timeout & Cleanup
// ===========================================================================

/// Check all active calls for RTP timeout.
/// Calls that haven't received any RTP for > `timeout_secs` are force-closed.
pub fn check_timeouts(state: &SharedState, timeout_secs: u64) {
    let now = Instant::now();
    let mut timed_out: Vec<String> = Vec::new();

    for entry in state.active_calls.iter() {
        let elapsed = now.duration_since(entry.value().last_packet_time);
        if elapsed.as_secs() > timeout_secs {
            info!(
                "⏰ Timeout: Call-ID={} ({}s since last packet)",
                entry.key(),
                elapsed.as_secs()
            );
            timed_out.push(entry.key().clone());
        }
    }

    for call_id in timed_out {
        close_call(state, &call_id);
    }
}

/// Close a call: save WAV file and remove from active tracking.
/// WAV writing is offloaded to a dedicated OS thread so the async
/// processing loop is never blocked by disk I/O.
pub fn close_call(state: &SharedState, call_id: &str) {
    if let Some((_, session)) = state.active_calls.remove(call_id) {
        // Remove port index entries immediately (synchronous, fast)
        state.port_index.remove(&session.caller_rtp_port);
        if let Some(callee_port) = session.callee_rtp_port {
            state.port_index.remove(&callee_port);
        }

        // Generate filename: YYYYMMDD_HHMMSS_Caller_Callee.wav
        let timestamp = session.start_time.format("%Y%m%d_%H%M%S");
        let from_clean = sanitize_filename(&session.from);
        let to_clean = sanitize_filename(&session.to);
        let filename = format!("{}_{}_{}.wav", timestamp, from_clean, to_clean);
        let filepath = state.output_dir.join(&filename);

        // Check if there's any audio to save
        if session.caller_stream.buffer.is_empty() && session.callee_stream.buffer.is_empty() {
            info!("🚫 No audio data for Call-ID={}, skipping WAV", call_id);
            return;
        }

        // Move audio data and path to a dedicated OS thread for non-blocking WAV write
        let caller_buf = session.caller_stream.buffer;
        let callee_buf = session.callee_stream.buffer;
        let call_id_owned = session.call_id.clone();

        std::thread::spawn(move || {
            let duration_secs = caller_buf.len().max(callee_buf.len()) / 8000;
            match audio_processor::write_wav(&filepath, &caller_buf, &callee_buf) {
                Ok(()) => {
                    info!(
                        "💾 Saved: {} (~{}s, Call-ID={})",
                        filename, duration_secs, call_id_owned
                    );
                }
                Err(e) => {
                    error!("❌ Failed to save {}: {}", filename, e);
                }
            }
        });
    }
}

/// Remove characters that are invalid in filenames
fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | ' ' | '@' => '_',
            _ => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_filename() {
        assert_eq!(sanitize_filename("user:123"), "user_123");
        assert_eq!(sanitize_filename("100@192.168.1.1"), "100_192.168.1.1");
        assert_eq!(sanitize_filename("test/name"), "test_name");
        assert_eq!(sanitize_filename("normal"), "normal");
    }

    #[test]
    fn test_audio_stream_timeline_alignment() {
        let mut stream = AudioStream::new();

        // First packet at RTP ts=0, 160 samples
        let samples1 = vec![100i16; 160];
        stream.place_samples(0, &samples1);
        assert_eq!(stream.buffer.len(), 160);

        // Second packet at RTP ts=320 (gap of 160 samples = 20ms gap)
        let samples2 = vec![200i16; 160];
        stream.place_samples(320, &samples2);
        // Should be: 160 audio + 160 silence + 160 audio = 480
        assert_eq!(stream.buffer.len(), 480);
        // The gap should be silence (zeros)
        assert!(stream.buffer[160..320].iter().all(|&s| s == 0));
        // The second packet's audio should be at offset 320
        assert!(stream.buffer[320..480].iter().all(|&s| s == 200));
    }

    #[test]
    fn test_audio_stream_no_gap() {
        let mut stream = AudioStream::new();

        let samples1 = vec![100i16; 160];
        stream.place_samples(0, &samples1);

        let samples2 = vec![200i16; 160];
        stream.place_samples(160, &samples2);

        assert_eq!(stream.buffer.len(), 320);
        assert!(stream.buffer[0..160].iter().all(|&s| s == 100));
        assert!(stream.buffer[160..320].iter().all(|&s| s == 200));
    }

    #[test]
    fn test_shared_state_creation() {
        let state = SharedState::new(PathBuf::from("/tmp/recordings"));
        assert!(state.active_calls.is_empty());
        assert!(state.port_index.is_empty());
    }
}

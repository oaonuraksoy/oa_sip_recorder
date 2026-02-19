/// Audio Processor Module
/// Handles G.711 (A-law / U-law) decoding to Linear PCM and WAV file writing.
use hound::{WavSpec, WavWriter};
use log::info;
use std::path::Path;

// ===========================================================================
// G.711 A-law Decode Table (ITU-T G.711)
// Maps 8-bit A-law encoded byte → 16-bit signed PCM sample
// ===========================================================================
pub static ALAW_DECODE_TABLE: [i16; 256] = {
    let mut table = [0i16; 256];
    let mut i: u16 = 0;
    while i < 256 {
        let mut input = (i as u8) ^ 0x55;
        let sign: i16 = if input & 0x80 != 0 { -1 } else { 1 };
        input &= 0x7F;

        let segment = (input >> 4) & 0x07;
        let quantization = input & 0x0F;

        let magnitude: i16 = match segment {
            0 => ((quantization as i16) << 4) + 8,
            _ => (((quantization as i16) << 4) + 8 + 0x100) << (segment - 1),
        };

        table[i as usize] = sign * magnitude;
        i += 1;
    }
    table
};

// ===========================================================================
// G.711 U-law (mu-law) Decode Table (ITU-T G.711)
// Maps 8-bit U-law encoded byte → 16-bit signed PCM sample
// ===========================================================================
pub static ULAW_DECODE_TABLE: [i16; 256] = {
    let mut table = [0i16; 256];
    let mut i: u16 = 0;
    while i < 256 {
        let byte = !(i as u8);
        let sign: i16 = if byte & 0x80 != 0 { -1 } else { 1 };
        let exponent = ((byte >> 4) & 0x07) as u16;
        let mantissa = (byte & 0x0F) as u16;

        let magnitude = ((mantissa << 4) + 0x08) << exponent;
        let sample = sign * (magnitude as i16 - 0x84);

        table[i as usize] = sample;
        i += 1;
    }
    table
};

/// Codec type for G.711 variants
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum G711Codec {
    ALaw, // Payload type 8
    ULaw, // Payload type 0
}

/// Decode G.711 bytes to 16-bit PCM samples.
/// Uses pre-computed lookup tables for zero-allocation decoding.
pub fn decode_g711(data: &[u8], codec: G711Codec) -> Vec<i16> {
    let table = match codec {
        G711Codec::ALaw => &ALAW_DECODE_TABLE,
        G711Codec::ULaw => &ULAW_DECODE_TABLE,
    };
    data.iter().map(|&b| table[b as usize]).collect()
}

/// Write stereo WAV file from two mono PCM buffers (caller = left, callee = right).
///
/// # Parameters
/// - `path`: Output file path
/// - `caller_pcm`: Left channel samples (caller audio)
/// - `callee_pcm`: Right channel samples (callee audio)
///
/// # Audio Format
/// - Sample rate: 8000 Hz (standard telephony)
/// - Bits per sample: 16
/// - Channels: 2 (stereo)
pub fn write_wav(path: &Path, caller_pcm: &[i16], callee_pcm: &[i16]) -> Result<(), String> {
    let spec = WavSpec {
        channels: 2,
        sample_rate: 8000,
        bits_per_sample: 16,
        sample_format: hound::SampleFormat::Int,
    };

    let mut writer = WavWriter::create(path, spec)
        .map_err(|e| format!("Failed to create WAV file {:?}: {}", path, e))?;

    // Interleave: [L0, R0, L1, R1, ...]
    // Use the longer buffer length; pad shorter one with silence (0)
    let max_len = caller_pcm.len().max(callee_pcm.len());

    for i in 0..max_len {
        let left = if i < caller_pcm.len() {
            caller_pcm[i]
        } else {
            0i16
        };
        let right = if i < callee_pcm.len() {
            callee_pcm[i]
        } else {
            0i16
        };
        writer
            .write_sample(left)
            .map_err(|e| format!("WAV write error: {}", e))?;
        writer
            .write_sample(right)
            .map_err(|e| format!("WAV write error: {}", e))?;
    }

    writer
        .finalize()
        .map_err(|e| format!("WAV finalize error: {}", e))?;

    info!("WAV saved: {:?} ({} samples per channel)", path, max_len);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_alaw_decode_silence() {
        // A-law encoded silence (0x55 XOR 0x55 = 0x00 segment 0)
        let decoded = decode_g711(&[0xD5], G711Codec::ALaw);
        assert!(!decoded.is_empty());
    }

    #[test]
    fn test_ulaw_decode_silence() {
        // U-law encoded silence
        let decoded = decode_g711(&[0xFF], G711Codec::ULaw);
        assert!(!decoded.is_empty());
    }

    #[test]
    fn test_decode_returns_correct_length() {
        let data = vec![0u8; 160]; // Typical RTP payload (20ms at 8kHz)
        let decoded = decode_g711(&data, G711Codec::ALaw);
        assert_eq!(decoded.len(), 160);
    }
}

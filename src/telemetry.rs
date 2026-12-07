//! RFC 3550 Interarrival Jitter & ITU-T G.107 E-Model MOS Telemetry.
//!
//! Computes deterministic per-SSRC RTP stream health metrics (packet loss,
//! sequence wraparound, out-of-order / duplicate counts, RFC 3550 jitter) and
//! maps impairments to narrowband R-factor and Mean Opinion Score (MOS).

/// Summary metrics for a single RTP SSRC stream.
#[derive(Debug, Clone, PartialEq)]
pub struct StreamTelemetrySummary {
    pub ssrc: u32,
    pub packets_received: u64,
    pub packets_expected: u64,
    pub packets_lost: u64,
    pub packets_out_of_order: u64,
    pub packets_duplicate: u64,
    pub packet_loss_pct: f64,
    pub jitter_ms: f64,
    pub max_jitter_ms: f64,
}

/// Narrowband ITU-T G.107 E-Model parameters (defaulting to G.711 with PLC).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EModelParams {
    /// Basic signal-to-noise ratio (default 93.2 for narrowband telephony).
    pub r0: f64,
    /// Codec equipment impairment factor (0.0 for G.711 PCMU/PCMA).
    pub ie: f64,
    /// Packet-loss robustness factor (25.1 for G.711 with PLC; 4.3 without PLC).
    pub bpl: f64,
    /// One-way mouth-to-ear delay in milliseconds.
    pub one_way_delay_ms: f64,
    /// Advantage factor A (0.0 for wired/LAN VoIP).
    pub advantage_factor: f64,
}

impl Default for EModelParams {
    fn default() -> Self {
        Self::g711_plc(20.0)
    }
}

impl EModelParams {
    /// G.711 narrowband baseline with Packet Loss Concealment enabled.
    pub fn g711_plc(one_way_delay_ms: f64) -> Self {
        Self {
            r0: 93.2,
            ie: 0.0,
            bpl: 25.1,
            one_way_delay_ms,
            advantage_factor: 0.0,
        }
    }
}

/// Output of the ITU-T G.107 E-Model transmission rating calculation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QualityEstimate {
    pub r_factor: f64,
    pub mos: f64,
    pub delay_impairment: f64,
    pub equipment_impairment: f64,
}

/// Compute ITU-T G.107 R-factor and MOS from packet loss percentage `[0.0, 100.0]`,
/// jitter (added to effective playout delay if desired via `params`), and `EModelParams`.
pub fn estimate_mos(packet_loss_pct: f64, jitter_ms: f64, params: EModelParams) -> QualityEstimate {
    let ppl = packet_loss_pct.clamp(0.0, 100.0);
    // Jitter buffer absorbs ~2x interarrival jitter into effective one-way delay.
    let ta = (params.one_way_delay_ms + 2.0 * jitter_ms.max(0.0)).max(0.0);

    // Cole & Rosenbluth (2001) narrowband approximation of ITU-T G.107 Id(Ta)
    let id = if ta > 177.3 {
        0.024 * ta + 0.11 * (ta - 177.3)
    } else {
        0.024 * ta
    };

    let denom = ppl + params.bpl;
    let ie_eff = if denom > 0.0 {
        params.ie + (95.0 - params.ie) * (ppl / denom)
    } else {
        params.ie
    };

    let r_factor = (params.r0 - id - ie_eff + params.advantage_factor).clamp(0.0, 100.0);
    let mos = r_to_mos(r_factor);

    QualityEstimate {
        r_factor,
        mos,
        delay_impairment: id,
        equipment_impairment: ie_eff,
    }
}

/// Standard ITU-T G.107 R-factor to MOS conversion clamped to `[1.0, 4.5]`.
pub fn r_to_mos(r_factor: f64) -> f64 {
    if r_factor <= 0.0 {
        return 1.0;
    }
    if r_factor >= 100.0 {
        return 4.5;
    }
    let mos = 1.0 + 0.035 * r_factor + 7.0e-6 * r_factor * (r_factor - 60.0) * (100.0 - r_factor);
    mos.clamp(1.0, 4.5)
}

/// Stateful per-SSRC tracker implementing RFC 3550 Appendix A.1 sequence
/// extension and Appendix A.8 interarrival jitter estimation.
#[derive(Debug, Clone)]
pub struct RtpStreamTracker {
    ssrc: u32,
    clock_rate_hz: u32,
    base_ext_seq: Option<u64>,
    max_ext_seq: u64,
    max_seq: u16,
    cycles: u32,
    /// Bitmask of seen packets relative to `max_ext_seq` (bit 0 = max_ext_seq).
    seen_window: u64,
    packets_received: u64,
    packets_unique: u64,
    packets_out_of_order: u64,
    packets_duplicate: u64,
    prev_arrival_ticks: Option<f64>,
    prev_rtp_ts: Option<u32>,
    jitter_ticks: f64,
    max_jitter_ticks: f64,
}

impl RtpStreamTracker {
    /// Create a new tracker for `ssrc` at `clock_rate_hz` (8000 Hz for G.711).
    pub fn new(ssrc: u32, clock_rate_hz: u32) -> Self {
        Self {
            ssrc,
            clock_rate_hz: clock_rate_hz.max(1),
            base_ext_seq: None,
            max_ext_seq: 0,
            max_seq: 0,
            cycles: 0,
            seen_window: 0,
            packets_received: 0,
            packets_unique: 0,
            packets_out_of_order: 0,
            packets_duplicate: 0,
            prev_arrival_ticks: None,
            prev_rtp_ts: None,
            jitter_ticks: 0.0,
            max_jitter_ticks: 0.0,
        }
    }

    /// Observe an RTP packet with sequence number `seq`, RTP timestamp `rtp_ts`,
    /// and wall/capture arrival time `arrival_secs` (monotonically increasing seconds).
    pub fn observe(&mut self, seq: u16, rtp_ts: u32, arrival_secs: f64) {
        self.packets_received += 1;

        let ext_seq = match self.base_ext_seq {
            None => {
                let initial = u64::from(seq);
                self.base_ext_seq = Some(initial);
                self.max_ext_seq = initial;
                self.max_seq = seq;
                self.seen_window = 1;
                self.packets_unique = 1;
                initial
            }
            Some(_) => {
                let udelta = seq.wrapping_sub(self.max_seq);
                // RFC 3550 A.1: strictly ahead (wrapping) vs duplicate/late packet
                if udelta > 0 && udelta < 0x8000 {
                    if seq < self.max_seq {
                        self.cycles = self.cycles.wrapping_add(1);
                    }
                    let new_ext = (u64::from(self.cycles) << 16) | u64::from(seq);
                    let shift = new_ext.saturating_sub(self.max_ext_seq);
                    self.seen_window = if shift >= 64 {
                        1
                    } else {
                        (self.seen_window << shift) | 1
                    };
                    self.max_seq = seq;
                    self.max_ext_seq = new_ext;
                    self.packets_unique += 1;
                    new_ext
                } else {
                    // Sequence arrived behind `max_seq` (late or duplicate)
                    let back = self.max_seq.wrapping_sub(seq) as u64;
                    let candidate_ext = self.max_ext_seq.saturating_sub(back);
                    if back < 64 {
                        let mask = 1u64 << back;
                        if self.seen_window & mask != 0 {
                            self.packets_duplicate += 1;
                        } else {
                            self.seen_window |= mask;
                            self.packets_unique += 1;
                            self.packets_out_of_order += 1;
                        }
                    } else {
                        self.packets_out_of_order += 1;
                    }
                    candidate_ext
                }
            }
        };

        let _ = ext_seq;

        let arrival_ticks = arrival_secs * f64::from(self.clock_rate_hz);
        if let (Some(prev_arr), Some(prev_ts)) = (self.prev_arrival_ticks, self.prev_rtp_ts) {
            let transit_delta = arrival_ticks - prev_arr;
            let rtp_delta = (rtp_ts.wrapping_sub(prev_ts) as i32) as f64;
            let d = transit_delta - rtp_delta;
            self.jitter_ticks += (d.abs() - self.jitter_ticks) / 16.0;
            if self.jitter_ticks > self.max_jitter_ticks {
                self.max_jitter_ticks = self.jitter_ticks;
            }
        }
        self.prev_arrival_ticks = Some(arrival_ticks);
        self.prev_rtp_ts = Some(rtp_ts);
    }

    /// Snapshot current stream telemetry metrics.
    pub fn summary(&self) -> StreamTelemetrySummary {
        let packets_expected = match self.base_ext_seq {
            Some(base) => self.max_ext_seq.saturating_sub(base) + 1,
            None => 0,
        };
        let packets_lost = packets_expected.saturating_sub(self.packets_unique);
        let packet_loss_pct = if packets_expected > 0 {
            (packets_lost as f64 / packets_expected as f64) * 100.0
        } else {
            0.0
        };
        let ticks_per_ms = f64::from(self.clock_rate_hz) / 1000.0;
        let jitter_ms = self.jitter_ticks / ticks_per_ms;
        let max_jitter_ms = self.max_jitter_ticks / ticks_per_ms;

        StreamTelemetrySummary {
            ssrc: self.ssrc,
            packets_received: self.packets_received,
            packets_expected,
            packets_lost,
            packets_out_of_order: self.packets_out_of_order,
            packets_duplicate: self.packets_duplicate,
            packet_loss_pct,
            jitter_ms,
            max_jitter_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_steady_g711_stream_has_zero_jitter_and_high_mos() {
        let mut tracker = RtpStreamTracker::new(0x11223344, 8000);
        for i in 0..50u32 {
            tracker.observe(100 + i as u16, 1600 + i * 160, f64::from(i) * 0.020);
        }
        let s = tracker.summary();
        assert_eq!(s.packets_received, 50);
        assert_eq!(s.packets_expected, 50);
        assert_eq!(s.packets_lost, 0);
        assert!(s.jitter_ms.abs() < 1e-9);

        let q = estimate_mos(s.packet_loss_pct, s.jitter_ms, EModelParams::default());
        assert!(q.mos > 4.35, "expected MOS > 4.35, got {}", q.mos);
    }

    #[test]
    fn test_rfc3550_jitter_impulse_convergence() {
        let mut tracker = RtpStreamTracker::new(1, 8000);
        tracker.observe(1, 0, 0.000);
        // 10 ms early/late perturbation -> |D| = 80 ticks -> J = 80 / 16 = 5 ticks = 0.625 ms
        tracker.observe(2, 160, 0.030);
        let s = tracker.summary();
        assert!((s.jitter_ms - 0.625).abs() < 1e-6);
    }

    #[test]
    fn test_sequence_wraparound_no_false_loss() {
        let mut tracker = RtpStreamTracker::new(42, 8000);
        let seqs = [65533u16, 65534, 65535, 0, 1, 2];
        for (idx, &seq) in seqs.iter().enumerate() {
            tracker.observe(seq, (idx as u32) * 160, (idx as f64) * 0.020);
        }
        let s = tracker.summary();
        assert_eq!(s.packets_expected, 6);
        assert_eq!(s.packets_lost, 0);
        assert_eq!(s.packets_out_of_order, 0);
    }

    #[test]
    fn test_out_of_order_and_duplicate_accounting() {
        let mut tracker = RtpStreamTracker::new(7, 8000);
        tracker.observe(10, 0, 0.000);
        tracker.observe(12, 320, 0.040);
        tracker.observe(11, 160, 0.045); // out-of-order fill
        tracker.observe(12, 320, 0.050); // duplicate
        let s = tracker.summary();
        assert_eq!(s.packets_received, 4);
        assert_eq!(s.packets_expected, 3);
        assert_eq!(s.packets_lost, 0);
        assert_eq!(s.packets_out_of_order, 1);
        assert_eq!(s.packets_duplicate, 1);
    }

    #[test]
    fn test_mos_decreases_monotonically_with_loss_and_delay() {
        let clean = estimate_mos(0.0, 0.0, EModelParams::g711_plc(20.0));
        let lossy = estimate_mos(5.0, 12.0, EModelParams::g711_plc(20.0));
        let high_delay = estimate_mos(5.0, 12.0, EModelParams::g711_plc(220.0));
        assert!(clean.mos > lossy.mos);
        assert!(lossy.mos > high_delay.mos);
        assert!(high_delay.mos >= 1.0 && clean.mos <= 4.5);
    }
}

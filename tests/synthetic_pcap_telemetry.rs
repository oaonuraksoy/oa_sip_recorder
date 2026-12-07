use oa_sip::pcap_reader::{analyze_pcap_bytes, analyze_pcap_file, PcapWriter};
use oa_sip::telemetry::EModelParams;
use std::path::Path;

fn build_rtp_packet(pt: u8, seq: u16, ts: u32, ssrc: u32, payload_len: usize) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(12 + payload_len);
    pkt.push(0x80); // V=2
    pkt.push(pt & 0x7F);
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&ts.to_be_bytes());
    pkt.extend_from_slice(&ssrc.to_be_bytes());
    pkt.resize(12 + payload_len, 0xD5);
    pkt
}

fn build_synthetic_call_pcap() -> Vec<u8> {
    let mut writer = PcapWriter::new();
    let caller_ip = [192, 168, 10, 10];
    let callee_ip = [192, 168, 10, 20];

    let invite = concat!(
        "INVITE sip:200@192.168.10.20 SIP/2.0\r\n",
        "Call-ID: synth-call-001@voip.local\r\n",
        "From: <sip:100@192.168.10.10>;tag=a1\r\n",
        "To: <sip:200@192.168.10.20>\r\n",
        "Content-Type: application/sdp\r\n\r\n",
        "v=0\r\nc=IN IP4 192.168.10.10\r\nm=audio 10000 RTP/AVP 8\r\n"
    );
    writer
        .write_udp_ipv4(1.000, caller_ip, callee_ip, 5060, 5060, invite.as_bytes())
        .expect("INVITE frame");

    let ok_200 = concat!(
        "SIP/2.0 200 OK\r\n",
        "Call-ID: synth-call-001@voip.local\r\n",
        "From: <sip:100@192.168.10.10>;tag=a1\r\n",
        "To: <sip:200@192.168.10.20>;tag=b2\r\n",
        "Content-Type: application/sdp\r\n\r\n",
        "v=0\r\nc=IN IP4 192.168.10.20\r\nm=audio 20000 RTP/AVP 8\r\n"
    );
    writer
        .write_udp_ipv4(1.020, callee_ip, caller_ip, 5060, 5060, ok_200.as_bytes())
        .expect("200 OK frame");

    // Stream 1 (SSRC 0x1000_0001): 40 clean steady packets, 20 ms spacing, 0% loss
    for i in 0..40u32 {
        let rtp = build_rtp_packet(8, 1000 + i as u16, i * 160, 0x1000_0001, 160);
        writer
            .write_udp_ipv4(
                1.100 + f64::from(i) * 0.020,
                caller_ip,
                callee_ip,
                10000,
                20000,
                &rtp,
            )
            .expect("clean RTP frame");
    }

    // Stream 2 (SSRC 0x2000_0002): 40 expected packets, drop 2 (5% loss), +/-12 ms jitter
    for i in 0..40u32 {
        if i == 15 || i == 28 {
            continue;
        }
        let jitter_offset = if i % 2 == 0 { 0.012 } else { -0.012 };
        let rtp = build_rtp_packet(8, 2000 + i as u16, i * 160, 0x2000_0002, 160);
        writer
            .write_udp_ipv4(
                1.100 + f64::from(i) * 0.020 + jitter_offset,
                callee_ip,
                caller_ip,
                20000,
                10000,
                &rtp,
            )
            .expect("degraded RTP frame");
    }

    let bye = concat!(
        "BYE sip:200@192.168.10.20 SIP/2.0\r\n",
        "Call-ID: synth-call-001@voip.local\r\n",
        "From: <sip:100@192.168.10.10>;tag=a1\r\n",
        "To: <sip:200@192.168.10.20>;tag=b2\r\n\r\n"
    );
    writer
        .write_udp_ipv4(2.000, caller_ip, callee_ip, 5060, 5060, bye.as_bytes())
        .expect("BYE frame");

    writer.into_bytes()
}

#[test]
fn test_in_memory_synthetic_voip_telemetry() {
    let bytes = build_synthetic_call_pcap();
    let report = analyze_pcap_bytes(&bytes, EModelParams::default()).expect("valid PCAP");

    assert_eq!(report.sip_call_ids, vec!["synth-call-001@voip.local"]);
    assert_eq!(report.streams.len(), 2);

    let clean = &report.streams[0];
    assert_eq!(clean.telemetry.ssrc, 0x1000_0001);
    assert_eq!(clean.telemetry.packets_received, 40);
    assert_eq!(clean.telemetry.packets_lost, 0);
    assert!(clean.telemetry.jitter_ms < 0.01);
    assert!(clean.quality.mos > 4.35);

    let degraded = &report.streams[1];
    assert_eq!(degraded.telemetry.ssrc, 0x2000_0002);
    assert_eq!(degraded.telemetry.packets_received, 38);
    assert_eq!(degraded.telemetry.packets_lost, 2);
    assert!((degraded.telemetry.packet_loss_pct - 5.0).abs() < 1e-6);
    assert!(degraded.telemetry.jitter_ms > 5.0);
    assert!(degraded.quality.mos < clean.quality.mos);
}

#[test]
fn test_disk_fixture_synthetic_voip_call_pcap() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("synthetic_voip_call.pcap");
    assert!(fixture.exists(), "missing fixture: {:?}", fixture);

    let report = analyze_pcap_file(&fixture, EModelParams::default()).expect("fixture analysis");
    assert_eq!(report.sip_call_ids, vec!["synth-call-001@voip.local"]);
    assert_eq!(report.streams.len(), 2);
    assert!(report.streams[1].quality.mos < report.streams[0].quality.mos);
}

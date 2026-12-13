//! IPv4 / IPv6 / TCP / UDP paket ayrıştırma, TLS ClientHello SNI çözümleme,
//! TLS Record parçalama ve RFC 1071 sağlama toplamı (checksum) motoru.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy)]
pub struct ParsedPacket {
    pub version: IpVersion,
    pub ip_header_len: usize,
    pub l4_proto: u8,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub ttl: u8,
    pub ip_id: u16,
}

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
#[cfg(test)]
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

pub fn parse_ip_packet(pkt: &[u8]) -> Option<ParsedPacket> {
    if pkt.is_empty() {
        return None;
    }
    let ver = pkt[0] >> 4;
    match ver {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            let effective_len = total_len.min(pkt.len());
            if effective_len < ihl {
                return None;
            }
            let ip_id = u16::from_be_bytes([pkt[4], pkt[5]]);
            let ttl = pkt[8];
            let proto = pkt[9];
            parse_l4(IpVersion::V4, ihl, proto, ttl, ip_id, pkt, effective_len)
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let effective_len = (40 + payload_len).min(pkt.len());
            let proto = pkt[6];
            let ttl = pkt[7];
            parse_l4(IpVersion::V6, 40, proto, ttl, 0, pkt, effective_len)
        }
        _ => None,
    }
}

fn parse_l4(
    version: IpVersion,
    ip_hdr: usize,
    proto: u8,
    ttl: u8,
    ip_id: u16,
    pkt: &[u8],
    total_len: usize,
) -> Option<ParsedPacket> {
    if proto == PROTO_TCP {
        if total_len < ip_hdr + 20 {
            return None;
        }
        let src_port = u16::from_be_bytes([pkt[ip_hdr], pkt[ip_hdr + 1]]);
        let dst_port = u16::from_be_bytes([pkt[ip_hdr + 2], pkt[ip_hdr + 3]]);
        let data_offset = ((pkt[ip_hdr + 12] >> 4) as usize) * 4;
        if data_offset < 20 || total_len < ip_hdr + data_offset {
            return None;
        }
        let tcp_flags = pkt[ip_hdr + 13];
        let payload_offset = ip_hdr + data_offset;
        Some(ParsedPacket {
            version,
            ip_header_len: ip_hdr,
            l4_proto: proto,
            payload_offset,
            payload_len: total_len - payload_offset,
            src_port,
            dst_port,
            tcp_flags,
            ttl,
            ip_id,
        })
    } else if proto == PROTO_UDP {
        if total_len < ip_hdr + 8 {
            return None;
        }
        let src_port = u16::from_be_bytes([pkt[ip_hdr], pkt[ip_hdr + 1]]);
        let dst_port = u16::from_be_bytes([pkt[ip_hdr + 2], pkt[ip_hdr + 3]]);
        let payload_offset = ip_hdr + 8;
        Some(ParsedPacket {
            version,
            ip_header_len: ip_hdr,
            l4_proto: proto,
            payload_offset,
            payload_len: total_len - payload_offset,
            src_port,
            dst_port,
            tcp_flags: 0,
            ttl,
            ip_id,
        })
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSniInfo {
    pub hostname: String,
    /// SNI alan adı baytlarının TLS payload içindeki başlangıç ofseti
    pub sni_offset: usize,
    pub sni_len: usize,
    /// TLS record toplam uzunluğu (5 + record_len)
    pub record_len: usize,
}

/// TLS ClientHello içinden SNI host adını ve tam ofsetini ayrıştırır.
pub fn parse_tls_client_hello_sni(payload: &[u8]) -> Option<TlsSniInfo> {
    if payload.len() < 43 {
        return None;
    }
    // TLS Handshake (0x16), Version 0x03 0x00..0x04, ClientHello (0x01)
    if payload[0] != 0x16 || payload[1] != 0x03 || payload[5] != 0x01 {
        return None;
    }
    let record_payload_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let record_len = (5 + record_payload_len).min(payload.len());

    // Handshake body starts at offset 9:
    // client_version (2) + random (32) = 34 -> offset 43
    let mut pos = 43;
    if pos >= record_len {
        return None;
    }
    // Session ID
    let session_id_len = payload[pos] as usize;
    pos = pos.checked_add(1 + session_id_len)?;
    if pos + 2 > record_len {
        return None;
    }
    // Cipher suites
    let cipher_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos = pos.checked_add(2 + cipher_len)?;
    if pos + 1 > record_len {
        return None;
    }
    // Compression methods
    let comp_len = payload[pos] as usize;
    pos = pos.checked_add(1 + comp_len)?;
    if pos + 2 > record_len {
        return None;
    }
    // Extensions length
    let ext_total_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(record_len);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // server_name_list_length (2), name_type (1 == 0x00), host_name_length (2)
            let mut s_pos = pos + 2;
            let s_end = pos + ext_len;
            while s_pos + 3 <= s_end {
                let name_type = payload[s_pos];
                let name_len = u16::from_be_bytes([payload[s_pos + 1], payload[s_pos + 2]]) as usize;
                s_pos += 3;
                if s_pos + name_len > s_end {
                    break;
                }
                if name_type == 0x00 && name_len > 0 {
                    let hostname = String::from_utf8_lossy(&payload[s_pos..s_pos + name_len]).to_string();
                    return Some(TlsSniInfo {
                        hostname,
                        sni_offset: s_pos,
                        sni_len: name_len,
                        record_len,
                    });
                }
                s_pos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

/// TLS ClientHello paketini TLS Record katmanında iki ayrı TLS kaydına böler.
/// DPI cihazları genellikle tek bir 0x16 record başlığı beklediği için çok etkilidir.
pub fn split_tls_record_payload(payload: &[u8], split_at_body_idx: usize) -> Option<Vec<u8>> {
    if payload.len() < 12 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if 5 + rec_len != payload.len() || split_at_body_idx == 0 || split_at_body_idx >= rec_len {
        return None;
    }
    let ver_major = payload[1];
    let ver_minor = payload[2];
    let first_len = split_at_body_idx as u16;
    let second_len = (rec_len - split_at_body_idx) as u16;

    let mut out = Vec::with_capacity(payload.len() + 5);
    out.push(0x16);
    out.push(ver_major);
    out.push(ver_minor);
    out.extend_from_slice(&first_len.to_be_bytes());
    out.extend_from_slice(&payload[5..5 + split_at_body_idx]);

    out.push(0x16);
    out.push(ver_major);
    out.push(ver_minor);
    out.extend_from_slice(&second_len.to_be_bytes());
    out.extend_from_slice(&payload[5 + split_at_body_idx..]);
    Some(out)
}

/// HTTP istek başlığında "Host:" alanını "hoSt:" yaparak basit DPI eşleşmelerini bozar.
pub fn tamper_http_host_case(payload: &mut [u8]) -> bool {
    const METHODS: [&[u8]; 7] = [
        b"GET ",
        b"HEAD ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"CONNECT ",
        b"OPTIONS ",
    ];
    if !METHODS.iter().any(|m| payload.starts_with(m)) {
        return false;
    }
    if let Some(pos) = find_subslice(payload, b"\r\nHost: ") {
        payload[pos + 2..pos + 8].copy_from_slice(b"hoSt: ");
        return true;
    }
    false
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn internet_checksum_sum(data: &[u8], init: u32) -> u32 {
    let mut sum = init;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    sum
}

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// IPv4 başlık ve TCP/UDP L4 checksum'larını yeniden hesaplar.
pub fn recalc_checksums(pkt: &mut [u8]) {
    let Some(parsed) = parse_ip_packet(pkt) else {
        return;
    };
    match parsed.version {
        IpVersion::V4 => {
            let ihl = parsed.ip_header_len;
            pkt[10] = 0;
            pkt[11] = 0;
            let ip_csum = fold_checksum(internet_checksum_sum(&pkt[..ihl], 0));
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            let l4_end = total_len.min(pkt.len());
            let l4_len = (l4_end - ihl) as u32;

            let csum_off = if parsed.l4_proto == PROTO_TCP {
                ihl + 16
            } else if parsed.l4_proto == PROTO_UDP {
                ihl + 6
            } else {
                return;
            };
            if csum_off + 2 > l4_end {
                return;
            }
            pkt[csum_off] = 0;
            pkt[csum_off + 1] = 0;

            let mut pseudo = 0u32;
            pseudo = internet_checksum_sum(&pkt[12..20], pseudo); // src + dst
            pseudo += parsed.l4_proto as u32;
            pseudo += l4_len;
            let l4_sum = internet_checksum_sum(&pkt[ihl..l4_end], pseudo);
            let mut l4_csum = fold_checksum(l4_sum);
            if parsed.l4_proto == PROTO_UDP && l4_csum == 0 {
                l4_csum = 0xFFFF;
            }
            pkt[csum_off..csum_off + 2].copy_from_slice(&l4_csum.to_be_bytes());
        }
        IpVersion::V6 => {
            let ihl = 40usize;
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let l4_end = (ihl + payload_len).min(pkt.len());
            let l4_len = (l4_end - ihl) as u32;

            let csum_off = if parsed.l4_proto == PROTO_TCP {
                ihl + 16
            } else if parsed.l4_proto == PROTO_UDP {
                ihl + 6
            } else {
                return;
            };
            if csum_off + 2 > l4_end {
                return;
            }
            pkt[csum_off] = 0;
            pkt[csum_off + 1] = 0;

            let mut pseudo = 0u32;
            pseudo = internet_checksum_sum(&pkt[8..40], pseudo);
            pseudo += (l4_len >> 16) + (l4_len & 0xFFFF);
            pseudo += parsed.l4_proto as u32;
            let l4_sum = internet_checksum_sum(&pkt[ihl..l4_end], pseudo);
            let mut l4_csum = fold_checksum(l4_sum);
            if parsed.l4_proto == PROTO_UDP && l4_csum == 0 {
                l4_csum = 0xFFFF;
            }
            pkt[csum_off..csum_off + 2].copy_from_slice(&l4_csum.to_be_bytes());
        }
    }
}

/// Var olan TCP paketini iki ayrı TCP segmentine böler ve sequence numaralarını günceller.
/// `reverse = true` ise ikinci parçayı önce gönderir (TCP Disorder).
pub fn split_tcp_packet(
    pkt: &[u8],
    split_payload_at: usize,
    reverse: bool,
    window_clamp: Option<u16>,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let parsed = parse_ip_packet(pkt)?;
    if parsed.l4_proto != PROTO_TCP || parsed.payload_len < 2 {
        return None;
    }
    if split_payload_at == 0 || split_payload_at >= parsed.payload_len {
        return None;
    }
    let hdr_end = parsed.payload_offset;
    let first_payload = &pkt[hdr_end..hdr_end + split_payload_at];
    let second_payload = &pkt[hdr_end + split_payload_at..hdr_end + parsed.payload_len];

    let mut seg1 = Vec::with_capacity(hdr_end + first_payload.len());
    seg1.extend_from_slice(&pkt[..hdr_end]);
    seg1.extend_from_slice(first_payload);

    let mut seg2 = Vec::with_capacity(hdr_end + second_payload.len());
    seg2.extend_from_slice(&pkt[..hdr_end]);
    seg2.extend_from_slice(second_payload);

    // Update IP total/payload length
    set_ip_packet_len(&mut seg1, parsed.version);
    set_ip_packet_len(&mut seg2, parsed.version);

    // Clear PSH on first segment if desired; update TCP SEQ on seg2
    let ihl = parsed.ip_header_len;
    let orig_seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
    let seg2_seq = orig_seq.wrapping_add(split_payload_at as u32);
    seg2[ihl + 4..ihl + 8].copy_from_slice(&seg2_seq.to_be_bytes());

    if let Some(win) = window_clamp {
        seg1[ihl + 14..ihl + 16].copy_from_slice(&win.to_be_bytes());
        seg2[ihl + 14..ihl + 16].copy_from_slice(&win.to_be_bytes());
    }

    recalc_checksums(&mut seg1);
    recalc_checksums(&mut seg2);

    if reverse {
        Some((seg2, seg1))
    } else {
        Some((seg1, seg2))
    }
}

/// Düşük TTL / bozuk checksum veya yanlış SEQ ile sahte DPI şaşırtma paketi üretir.
pub fn build_fake_tcp_packet(
    pkt: &[u8],
    fake_ttl: u8,
    wrong_checksum: bool,
    wrong_seq: bool,
    fake_payload: &[u8],
) -> Option<Vec<u8>> {
    let parsed = parse_ip_packet(pkt)?;
    if parsed.l4_proto != PROTO_TCP {
        return None;
    }
    let hdr_end = parsed.payload_offset;
    let mut fake = Vec::with_capacity(hdr_end + fake_payload.len());
    fake.extend_from_slice(&pkt[..hdr_end]);
    fake.extend_from_slice(fake_payload);

    set_ip_packet_len(&mut fake, parsed.version);

    match parsed.version {
        IpVersion::V4 => {
            fake[8] = fake_ttl.max(1);
        }
        IpVersion::V6 => {
            fake[7] = fake_ttl.max(1);
        }
    }

    let ihl = parsed.ip_header_len;
    if wrong_seq {
        let seq = u32::from_be_bytes([fake[ihl + 4], fake[ihl + 5], fake[ihl + 6], fake[ihl + 7]]);
        let bad_seq = seq.wrapping_sub(65536);
        fake[ihl + 4..ihl + 8].copy_from_slice(&bad_seq.to_be_bytes());
    }

    recalc_checksums(&mut fake);

    if wrong_checksum {
        let csum_off = ihl + 16;
        fake[csum_off] ^= 0x55;
        fake[csum_off + 1] ^= 0xAA;
    }
    Some(fake)
}

fn set_ip_packet_len(pkt: &mut [u8], ver: IpVersion) {
    match ver {
        IpVersion::V4 => {
            let len = pkt.len() as u16;
            pkt[2..4].copy_from_slice(&len.to_be_bytes());
        }
        IpVersion::V6 => {
            let plen = (pkt.len() - 40) as u16;
            pkt[4..6].copy_from_slice(&plen.to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ipv4_tcp_packet(payload: &[u8]) -> Vec<u8> {
        let total = (40 + payload.len()) as u16;
        let mut pkt = vec![0u8; 40 + payload.len()];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        // TCP
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[32] = 0x50; // data offset = 20
        pkt[33] = TCP_ACK | TCP_PSH;
        pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);
        recalc_checksums(&mut pkt);
        pkt
    }

    #[test]
    fn parses_tls_sni_and_splits() {
        let host = b"discord.com";
        let sni_entry_len = 3 + host.len();
        let sni_ext_len = 2 + sni_entry_len;
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        ext.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ext.extend_from_slice(host);

        let mut ch = Vec::new();
        ch.push(0x16);
        ch.extend_from_slice(&[0x03, 0x01]);
        let body_len = 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + ext.len();
        ch.extend_from_slice(&(body_len as u16).to_be_bytes());
        ch.push(0x01); // ClientHello
        ch.extend_from_slice(&[0, 0, 0]);
        ch.extend_from_slice(&[0x03, 0x03]);
        ch.extend_from_slice(&[0xAA; 32]);
        ch.push(0); // session id
        ch.extend_from_slice(&2u16.to_be_bytes());
        ch.extend_from_slice(&[0x13, 0x01]);
        ch.push(1);
        ch.push(0);
        ch.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        ch.extend_from_slice(&ext);

        let sni = parse_tls_client_hello_sni(&ch).expect("must extract SNI");
        assert_eq!(sni.hostname, "discord.com");

        let split_rec = split_tls_record_payload(&ch, 10).expect("must split TLS record");
        assert_eq!(split_rec.len(), ch.len() + 5);
        assert_eq!(split_rec[0], 0x16);
        assert_eq!(split_rec[15], 0x16);

        let pkt = sample_ipv4_tcp_packet(&ch);
        let (seg_a, seg_b) = split_tcp_packet(&pkt, sni.sni_offset + 3, true, Some(40)).unwrap();
        let pa = parse_ip_packet(&seg_a).unwrap();
        let pb = parse_ip_packet(&seg_b).unwrap();
        assert_eq!(pa.payload_len + pb.payload_len, ch.len());
    }

    #[test]
    fn tampers_http_host() {
        let mut req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
        assert!(tamper_http_host_case(&mut req));
        assert!(req.windows(8).any(|w| w == b"\r\nhoSt: "));
    }

    #[test]
    fn builds_fake_packet_with_ttl_and_corrupt_checksum() {
        let orig = sample_ipv4_tcp_packet(b"hello world");
        let fake = build_fake_tcp_packet(&orig, 3, true, true, b"fake").unwrap();
        assert_eq!(fake[8], 3);
        let orig_seq = u32::from_be_bytes([orig[24], orig[25], orig[26], orig[27]]);
        let fake_seq = u32::from_be_bytes([fake[24], fake[25], fake[26], fake[27]]);
        assert_eq!(fake_seq, orig_seq.wrapping_sub(65536));
        // Flip back the corruption and verify it differs from valid checksum
        let mut clean = fake.clone();
        recalc_checksums(&mut clean);
        assert_ne!(fake[36..38], clean[36..38]);
    }
}

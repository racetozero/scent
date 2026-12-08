//! QUIC Initial decryption, to read the TLS server name of HTTP/3 traffic.
//!
//! A client Initial packet is encrypted with keys that anyone can derive from
//! its destination connection ID (RFC 9001 section 5.2, RFC 9369 for QUIC
//! v2). scent derives them, removes header protection, opens the payload and
//! reassembles the CRYPTO frames, which hold a normal TLS ClientHello. Clients
//! split that hello over several packets and shuffle the frames, so the
//! reassembly works by offset.

use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;

use crate::tls::{self, Hello, Progress};

const V1: u32 = 0x0000_0001;
const V2: u32 = 0x6b33_43cf;
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
/// Stop after this many client packets without a complete hello.
const MAX_PACKETS: u8 = 6;

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand_label<const N: usize>(prk: &hkdf::Prk, label: &[u8]) -> Option<[u8; N]> {
    let full_len = 6 + label.len();
    let mut info = Vec::with_capacity(4 + full_len);
    info.extend_from_slice(&(N as u16).to_be_bytes());
    info.push(full_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let info = [info.as_slice()];
    let okm = prk.expand(&info, Len(N)).ok()?;
    let mut out = [0u8; N];
    okm.fill(&mut out).ok()?;
    Some(out)
}

struct Keys {
    aead: LessSafeKey,
    hp: HeaderProtectionKey,
    iv: [u8; 12],
}

impl Keys {
    fn client(version: u32, dcid: &[u8]) -> Option<Self> {
        let (salt, key_label, iv_label, hp_label): (&[u8], &[u8], &[u8], &[u8]) = match version {
            V1 => (&SALT_V1, b"quic key", b"quic iv", b"quic hp"),
            V2 => (&SALT_V2, b"quicv2 key", b"quicv2 iv", b"quicv2 hp"),
            _ => return None,
        };
        let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(dcid);
        let client: [u8; 32] = expand_label(&initial, b"client in")?;
        let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client);
        let key: [u8; 16] = expand_label(&client, key_label)?;
        let iv: [u8; 12] = expand_label(&client, iv_label)?;
        let hp: [u8; 16] = expand_label(&client, hp_label)?;
        Some(Self {
            aead: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).ok()?),
            hp: HeaderProtectionKey::new(&AES_128, &hp).ok()?,
            iv,
        })
    }
}

fn varint(data: &[u8], at: &mut usize) -> Option<u64> {
    let first = *data.get(*at)?;
    let len = 1usize << (first >> 6);
    let bytes = data.get(*at..*at + len)?;
    let mut value = u64::from(first & 0x3f);
    for &b in &bytes[1..] {
        value = (value << 8) | u64::from(b);
    }
    *at += len;
    Some(value)
}

/// The QUIC version and destination connection ID of a client Initial, or
/// `None` when `datagram` does not start with one.
pub fn initial_dcid(datagram: &[u8]) -> Option<(u32, &[u8])> {
    let first = *datagram.first()?;
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes(datagram.get(1..5)?.try_into().ok()?);
    let kind = (first >> 4) & 0x03;
    let initial = match version {
        V1 => kind == 0,
        V2 => kind == 1,
        _ => false,
    };
    if !initial {
        return None;
    }
    let dcid_len = usize::from(*datagram.get(5)?);
    if dcid_len > 20 {
        return None;
    }
    Some((version, datagram.get(6..6 + dcid_len)?))
}

/// Reassembly state for the client side of one QUIC flow.
pub struct Reader {
    keys: Keys,
    crypto: Vec<u8>,
    /// Received byte ranges of `crypto`, sorted and merged.
    ranges: Vec<(usize, usize)>,
    packets: u8,
}

impl Reader {
    /// Start from the first client datagram of a flow.
    pub fn new(datagram: &[u8]) -> Option<Self> {
        let (version, dcid) = initial_dcid(datagram)?;
        Some(Self {
            keys: Keys::client(version, dcid)?,
            crypto: Vec::new(),
            ranges: Vec::new(),
            packets: 0,
        })
    }

    pub fn feed(&mut self, datagram: &[u8]) -> Progress {
        self.packets += 1;
        if self.packets > MAX_PACKETS {
            return Progress::NotHello;
        }
        if initial_dcid(datagram).is_none() {
            // A short-header or 0-RTT packet: nothing to read here.
            return Progress::NeedMore;
        }
        let Some(payload) = self.open(datagram) else {
            return Progress::NotHello;
        };
        if self.read_frames(&payload).is_none() {
            return Progress::NotHello;
        }
        self.progress()
    }

    fn open(&self, datagram: &[u8]) -> Option<Vec<u8>> {
        let mut at = 5;
        let dcid_len = usize::from(*datagram.get(at)?);
        at += 1 + dcid_len;
        let scid_len = usize::from(*datagram.get(at)?);
        at += 1 + scid_len;
        let token_len = usize::try_from(varint(datagram, &mut at)?).ok()?;
        at += token_len;
        let length = usize::try_from(varint(datagram, &mut at)?).ok()?;
        let pn_at = at;
        let end = pn_at.checked_add(length)?;
        let mut packet = datagram.get(..end)?.to_vec();
        let sample = packet.get(pn_at + 4..pn_at + 20)?;
        let mask = self.keys.hp.new_mask(sample).ok()?;
        packet[0] ^= mask[0] & 0x0f;
        let pn_len = usize::from(packet[0] & 0x03) + 1;
        let mut pn: u64 = 0;
        for i in 0..pn_len {
            packet[pn_at + i] ^= mask[1 + i];
            pn = (pn << 8) | u64::from(packet[pn_at + i]);
        }
        let mut nonce = self.keys.iv;
        for (slot, byte) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
            *slot ^= byte;
        }
        let (header, body) = packet.split_at_mut(pn_at + pn_len);
        let plain = self
            .keys
            .aead
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&*header),
                body,
            )
            .ok()?;
        Some(plain.to_vec())
    }

    fn read_frames(&mut self, payload: &[u8]) -> Option<()> {
        let mut at = 0;
        while at < payload.len() {
            let kind = varint(payload, &mut at)?;
            match kind {
                0x00 | 0x01 => {}
                0x02 | 0x03 => {
                    varint(payload, &mut at)?;
                    varint(payload, &mut at)?;
                    let ranges = varint(payload, &mut at)?;
                    varint(payload, &mut at)?;
                    for _ in 0..ranges.min(256) {
                        varint(payload, &mut at)?;
                        varint(payload, &mut at)?;
                    }
                    if kind == 0x03 {
                        for _ in 0..3 {
                            varint(payload, &mut at)?;
                        }
                    }
                }
                0x06 => {
                    let offset = usize::try_from(varint(payload, &mut at)?).ok()?;
                    let len = usize::try_from(varint(payload, &mut at)?).ok()?;
                    let data = payload.get(at..at.checked_add(len)?)?;
                    at += len;
                    self.add_crypto(offset, data)?;
                }
                // CONNECTION_CLOSE, or any other frame in a client Initial is unexpected: stop
                // reading this packet but keep what was gathered.
                _ => return Some(()),
            }
        }
        Some(())
    }

    fn add_crypto(&mut self, offset: usize, data: &[u8]) -> Option<()> {
        let end = offset.checked_add(data.len())?;
        if end > tls::MAX_HELLO {
            return None;
        }
        if self.crypto.len() < end {
            self.crypto.resize(end, 0);
        }
        self.crypto[offset..end].copy_from_slice(data);
        self.ranges.push((offset, end));
        self.ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(self.ranges.len());
        for &(start, stop) in &self.ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(stop),
                _ => merged.push((start, stop)),
            }
        }
        self.ranges = merged;
        Some(())
    }

    fn progress(&self) -> Progress {
        let contiguous = match self.ranges.first() {
            Some(&(0, end)) => end,
            _ => return Progress::NeedMore,
        };
        let have = &self.crypto[..contiguous];
        match tls::handshake_len(have) {
            Some(need) if need > tls::MAX_HELLO => Progress::NotHello,
            Some(need) if contiguous >= need => match tls::parse_handshake(&have[..need]) {
                Some(hello) => Progress::Done(hello),
                None => Progress::NotHello,
            },
            Some(_) => Progress::NeedMore,
            None if contiguous >= 4 => Progress::NotHello,
            None => Progress::NeedMore,
        }
    }
}

/// Read a server name from a single datagram (for tests and one-shot use).
pub fn hello_from(datagram: &[u8]) -> Option<Hello> {
    match Reader::new(datagram)?.feed(datagram) {
        Progress::Done(hello) => Some(hello),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let clean: String = text.split_whitespace().collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 9001 appendix A.1: the client keys for DCID 8394c8f03e515708.
    #[test]
    fn derives_the_rfc_9001_client_keys() {
        let initial =
            hkdf::Salt::new(hkdf::HKDF_SHA256, &SALT_V1).extract(&hex("8394c8f03e515708"));
        let client: [u8; 32] = expand_label(&initial, b"client in").unwrap();
        assert_eq!(
            client.to_vec(),
            hex("c00cf151ca5be075ed0ebfb5c80323c4 2d6b7db67881289af4008f1f6c357aea")
        );
        let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client);
        let key: [u8; 16] = expand_label(&client, b"quic key").unwrap();
        let iv: [u8; 12] = expand_label(&client, b"quic iv").unwrap();
        let hp: [u8; 16] = expand_label(&client, b"quic hp").unwrap();
        assert_eq!(key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
    }

    /// RFC 9001 appendix A.2: the protected client Initial. Its ClientHello
    /// names example.com.
    #[test]
    fn reads_the_server_name_of_the_rfc_9001_client_initial() {
        let mut payload = hex(concat!(
            "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868",
            "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578",
            "616d706c652e636f6dff01000100000a00080006001d00170018001000070005",
            "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba",
            "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400",
            "0d0010000e0403050306030203080408050806002d00020101001c0002400100",
            "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000",
            "75300901100f088394c8f03e51570806048000ffff",
        ));
        payload.resize(1162, 0);
        let datagram = protect_v1(&hex("8394c8f03e515708"), 2, &payload);
        let hello = hello_from(&datagram).unwrap();
        assert_eq!(hello.sni.as_deref(), Some("example.com"));
        assert_eq!(hello.alpn.as_deref(), Some("alpn"));
    }

    #[test]
    fn reassembles_shuffled_crypto_frames_across_packets() {
        let hs = crate::tls::build::handshake("quic.example.net", "h3", 1400);
        let dcid = [0x11; 8];
        let (a, b) = hs.split_at(hs.len() / 2);
        let (b1, b2) = b.split_at(b.len() / 2);
        // Packet one: the second half, frames out of order. Packet two: the start.
        let mut p1 = crypto_frame(a.len() + b1.len(), b2);
        p1.extend(crypto_frame(a.len(), b1));
        p1.push(0x01);
        let p2 = crypto_frame(0, a);
        let d1 = protect_v1(&dcid, 0, &pad(p1));
        let d2 = protect_v1(&dcid, 1, &pad(p2));
        let mut reader = Reader::new(&d1).unwrap();
        assert_eq!(reader.feed(&d1), Progress::NeedMore);
        let Progress::Done(hello) = reader.feed(&d2) else {
            panic!("no hello");
        };
        assert_eq!(hello.sni.as_deref(), Some("quic.example.net"));
    }

    #[test]
    fn garbage_is_not_an_initial() {
        assert!(initial_dcid(&[0x40, 1, 2, 3]).is_none());
        assert!(Reader::new(&[0xc0, 0, 0, 0, 1, 30]).is_none());
        let mut d = protect_v1(&[1; 8], 0, &pad(crypto_frame(0, b"x")));
        let last = d.len() - 1;
        d[last] ^= 1;
        assert_eq!(Reader::new(&d).unwrap().feed(&d), Progress::NotHello);
    }

    fn crypto_frame(offset: usize, data: &[u8]) -> Vec<u8> {
        let mut f = vec![0x06];
        f.extend_from_slice(&(0x4000u16 | offset as u16).to_be_bytes());
        f.extend_from_slice(&(0x4000u16 | data.len() as u16).to_be_bytes());
        f.extend_from_slice(data);
        f
    }

    fn pad(mut payload: Vec<u8>) -> Vec<u8> {
        payload.resize(payload.len().max(1162), 0);
        payload
    }

    /// Build a protected v1 client Initial with a 4-byte packet number.
    fn protect_v1(dcid: &[u8], pn: u32, payload: &[u8]) -> Vec<u8> {
        let keys = Keys::client(V1, dcid).unwrap();
        let mut header = vec![0xc3, 0, 0, 0, 1, dcid.len() as u8];
        header.extend_from_slice(dcid);
        header.extend_from_slice(&[0, 0]);
        let length = (4 + payload.len() + 16) as u16;
        header.extend_from_slice(&(0x4000 | length).to_be_bytes());
        let pn_at = header.len();
        header.extend_from_slice(&pn.to_be_bytes());
        let mut nonce = keys.iv;
        for (slot, byte) in nonce[4..].iter_mut().zip(u64::from(pn).to_be_bytes()) {
            *slot ^= byte;
        }
        let mut body = payload.to_vec();
        keys.aead
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&header),
                &mut body,
            )
            .unwrap();
        let mut packet = header;
        packet.extend_from_slice(&body);
        let mask = keys.hp.new_mask(&packet[pn_at + 4..pn_at + 20]).unwrap();
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            packet[pn_at + i] ^= mask[1 + i];
        }
        packet
    }
}

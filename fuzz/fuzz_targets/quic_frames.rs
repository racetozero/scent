//! The frames inside a QUIC Initial, past the encryption: anyone can make a
//! valid Initial (its keys come from the connection ID), so the frame and
//! CRYPTO reassembly code reads attacker bytes. The input is split into up
//! to six packets; each is sealed with the RFC 9001 client keys and fed to
//! one reader, as a client's first datagrams would be.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use scent_core::quic;

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand<const N: usize>(prk: &hkdf::Prk, label: &[u8]) -> [u8; N] {
    let mut info = (N as u16).to_be_bytes().to_vec();
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let mut out = [0u8; N];
    prk.expand(&[&info], Len(N)).unwrap().fill(&mut out).unwrap();
    out
}

fn seal(dcid: &[u8], pn: u32, payload: &[u8]) -> Vec<u8> {
    let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, &SALT_V1).extract(dcid);
    let client: [u8; 32] = expand(&initial, b"client in");
    let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client);
    let key: [u8; 16] = expand(&client, b"quic key");
    let iv: [u8; 12] = expand(&client, b"quic iv");
    let hp: [u8; 16] = expand(&client, b"quic hp");
    let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).unwrap());
    let hp = HeaderProtectionKey::new(&AES_128, &hp).unwrap();
    let mut header = vec![0xc3, 0, 0, 0, 1, dcid.len() as u8];
    header.extend_from_slice(dcid);
    header.extend_from_slice(&[0, 0]);
    let length = (4 + payload.len() + 16) as u16;
    header.extend_from_slice(&(0x4000 | length).to_be_bytes());
    let pn_at = header.len();
    header.extend_from_slice(&pn.to_be_bytes());
    let mut nonce = iv;
    for (slot, byte) in nonce[4..].iter_mut().zip(u64::from(pn).to_be_bytes()) {
        *slot ^= byte;
    }
    let mut body = payload.to_vec();
    aead.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&header), &mut body)
        .unwrap();
    let mut packet = header;
    packet.extend_from_slice(&body);
    let mask = hp.new_mask(&packet[pn_at + 4..pn_at + 20]).unwrap();
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..4 {
        packet[pn_at + i] ^= mask[1 + i];
    }
    packet
}

fuzz_target!(|data: &[u8]| {
    let Some((&dcid_len, rest)) = data.split_first() else { return };
    let dcid_len = usize::from(dcid_len % 21);
    let Some((dcid, rest)) = rest.split_at_checked(dcid_len) else { return };
    // Packets are separated by the byte sequence 0xfe 0xfe; each payload is
    // padded so the header protection sample exists.
    let mut packets: Vec<Vec<u8>> = Vec::new();
    for (pn, part) in rest.split(|&b| b == 0xfe).take(6).enumerate() {
        let mut payload = part.to_vec();
        payload.resize(payload.len().max(20).min(16_000), 0);
        packets.push(seal(dcid, pn as u32, &payload));
    }
    let Some(first) = packets.first() else { return };
    let Some(mut reader) = quic::Reader::new(first) else { return };
    for packet in &packets {
        if !matches!(reader.feed(packet), scent_core::tls::Progress::NeedMore) {
            break;
        }
    }
});
